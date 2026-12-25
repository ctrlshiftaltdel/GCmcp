"""Phase 3 unit and contract tests: ProtectedPaths, Runner two-phase protocol, file_ops A5/limits/flags/tmp-identity, MCP strict validation & idempotency."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

import pytest

from gcmcp import config, db, file_ops, isolation, mcp_server
from gcmcp.runners.agy import AgyRunner
from gcmcp.runners.base import (
    RunnerAdapter,
    SandboxWriteSpec,
    TaskSpec,
)
from gcmcp.runners.codex import CodexRunner
from gcmcp.runners.shell import ShellRunner


def _make_git_proj(root: Path, name: str = "proj") -> Path:
    proj = root / name
    proj.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    return proj


# --- FILE-PROTECTED-RUNTIME-01, FILE-PROTECTED-INSTALL-02, FILE-ROOT-RULES-02 ---


def test_protected_paths_closure_and_install_root_granularity(tmp_path: Path) -> None:
    """FILE-PROTECTED-RUNTIME-01 & FILE-PROTECTED-INSTALL-02: Control-plane files/subtrees are protected, non-control-plane files inside install_root are not."""
    root = config.canonicalize_path(tmp_path)
    install_root = root / "gcmcp_install"
    bus_dir = root / "bus"
    for d in (
        install_root / "src" / "gcmcp",
        install_root / ".venv" / "lib" / "python3.11" / "site-packages",
        install_root / "scripts",
        install_root / ".git",
        install_root / "docs",
        bus_dir,
    ):
        d.mkdir(parents=True, exist_ok=True)

    # Simulate an editable/extra .pth entry pointing to a sibling lib inside install_root
    extra_lib = install_root / "extra_runtime_lib"
    extra_lib.mkdir()
    (install_root / ".venv" / "lib" / "python3.11" / "site-packages" / "custom.pth").write_text(
        f"{extra_lib}\n",
        encoding="utf-8",
    )

    protected = isolation.build_protected_paths(
        bus_dir=bus_dir,
        runners=[ShellRunner()],
        install_root=install_root,
        allowed_project_roots=(str(root),),
    )

    # Control-plane subtrees, .pth target, and exact files MUST be protected
    for must_deny in (
        install_root / "src" / "gcmcp" / "worker.py",
        install_root / ".venv" / "bin" / "python",
        install_root / "scripts" / "launcher.py",
        install_root / ".git" / "config",
        install_root / "pyproject.toml",
        install_root / "install.sh",
        install_root / ".gcmcp-install-id",
        extra_lib / "mod.py",
        bus_dir / "tasks.db",
        bus_dir / "bin" / "gcmcp",
    ):
        blocked, _reason = protected.is_protected_for_file_key(config.path_comparison_key(must_deny))
        assert blocked is True, f"Expected {must_deny} to be protected"

    # Non-control-plane docs/README inside install_root MUST NOT be blocked by ProtectedPaths
    readme = install_root / "docs" / "GUIDE.md"
    blocked_doc, _ = protected.is_protected_for_file_key(config.path_comparison_key(readme))
    assert blocked_doc is False


def test_validate_file_roots_non_fatal_rules_and_runner_binary_closure(tmp_path: Path) -> None:
    """FILE-ROOT-RULES-02 & FILE-POLICY-01: validate_file_roots degrades cleanly without crashing Worker and enforces runner binary closure."""
    root = config.canonicalize_path(tmp_path)
    proj = _make_git_proj(root, "proj")
    bus_dir = root / "bus"
    bus_dir.mkdir()
    install_root = root / "inst"
    install_root.mkdir()

    # 1. Empty allowed_project_roots -> disabled
    protected = isolation.build_protected_paths(bus_dir=bus_dir, runners=[ShellRunner()], install_root=install_root)
    caps_empty = isolation.validate_file_roots(
        isolation.IsolationConfig(default_policy="workspace", max_policy="workspace", allowed_project_roots=()),
        protected,
    )
    assert caps_empty["enabled"] is False
    assert caps_empty["read_enabled"] is False
    assert caps_empty["patch_enabled"] is False
    assert "empty" in (caps_empty["disabled_reason"] or "").lower()

    # 2. Allowed root overlapping bus_dir -> disabled
    caps_bus = isolation.validate_file_roots(
        isolation.IsolationConfig(default_policy="workspace", max_policy="workspace", allowed_project_roots=(str(bus_dir),)),
        protected,
    )
    assert caps_bus["enabled"] is False
    assert "overlaps" in (caps_bus["disabled_reason"] or "").lower()

    # 3. Runner binary inside allowed root -> disabled (RUNNER-CONTROL-01)
    fake_bin = proj / "bin" / "codex"
    fake_bin.parent.mkdir(parents=True)
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    codex_with_proj_bin = CodexRunner(
        codex_bin=str(fake_bin),
        codex_home_root=root / "codex_buckets",
        codex_source_dir=root / "dot_codex",
        bus_dir=bus_dir,
    )
    protected_bin = isolation.build_protected_paths(
        bus_dir=bus_dir,
        runners=[ShellRunner(), codex_with_proj_bin],
        install_root=install_root,
    )
    caps_bin = isolation.validate_file_roots(
        isolation.IsolationConfig(default_policy="workspace", max_policy="workspace", allowed_project_roots=(str(proj),)),
        protected_bin,
    )
    assert caps_bin["enabled"] is False
    assert "runner binary" in (caps_bin["disabled_reason"] or "").lower()

    # 4. max_policy == readonly -> read_enabled=True, patch_enabled=False, dry_run allowed, real patch denied (FILE-POLICY-01)
    iso_ro = isolation.IsolationConfig(
        default_policy="readonly",
        max_policy="readonly",
        allowed_project_roots=(str(proj),),
    )
    caps_ro = isolation.validate_file_roots(iso_ro, protected)
    assert caps_ro["enabled"] is True
    assert caps_ro["read_enabled"] is True
    assert caps_ro["patch_enabled"] is False
    assert isolation.resolve_file_execution_policy("read", False, iso_ro, protected) == "readonly"
    assert isolation.resolve_file_execution_policy("patch", True, iso_ro, protected) == "readonly"
    with pytest.raises(isolation.IsolationError, match="exceeding Worker max_policy"):
        isolation.resolve_file_execution_policy("patch", False, iso_ro, protected)

    # 5. Even when Worker allows host policy, file_ops never escalates to host
    iso_host = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="host",
        allow_host_policy=True,
        allowed_project_roots=(str(proj),),
        host_allowed_roots=(str(proj),),
    )
    assert isolation.resolve_file_execution_policy("patch", False, iso_host, protected) == "workspace"


# --- RUNNER-PROTOCOL-01, RUNNER-PLAN-03..05 ---


def test_runner_protocol_conformance_and_two_phase_plan_safety(tmp_path: Path) -> None:
    """RUNNER-PROTOCOL-01 & RUNNER-PLAN-03..05: All built-in runners satisfy RunnerAdapter; Codex plan_preparation is pure and prepare_runtime_state detects drift."""
    root = config.canonicalize_path(tmp_path)
    proj = _make_git_proj(root, "proj")
    bus_dir = root / "bus"
    bus_dir.mkdir()
    codex_src = root / "dot_codex"
    codex_src.mkdir()
    (codex_src / "auth.json").write_text('{"k":"v"}\n', encoding="utf-8")
    (codex_src / "config.toml").write_text('model = "gpt-6.3-astra"\n', encoding="utf-8")
    codex_home_root = root / "codex_buckets"
    codex_home_root.mkdir()

    shell_r = ShellRunner()
    agy_r = AgyRunner(agy_bin="/usr/bin/true")
    codex_r = CodexRunner(
        codex_bin="/usr/bin/true",
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    for r in (shell_r, agy_r, codex_r):
        assert isinstance(r, RunnerAdapter)

    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allowed_project_roots=(str(root),),
    )
    t = TaskSpec(
        task_id="task_1700000000_00001001",
        runner="codex",
        prompt="check",
        cwd=str(proj),
        project_root=str(proj),
        mode="read_only",
    )
    pol = isolation.resolve_execution_policy(t, iso_cfg)
    tmp_dir = root / "tmp_run"
    tmp_dir.mkdir()

    # plan_preparation must perform ZERO writes
    plan = codex_r.plan_preparation(t, pol, tmp_dir, dict(os.environ))
    assert not (codex_home_root / "restricted").exists()

    # Simulate source credential inode replacement between plan and prepare -> MUST fail closed!
    auth_file = codex_src / "auth.json"
    auth_tmp = codex_src / "auth.json.new"
    auth_tmp.write_text('{"k":"replaced"}\n', encoding="utf-8")
    os.replace(auth_tmp, auth_file)
    with pytest.raises(isolation.IsolationError, match="identity drifted"):
        codex_r.prepare_runtime_state(plan)

    # Fresh plan after replacement succeeds cleanly
    plan2 = codex_r.plan_preparation(t, pol, tmp_dir, dict(os.environ))
    codex_r.prepare_runtime_state(plan2)
    assert plan2.bucket_path is not None
    assert (plan2.bucket_path / "auth.json").is_symlink()


def test_sbpl_stage4_dual_assertions_reject_protected_exceptions(tmp_path: Path) -> None:
    """RUNNER-CONTROL-01: Stage 4 dual assertions reject any runner_write_spec equal to bus_and_runner_roots or inside Layer 3."""
    root = config.canonicalize_path(tmp_path)
    proj = _make_git_proj(root, "proj")
    bus_dir = root / "bus"
    bus_dir.mkdir()
    install_root = root / "inst"
    (install_root / "src").mkdir(parents=True)
    protected = isolation.build_protected_paths(
        bus_dir=bus_dir,
        runners=[ShellRunner()],
        install_root=install_root,
        allowed_project_roots=(str(root),),
    )
    task_tmp, identity = isolation.create_private_task_tmp(bus_dir, "task_1700000000_00001002")
    try:
        # Exception inside Layer 3 (install_root/src) MUST raise IsolationError
        with pytest.raises(isolation.IsolationError, match="Layer 3"):
            isolation.build_sbpl_profile(
                policy="workspace",
                project_root=proj,
                task_tmp_dir=task_tmp,
                bus_dir=bus_dir,
                runner_write_spec=SandboxWriteSpec(subpaths=(install_root / "src",)),
                protected=protected,
            )
    finally:
        isolation.cleanup_private_task_tmp(bus_dir, "task_1700000000_00001002", identity)


# --- A5-SYMLINK-01, FILE-LIMIT-01..02, FILE-FLAGS-01, FILE-PARENT-REBIND-01..02, FILE-TMP-IDENTITY-01..04 ---


def test_read_file_slice_edge_cases_and_a5_symlinks(tmp_path: Path) -> None:
    """A5-SYMLINK-01 & FILE-LIMIT-01: Empty file, past EOF, CRLF split, UTF-8 multi-byte split, symlinks, FIFO, traversal."""
    root = config.canonicalize_path(tmp_path)
    proj = _make_git_proj(root, "proj")
    bus_dir = root / "bus"
    bus_dir.mkdir()
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allowed_project_roots=(str(proj),),
    )
    protected = isolation.build_protected_paths(bus_dir=bus_dir, runners=[ShellRunner()], install_root=root / "inst")
    proj_mkey = config.path_comparison_key(proj)

    def _run_read(path: Path, **extra: object) -> tuple[str, str, int, str, dict]:
        req = {"path": str(path), **extra}
        return file_ops.execute_read_file_slice(
            task_id="task_1700000000_00002001",
            target_path=str(path),
            request_payload=req,
            expected_mutex_key=proj_mkey,
            iso_config=iso_cfg,
            protected=protected,
            cancel_check=lambda: False,
            timeout_check=lambda: False,
        )

    # 1. Empty file
    empty_f = proj / "empty.txt"
    empty_f.write_bytes(b"")
    st, fs, ec, fc, res = _run_read(empty_f)
    assert st == "done" and fs == "read_ok" and fc == "ok" and ec == 0
    assert res["content"] == ""
    assert res["eof"] is True
    assert res["next_cursor"] is None
    assert res["bytes_returned"] == 0
    assert res["sha256"] == hashlib.sha256(b"").hexdigest()

    # 2. Past EOF start_line
    f2 = proj / "lines.txt"
    f2.write_text("a\nb\n", encoding="utf-8")
    st, fs, _, fc, res = _run_read(f2, start_line=10)
    assert st == "done" and fs == "read_ok" and fc == "ok"
    assert res["content"] == ""
    assert res["eof"] is True
    assert res["next_cursor"] is None

    # 3. CRLF split across byte boundary (max_bytes floor is 256) & cursor pagination
    crlf_f = proj / "crlf.txt"
    crlf_payload = (b"a" * 255) + b"\r\nnextline\r\n"
    crlf_f.write_bytes(crlf_payload)
    st1, _, _, _, r1 = _run_read(crlf_f, max_bytes=256)  # 256 lands right between \r (idx 255) and \n (idx 256)!
    assert st1 == "done"
    assert r1["eof"] is False and r1["next_cursor"]
    assert not r1["content"].endswith("\r")  # Must NOT split \r\n!
    st2, _, _, _, r2 = _run_read(crlf_f, cursor=r1["next_cursor"], max_bytes=512)
    assert st2 == "done"
    assert (r1["content"] + r2["content"]).encode("utf-8") == crlf_payload
    assert r2["eof"] is True

    # 4. UTF-8 multi-byte character split across max_bytes=256 boundary
    utf8_f = proj / "utf8.txt"
    text_utf8 = ("x" * 255) + "你好世界测试\n"  # byte 255 starts 3-byte '你' -> 256 cuts inside '你'!
    utf8_f.write_text(text_utf8, encoding="utf-8")
    st_u1, _, _, _, ru1 = _run_read(utf8_f, max_bytes=256)
    assert st_u1 == "done"
    assert ru1["content"] == "x" * 255
    assert ru1["eof"] is False and ru1["next_cursor"]
    st_u2, _, _, _, ru2 = _run_read(utf8_f, cursor=ru1["next_cursor"], max_bytes=512)
    assert st_u2 == "done"
    assert ru1["content"] + ru2["content"] == text_utf8
    assert ru2["eof"] is True

    # 5. A5-SYMLINK-01: final symlink, intermediate symlink, FIFO, '..' traversal all rejected
    target = proj / "real.txt"
    target.write_text("secret\n", encoding="utf-8")
    sym_file = proj / "link.txt"
    sym_file.symlink_to(target)
    st_s, _, _, fc_s, _ = _run_read(sym_file)
    assert st_s == "failed" and fc_s == "symlink_rejected"

    sub_real = proj / "sub_real"
    sub_real.mkdir()
    (sub_real / "inner.txt").write_text("hi\n", encoding="utf-8")
    sub_sym = proj / "sub_sym"
    sub_sym.symlink_to(sub_real)
    st_mid, _, _, fc_mid, _ = _run_read(sub_sym / "inner.txt")
    assert st_mid == "failed" and fc_mid == "symlink_rejected"

    fifo_p = proj / "pipe.fifo"
    os.mkfifo(str(fifo_p))
    st_f, _, _, fc_f, _ = _run_read(fifo_p)
    assert st_f == "failed" and fc_f == "policy_denied"

    st_trav, _, _, fc_trav, _ = _run_read(Path(f"{proj}/sub_real/../real.txt"))
    assert st_trav == "failed" and fc_trav == "policy_denied"

    # 6. Binary file rejected
    bin_f = proj / "bin.dat"
    bin_f.write_bytes(b"\x00\x01\x02binary")
    st_b, _, _, fc_b, _ = _run_read(bin_f)
    assert st_b == "failed" and fc_b == "binary_or_non_utf8"


def test_patch_file_atomic_dry_run_apply_conflict_and_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FILE-LIMIT-02, FILE-FLAGS-01: dry_run preview, atomic apply, sha256 precondition conflict, BSD immutable flags."""
    root = config.canonicalize_path(tmp_path)
    proj = _make_git_proj(root, "proj")
    bus_dir = root / "bus"
    bus_dir.mkdir()
    db.init_db(bus_dir)
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allowed_project_roots=(str(proj),),
    )
    protected = isolation.build_protected_paths(bus_dir=bus_dir, runners=[ShellRunner()], install_root=root / "inst")
    proj_mkey = config.path_comparison_key(proj)

    target = proj / "app.py"
    orig = "x = 1\ny = 2\n"
    target.write_text(orig, encoding="utf-8")
    orig_sha = hashlib.sha256(orig.encode("utf-8")).hexdigest()

    def _noop_enter(_tdev: int, _tino: int, _old: str, _new: str, _prep: str) -> tuple[str, str]:
        return "committed", "ok"

    # 1. dry_run returns diff_preview & new_sha256 without modifying file
    st_dry, fs_dry, _, fc_dry, res_dry, _ = file_ops.execute_patch_file_atomic(
        task_id="task_1700000000_00002101",
        target_path=str(target),
        request_payload={
            "path": str(target),
            "expected_sha256": orig_sha,
            "edits": [{"old_text": "x = 1", "new_text": "x = 42"}],
            "dry_run": True,
        },
        expected_mutex_key=proj_mkey,
        iso_config=iso_cfg,
        protected=protected,
        bus_dir=bus_dir,
        cancel_check=lambda: False,
        timeout_check=lambda: False,
        enter_committing=_noop_enter,
    )
    assert st_dry == "done" and fs_dry == "dry_run_ok" and fc_dry == "ok"
    assert res_dry["applied"] is False
    assert "-x = 1" in res_dry["diff_preview"] and "+x = 42" in res_dry["diff_preview"]
    assert target.read_text(encoding="utf-8") == orig

    # 2. Precondition mismatch -> sha256_mismatch
    st_pre, _, _, fc_pre, _, _ = file_ops.execute_patch_file_atomic(
        task_id="task_1700000000_00002102",
        target_path=str(target),
        request_payload={
            "path": str(target),
            "expected_sha256": "0" * 64,
            "edits": [{"old_text": "x = 1", "new_text": "x = 42"}],
            "dry_run": False,
        },
        expected_mutex_key=proj_mkey,
        iso_config=iso_cfg,
        protected=protected,
        bus_dir=bus_dir,
        cancel_check=lambda: False,
        timeout_check=lambda: False,
        enter_committing=_noop_enter,
    )
    assert st_pre == "failed" and fc_pre == "sha256_mismatch"

    # 3. FILE-FLAGS-01: Simulated BSD UF_IMMUTABLE flag on target -> policy_denied
    real_fstat = os.fstat

    class _ImmutableStat:
        def __init__(self, real_st: os.stat_result) -> None:
            self._real = real_st
            self.st_flags = getattr(stat, "UF_IMMUTABLE", 0x00000002)

        def __getattr__(self, name: str):
            return getattr(self._real, name)

    target_ino = target.stat().st_ino
    monkeypatch.setattr(
        os,
        "fstat",
        lambda fd: _ImmutableStat(real_fstat(fd)) if real_fstat(fd).st_ino == target_ino else real_fstat(fd),
    )
    st_flag, _, _, fc_flag, _, _ = file_ops.execute_patch_file_atomic(
        task_id="task_1700000000_00002103",
        target_path=str(target),
        request_payload={
            "path": str(target),
            "expected_sha256": orig_sha,
            "edits": [{"old_text": "x = 1", "new_text": "x = 42"}],
            "dry_run": False,
        },
        expected_mutex_key=proj_mkey,
        iso_config=iso_cfg,
        protected=protected,
        bus_dir=bus_dir,
        cancel_check=lambda: False,
        timeout_check=lambda: False,
        enter_committing=_noop_enter,
    )
    assert st_flag == "failed" and fc_flag == "policy_denied"
    monkeypatch.undo()

    # 4. Real atomic patch commits cleanly via dual-table CAS
    req_payload = {
        "op": "patch",
        "path": str(target),
        "expected_sha256": orig_sha,
        "edits": [{"old_text": "x = 1", "new_text": "x = 42"}],
        "dry_run": False,
    }
    row, dedup = db.enqueue_file_task(
        op="patch",
        target_path=str(target),
        request_payload=req_payload,
        dry_run=False,
        expected_sha256=orig_sha,
        bus_dir=bus_dir,
    )
    assert dedup is False
    assert db.mark_file_task_ready(row["id"], canonical_root=str(proj), mutex_key=proj_mkey, bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["file"], bus_dir=bus_dir)
    assert claimed is not None and claimed["id"] == row["id"]

    def _real_enter(tdev: int, tino: int, old_s: str, new_s: str, prep_j: str) -> tuple[str, str]:
        ok_cas = db.transition_file_to_committing(
            row["id"],
            target_dev=tdev,
            target_ino=tino,
            old_sha256=old_s,
            new_sha256=new_s,
            prepared_result_json=prep_j,
            bus_dir=bus_dir,
        )
        return ("committed", "ok") if ok_cas else ("cancelled", "cas_failed")

    st_ok, fs_ok, _, fc_ok, res_ok, _ = file_ops.execute_patch_file_atomic(
        task_id=row["id"],
        target_path=str(target),
        request_payload=req_payload,
        expected_mutex_key=proj_mkey,
        iso_config=iso_cfg,
        protected=protected,
        bus_dir=bus_dir,
        cancel_check=lambda: False,
        timeout_check=lambda: False,
        enter_committing=_real_enter,
    )
    assert st_ok == "done" and fs_ok == "applied" and fc_ok == "ok"
    assert res_ok["applied"] is True
    assert target.read_text(encoding="utf-8") == "x = 42\ny = 2\n"
    assert res_ok["new_sha256"] == hashlib.sha256(b"x = 42\ny = 2\n").hexdigest()


def test_safe_unlink_tmp_verifies_identity_and_content_hash(tmp_path: Path) -> None:
    """FILE-TMP-IDENTITY-01..03 & FILE-TMP-CONTENT-04: _safe_unlink_tmp refuses unlinking if inode, size, or SHA-256 drifted."""
    root = config.canonicalize_path(tmp_path)
    tmp_name = ".gcmcp.tmp.0123456789abcdef"
    tmp_path_file = root / tmp_name
    payload = b"hello atomic tmp\n"
    tmp_path_file.write_bytes(payload)
    st = tmp_path_file.stat()
    expected_sha = hashlib.sha256(payload).hexdigest()

    parent_fd = os.open(str(root), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        # 1. Wrong sha256 -> skipped_unverified (refuses to unlink!)
        st_bad_sha = file_ops._safe_unlink_tmp(
            parent_fd,
            tmp_name,
            tmp_dev=st.st_dev,
            tmp_ino=st.st_ino,
            tmp_ctime_ns=st.st_ctime_ns,
            tmp_size=st.st_size,
            expected_new_sha256="f" * 64,
            max_file_bytes=1024 * 1024,
        )
        assert st_bad_sha == "skipped_unverified"
        assert tmp_path_file.exists()

        # 2. Wrong inode -> skipped_unverified (refuses to unlink!)
        st_bad_ino = file_ops._safe_unlink_tmp(
            parent_fd,
            tmp_name,
            tmp_dev=st.st_dev,
            tmp_ino=st.st_ino + 999999,
            tmp_ctime_ns=st.st_ctime_ns,
            tmp_size=st.st_size,
            expected_new_sha256=expected_sha,
            max_file_bytes=1024 * 1024,
        )
        assert st_bad_ino == "skipped_unverified"
        assert tmp_path_file.exists()

        # 3. Exact match -> unlinks cleanly!
        st_good = file_ops._safe_unlink_tmp(
            parent_fd,
            tmp_name,
            tmp_dev=st.st_dev,
            tmp_ino=st.st_ino,
            tmp_ctime_ns=st.st_ctime_ns,
            tmp_size=st.st_size,
            expected_new_sha256=expected_sha,
            max_file_bytes=1024 * 1024,
        )
        assert st_good == "cleaned"
        assert not tmp_path_file.exists()
    finally:
        os.close(parent_fd)


def test_parent_rebind_detection_aborts_before_replace(tmp_path: Path) -> None:
    """FILE-PARENT-REBIND-01..02: _reverify_parent_dir detects when parent directory was renamed/rebound."""
    root = config.canonicalize_path(tmp_path)
    proj = _make_git_proj(root, "proj")
    sub = proj / "sub"
    sub.mkdir()
    (sub / "f.txt").write_text("hi\n", encoding="utf-8")

    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allowed_project_roots=(str(proj),),
    )
    protected = isolation.build_protected_paths(bus_dir=root / "bus", runners=[ShellRunner()], install_root=root / "inst")

    (
        pfd,
        parent_real,
        _basename,
        parent_cs,
        root_real,
        _mkey,
        root_dev,
        root_ino,
        parent_dev,
        parent_ino,
        rel_dir,
    ) = file_ops._open_verified_parent_and_root(str(sub / "f.txt"), iso_cfg, protected)
    try:
        # Replace `sub` with a brand-new directory while holding pfd to the old one
        sub_old = proj / "sub_moved"
        sub.rename(sub_old)
        sub.mkdir()
        with pytest.raises(file_ops.FileOpError) as exc_info:
            file_ops._reverify_parent_dir(
                pfd,
                expected_parent_dev=parent_dev,
                expected_parent_ino=parent_ino,
                expected_parent_real=parent_real,
                parent_cs=parent_cs,
                canonical_root=root_real,
                expected_root_dev=root_dev,
                expected_root_ino=root_ino,
                rel_dir_path=rel_dir,
            )
        assert exc_info.value.failure_class == "parent_rebound"
    finally:
        os.close(pfd)


# --- FILE-MCP-STRICT-01..02, FILE-SCHEMA-01..02, FILE-IDEM-01..02 ---


def test_mcp_strict_schema_and_pre_parse_json_bypass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """FILE-MCP-STRICT-01..02 & FILE-SCHEMA-01..02: list_tools exposes additionalProperties:false and call_tool rejects coerced strings/unknown keys."""
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir)
    monkeypatch.setenv("GCMCP_BUS_DIR", str(bus_dir))

    tools = asyncio.run(mcp_server.mcp.list_tools())
    by_name = {t.name: t for t in tools}
    assert "read_file_slice" in by_name
    assert "patch_file_atomic" in by_name

    for name in ("read_file_slice", "patch_file_atomic"):
        schema = by_name[name].inputSchema
        assert schema.get("additionalProperties") is False

    # Strict Pydantic v2 validation via call_tool() MUST reject stringified ints/bools & unknown keys
    with pytest.raises(Exception):
        asyncio.run(
            mcp_server.mcp.call_tool(
                "read_file_slice",
                {"path": "/tmp/x", "start_line": "1"},  # string for StrictInt!
            )
        )
    with pytest.raises(Exception):
        asyncio.run(
            mcp_server.mcp.call_tool(
                "read_file_slice",
                {"path": "/tmp/x", "unknown_extra_field": 123},
            )
        )
    with pytest.raises(Exception):
        asyncio.run(
            mcp_server.mcp.call_tool(
                "patch_file_atomic",
                {
                    "path": "/tmp/x",
                    "expected_sha256": "a" * 64,
                    "edits": [{"old_text": "a", "new_text": "b"}],
                    "dry_run": "true",  # string for StrictBool!
                },
            )
        )


def test_file_task_idempotency_and_cleanup_status_projection(tmp_path: Path) -> None:
    """FILE-IDEM-01..02 & FILE-SCHEMA-02: request_digest idempotency and independent cleanup_status column projection."""
    root = config.canonicalize_path(tmp_path)
    proj = _make_git_proj(root, "proj")
    bus_dir = root / "bus"
    db.init_db(bus_dir)

    # 1. Same client_request_id + same payload -> idempotent hit (dedup=True)
    req_payload = {"op": "read", "path": str(proj / "a.txt")}
    t1, dedup1 = db.enqueue_file_task(
        op="read",
        target_path=str(proj / "a.txt"),
        request_payload=req_payload,
        dry_run=False,
        client_request_id="req-file-001",
        bus_dir=bus_dir,
    )
    assert dedup1 is False
    t2, dedup2 = db.enqueue_file_task(
        op="read",
        target_path=str(proj / "a.txt"),
        request_payload=req_payload,
        dry_run=False,
        client_request_id="req-file-001",
        bus_dir=bus_dir,
    )
    assert dedup2 is True
    assert t2["id"] == t1["id"]

    # 2. Same client_request_id + DIFFERENT payload -> IdempotencyConflictError (ValueError)
    with pytest.raises(db.IdempotencyConflictError):
        db.enqueue_file_task(
            op="read",
            target_path=str(proj / "b.txt"),
            request_payload={"op": "read", "path": str(proj / "b.txt")},
            dry_run=False,
            client_request_id="req-file-001",
            bus_dir=bus_dir,
        )

    # 3. cleanup_status independent column projection in get_task_with_file_result & _format_task_response
    db.complete_file_task(
        t1["id"],
        status="failed",
        file_state="failed",
        exit_code=1,
        failure_class="runtime_error",
        summary="patch failed",
        result_dict={"op": "read", "applied": False, "cleanup_status": "none"},
        cleanup_status="skipped_unverified",
        bus_dir=bus_dir,
    )
    full_row = db.get_task_with_file_result(t1["id"], bus_dir=bus_dir)
    assert full_row is not None
    formatted = mcp_server._format_task_response(full_row)
    assert formatted["file_result"]["cleanup_status"] == "skipped_unverified"
