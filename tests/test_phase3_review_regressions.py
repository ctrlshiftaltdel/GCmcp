"""Regression tests covering all Round 1 Phase 3 blind review findings (P0-01..P2-05)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import time
from typing import Any

import pytest

from gcmcp import config as cfg_mod, db, file_ops, isolation, mcp_server, worker
from gcmcp.runners.base import (
    RunnerPreparationPlan,
    SymlinkOp,
    TaskSpec,
    build_sanitized_child_env,
)
from gcmcp.runners.codex import CodexRunner


def _load_maintenance_gate():
    gate_path = Path(__file__).resolve().parents[1] / "scripts" / "maintenance_gate.py"
    spec = importlib.util.spec_from_file_location("gcmcp_maint_gate_test", gate_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_p0_01_audit_sys_path_includes_root_equal_entry(tmp_path: Path) -> None:
    """P0-01: _audit_sys_path_and_pth must not exempt a .pth entry equal to an allowed root."""
    install_root = tmp_path / "install"
    sp_dir = install_root / ".venv" / "lib" / "python3.12" / "site-packages"
    sp_dir.mkdir(parents=True)
    proj_root = tmp_path / "proj"
    proj_root.mkdir()
    (sp_dir / "custom.pth").write_text(f"{proj_root}\n", encoding="utf-8")

    found = isolation._audit_sys_path_and_pth(
        install_root=install_root,
        allowed_roots=(str(proj_root),),
    )
    found_keys = {cfg_mod.path_comparison_key(p) for p in found}
    assert cfg_mod.path_comparison_key(proj_root) in found_keys


def test_p0_02_dedup_exact_paths_preserves_lexical_and_canonical(tmp_path: Path) -> None:
    """P0-02: _dedup_exact_paths_and_keys keeps both lexical symlink path and canonical target."""
    real_file = tmp_path / "real_auth.json"
    real_file.write_text("{}", encoding="utf-8")
    link_file = tmp_path / "link_auth.json"
    link_file.symlink_to(real_file)

    paths, keys = isolation._dedup_exact_paths_and_keys([link_file, real_file])
    path_strs = {str(p) for p in paths}
    assert str(cfg_mod.canonicalize_path(tmp_path) / "link_auth.json") in path_strs
    assert str(cfg_mod.canonicalize_path(real_file)) in path_strs
    assert len(keys) >= 2


def test_p0_03_runner_binary_in_project_root_denied_and_stage5_literal(tmp_path: Path) -> None:
    """P0-03: Runner binary inside project_root is rejected for workspace; Stage 5 emits literal deny."""
    bus_dir = tmp_path / "bus"
    bus_dir.mkdir()
    proj = tmp_path / "proj"
    proj.mkdir()
    fake_bin = proj / "my_runner"
    fake_bin.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    fake_bin.chmod(0o755)

    class _FakeRunner:
        name = "codex"
        codex_bin = str(fake_bin)

    protected = isolation.build_protected_paths(
        bus_dir=bus_dir,
        runners=[_FakeRunner()],
        allowed_project_roots=(str(proj),),
    )
    iso_cfg = isolation.IsolationConfig(
        max_policy="workspace",
        default_policy="workspace",
        allowed_project_roots=(str(proj),),
    )
    task = TaskSpec(
        task_id="t_p0_03",
        runner="codex",
        prompt="hi",
        cwd=str(proj),
        project_root=str(proj),
        mode="workspace",
        write_policy="workspace",
    )

    # workspace must fail closed when runner binary resides inside project_root
    with pytest.raises(isolation.IsolationError, match="runner binary"):
        isolation.resolve_execution_policy(task, iso_cfg, protected=protected)

    # readonly SBPL emits Stage 5 literal deny for the runner binary
    task_tmp = bus_dir / "task_tmp" / "t1"
    task_tmp.mkdir(parents=True)
    sbpl = isolation.build_sbpl_profile(
        policy="readonly",
        project_root=proj,
        task_tmp_dir=task_tmp,
        bus_dir=bus_dir,
        protected=protected,
    )
    assert f'(literal "{cfg_mod.canonicalize_path(fake_bin)}")' in sbpl


def test_p0_04_codex_bucket_refuses_non_symlink_and_reappeared_source(tmp_path: Path) -> None:
    """P0-04: Codex bucket prepare refuses overwriting non-symlink and fails closed if planned-missing source reappears."""
    runner = CodexRunner(bus_dir=tmp_path / "bus")
    bucket = tmp_path / "bucket"
    bucket.mkdir()
    src_dir = tmp_path / "src_codex"
    src_dir.mkdir()
    src_auth = src_dir / "auth.json"
    src_auth.write_text('{"token":"x"}', encoding="utf-8")
    st_auth = os.lstat(src_auth)

    # 1. Existing regular file at bucket/auth.json must NOT be overwritten
    dst_auth = bucket / "auth.json"
    dst_auth.write_text("regular-file-not-symlink", encoding="utf-8")
    plan_overwrite = RunnerPreparationPlan(
        prep_mkdir_dirs=(bucket,),
        prep_lock_files=(tmp_path / "bucket.lock",),
        prep_symlinks=(
            SymlinkOp(
                link_path=dst_auth,
                target_path=src_auth,
                source_dev=int(st_auth.st_dev),
                source_ino=int(st_auth.st_ino),
            ),
        ),
        bucket_path=bucket,
        codex_source_dir=src_dir,
    )
    with pytest.raises(isolation.IsolationError, match="non-symlink"):
        runner.prepare_runtime_state(plan_overwrite)
    assert dst_auth.read_text(encoding="utf-8") == "regular-file-not-symlink"

    # 2. Planned-missing credential reappearing before prepare must fail closed
    reappeared_src = src_dir / "config.toml"
    reappeared_src.write_text("model = 'x'\n", encoding="utf-8")
    dst_cfg = bucket / "config.toml"
    plan_missing = RunnerPreparationPlan(
        prep_mkdir_dirs=(bucket,),
        prep_lock_files=(tmp_path / "bucket.lock",),
        prep_stale_unlink_entries=(dst_cfg,),
        bucket_path=bucket,
        codex_source_dir=src_dir,
    )
    with pytest.raises(isolation.IsolationError, match="appeared between plan and prepare"):
        runner.prepare_runtime_state(plan_missing)


def test_p0_05_target_chmod_and_tmp_mutation_detected(tmp_path: Path) -> None:
    """P0-05: Target chmod during prepare triggers file_changed; tmp mutation triggers tmp_identity_mismatch."""
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir, enforce_local_fs=False)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    target = proj / "sample.txt"
    content = b"hello world\n"
    target.write_bytes(content)
    target.chmod(0o644)

    iso_cfg = isolation.IsolationConfig(
        max_policy="workspace",
        default_policy="workspace",
        allowed_project_roots=(str(proj),),
    )
    protected = isolation.build_protected_paths(bus_dir=bus_dir, allowed_project_roots=(str(proj),))
    mutex_key = cfg_mod.path_comparison_key(proj)

    # Case A: chmod target right inside enter_committing callback -> file_changed
    req_a = {
        "path": str(target),
        "expected_sha256": _sha256_bytes(content),
        "edits": [{"old_text": "hello", "new_text": "hi", "expected_occurrences": 1}],
        "dry_run": False,
    }
    task_a, _ = db.enqueue_file_task(
        op="patch",
        target_path=str(target),
        request_payload=req_a,
        dry_run=False,
        expected_sha256=req_a["expected_sha256"],
        timeout_seconds=30,
        bus_dir=bus_dir,
    )
    tid_a = str(task_a["id"])
    db.mark_file_task_ready(
        tid_a,
        canonical_root=str(cfg_mod.canonicalize_path(proj)),
        mutex_key=mutex_key,
        bus_dir=bus_dir,
    )
    row_a = db.claim_next_task(
        busy_read_cwds=set(),
        busy_write_cwds=set(),
        busy_sessions=set(),
        allowed_runners=["file"],
        worker_pid=os.getpid(),
        bus_dir=bus_dir,
    )
    assert row_a is not None and row_a["id"] == tid_a

    def _enter_chmod(target_dev: int, target_ino: int, old_sha: str, new_sha: str, prep_json: str) -> tuple[str, str]:
        target.chmod(0o600)
        ok, reason = db.transition_file_to_committing(
            tid_a,
            target_dev=target_dev,
            target_ino=target_ino,
            old_sha256=old_sha,
            new_sha256=new_sha,
            prepared_result_json=prep_json,
            bus_dir=bus_dir,
        )
        assert ok, reason
        return "committed", "ok"

    st_a, fs_a, _ec_a, fc_a, _res_a, _fin_a = file_ops.execute_patch_file_atomic(
        task_id=tid_a,
        target_path=str(target),
        request_payload=req_a,
        expected_mutex_key=mutex_key,
        iso_config=iso_cfg,
        protected=protected,
        bus_dir=bus_dir,
        cancel_check=lambda: False,
        timeout_check=lambda: False,
        enter_committing=_enter_chmod,
    )
    assert st_a == "failed"
    assert fs_a == "failed"
    assert fc_a == "file_changed"
    assert target.read_bytes() == content

    # Case B: mutate temp file right before commit -> tmp_identity_mismatch
    target.chmod(0o644)
    req_b = {
        "path": str(target),
        "expected_sha256": _sha256_bytes(content),
        "edits": [{"old_text": "hello", "new_text": "bye", "expected_occurrences": 1}],
        "dry_run": False,
    }
    task_b, _ = db.enqueue_file_task(
        op="patch",
        target_path=str(target),
        request_payload=req_b,
        dry_run=False,
        expected_sha256=req_b["expected_sha256"],
        timeout_seconds=30,
        bus_dir=bus_dir,
    )
    tid_b = str(task_b["id"])
    db.mark_file_task_ready(
        tid_b,
        canonical_root=str(cfg_mod.canonicalize_path(proj)),
        mutex_key=mutex_key,
        bus_dir=bus_dir,
    )
    row_b = db.claim_next_task(
        busy_read_cwds=set(),
        busy_write_cwds=set(),
        busy_sessions=set(),
        allowed_runners=["file"],
        worker_pid=os.getpid(),
        bus_dir=bus_dir,
    )
    assert row_b is not None and row_b["id"] == tid_b

    def _enter_tamper_tmp(target_dev: int, target_ino: int, old_sha: str, new_sha: str, prep_json: str) -> tuple[str, str]:
        ft = db.get_file_task_row(tid_b, bus_dir=bus_dir)
        assert ft is not None and ft["tmp_name"]
        tmp_file = proj / str(ft["tmp_name"])
        tmp_file.write_bytes(b"tampered!\n")
        ok, reason = db.transition_file_to_committing(
            tid_b,
            target_dev=target_dev,
            target_ino=target_ino,
            old_sha256=old_sha,
            new_sha256=new_sha,
            prepared_result_json=prep_json,
            bus_dir=bus_dir,
        )
        assert ok, reason
        return "committed", "ok"

    st_b, fs_b, _ec_b, fc_b, _res_b, _fin_b = file_ops.execute_patch_file_atomic(
        task_id=tid_b,
        target_path=str(target),
        request_payload=req_b,
        expected_mutex_key=mutex_key,
        iso_config=iso_cfg,
        protected=protected,
        bus_dir=bus_dir,
        cancel_check=lambda: False,
        timeout_check=lambda: False,
        enter_committing=_enter_tamper_tmp,
    )
    assert st_b == "failed"
    assert fs_b == "failed"
    assert fc_b == "tmp_identity_mismatch"
    assert target.read_bytes() == content


def test_p1_01_and_p1_03_constants_and_sanitized_env() -> None:
    """P1-01 & P1-03: Maintenance filename constants exist and GCMCP_MAINT_LOCK_FD is stripped from child env."""
    assert cfg_mod.INSTALL_ID_FILENAME == ".gcmcp-install-id"
    assert cfg_mod.MAINT_LOCK_FILENAME == ".gcmcp-maintenance.lock"
    assert cfg_mod.MAINT_COORD_LOCK_FILENAME == ".gcmcp-maint-coord.lock"

    cleaned = build_sanitized_child_env({"PATH": "/usr/bin", "GCMCP_MAINT_LOCK_FD": "42"}, {})
    assert "GCMCP_MAINT_LOCK_FD" not in cleaned
    assert cleaned["PATH"] == "/usr/bin"


def test_p1_04_transition_file_to_committing_checks_timeout_inside_tx(tmp_path: Path) -> None:
    """P1-04: transition_file_to_committing rejects expired tasks using cur_ms inside BEGIN IMMEDIATE."""
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir, enforce_local_fs=False)
    task, _ = db.enqueue_file_task(
        op="patch",
        target_path=str(tmp_path / "f.txt"),
        request_payload={"path": str(tmp_path / "f.txt")},
        dry_run=False,
        timeout_seconds=30,
        bus_dir=bus_dir,
    )
    tid = str(task["id"])
    db.mark_file_task_ready(tid, canonical_root=str(tmp_path), mutex_key=cfg_mod.path_comparison_key(tmp_path), bus_dir=bus_dir)
    db.claim_next_task(
        busy_read_cwds=set(),
        busy_write_cwds=set(),
        busy_sessions=set(),
        allowed_runners=["file"],
        worker_pid=os.getpid(),
        bus_dir=bus_dir,
    )
    with sqlite3.connect(str(bus_dir / "bus.db")) as conn:
        conn.execute("UPDATE file_tasks SET deadline_ms = ? WHERE task_id = ?", (db.now_ms() - 5000, tid))
        conn.commit()

    ok, reason = db.transition_file_to_committing(
        tid,
        target_dev=1,
        target_ino=2,
        old_sha256="a" * 64,
        new_sha256="b" * 64,
        prepared_result_json="{}",
        bus_dir=bus_dir,
    )
    assert ok is False
    assert reason == "timeout"


def test_p1_05_two_step_abort_persist_failure_keeps_tmp_and_queues_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-05: If step-1 complete_file_task fails during _two_step_abort, tmp stays on disk and Worker retries with cleanup_status='pending'."""
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir, enforce_local_fs=False)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    target = proj / "doc.txt"
    content = b"alpha\n"
    target.write_bytes(content)

    iso_cfg = isolation.IsolationConfig(
        max_policy="workspace",
        default_policy="workspace",
        allowed_project_roots=(str(proj),),
    )
    w = worker.GCmcpWorker(
        worker_config=cfg_mod.WorkerConfig(bus_dir=bus_dir, allow_network_fs=True),
        isolation_config=iso_cfg,
    )
    req = {
        "path": str(target),
        "expected_sha256": _sha256_bytes(content),
        "edits": [{"old_text": "alpha", "new_text": "beta", "expected_occurrences": 1}],
        "dry_run": False,
    }
    task, _ = db.enqueue_file_task(
        op="patch",
        target_path=str(target),
        request_payload=req,
        dry_run=False,
        expected_sha256=req["expected_sha256"],
        timeout_seconds=30,
        bus_dir=bus_dir,
    )
    tid = str(task["id"])
    mk = cfg_mod.path_comparison_key(proj)
    db.mark_file_task_ready(tid, canonical_root=str(cfg_mod.canonicalize_path(proj)), mutex_key=mk, bus_dir=bus_dir)
    row = db.claim_next_task(
        busy_read_cwds=set(),
        busy_write_cwds=set(),
        busy_sessions=set(),
        allowed_runners=["file"],
        worker_pid=os.getpid(),
        bus_dir=bus_dir,
    )
    assert row is not None

    monkeypatch.setattr(db, "transition_file_to_committing", lambda *a, **kw: (False, "cancelled"))
    orig_complete = db.complete_file_task
    calls: list[dict[str, Any]] = []

    def _flaky_complete(*args: Any, **kwargs: Any) -> bool:
        calls.append(dict(kwargs))
        if len(calls) == 1:
            raise sqlite3.OperationalError("database is locked")
        return orig_complete(*args, **kwargs)

    monkeypatch.setattr(db, "complete_file_task", _flaky_complete)
    lease = worker.LockLease(w, mutex_key=mk, is_read_only=False, session_key=None)
    w._execute_file_task(row, lease)

    assert len(calls) >= 2
    assert calls[1].get("cleanup_status") == "pending"
    ft = db.get_file_task_row(tid, bus_dir=bus_dir)
    assert ft is not None
    assert ft["cleanup_status"] == "pending"
    assert ft["tmp_name"]
    assert (proj / str(ft["tmp_name"])).exists()


def test_p1_06_recover_file_tasks_respects_readonly_policy(tmp_path: Path) -> None:
    """P1-06: recover_file_tasks under max_policy='readonly' must NOT unlink tmp and marks skipped_unverified."""
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir, enforce_local_fs=False)
    proj = tmp_path / "proj"
    proj.mkdir()
    target = proj / "f.txt"
    target.write_bytes(b"hello\n")
    tmp_name = ".gcmcp-patch-test1234.tmp"
    tmp_file = proj / tmp_name
    tmp_file.write_bytes(b"world\n")
    st = os.lstat(tmp_file)

    task, _ = db.enqueue_file_task(
        op="patch",
        target_path=str(target),
        request_payload={"path": str(target)},
        dry_run=False,
        timeout_seconds=30,
        bus_dir=bus_dir,
    )
    tid = str(task["id"])
    mk = cfg_mod.path_comparison_key(proj)
    db.mark_file_task_ready(tid, canonical_root=str(cfg_mod.canonicalize_path(proj)), mutex_key=mk, bus_dir=bus_dir)
    db.claim_next_task(
        busy_read_cwds=set(),
        busy_write_cwds=set(),
        busy_sessions=set(),
        allowed_runners=["file"],
        worker_pid=os.getpid(),
        bus_dir=bus_dir,
    )
    db.update_file_task_preparing(
        tid,
        canonical_root=str(cfg_mod.canonicalize_path(proj)),
        tmp_name=tmp_name,
        tmp_dev=int(st.st_dev),
        tmp_ino=int(st.st_ino),
        tmp_ctime_ns=int(st.st_ctime_ns),
        tmp_size=int(st.st_size),
        bus_dir=bus_dir,
    )

    ro_cfg = isolation.IsolationConfig(
        max_policy="readonly",
        default_policy="readonly",
        allowed_project_roots=(str(proj),),
    )
    protected = isolation.build_protected_paths(bus_dir=bus_dir, allowed_project_roots=(str(proj),))
    file_ops.recover_file_tasks(ro_cfg, protected, bus_dir=bus_dir)

    assert tmp_file.exists(), "Temp file must NOT be unlinked under max_policy='readonly'"
    ft = db.get_file_task_row(tid, bus_dir=bus_dir)
    assert ft is not None
    assert ft["cleanup_status"] == "skipped_unverified"


def test_p1_07_and_p1_08_maintenance_gate_snapshot_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-07 & P1-08: Blocker snapshot restore works; lsof failure returns probe_failed (fail-closed)."""
    gate = _load_maintenance_gate()
    bus_dir = tmp_path / "bus"
    bin_dir = bus_dir / "bin"
    bin_dir.mkdir(parents=True)
    orig_script = "#!/bin/sh\necho original\n"
    (bin_dir / "gcmcp").write_text(orig_script, encoding="utf-8")
    (bin_dir / "gcmcp").chmod(0o755)

    snap = gate._install_maintenance_blockers(bus_dir)
    assert "offline upgrade in progress" in (bin_dir / "gcmcp").read_text(encoding="utf-8").lower()
    assert (bin_dir / "gcmcp-mcp").exists()

    gate._restore_launcher_snapshot(bus_dir, snap)
    assert (bin_dir / "gcmcp").read_text(encoding="utf-8") == orig_script
    assert not (bin_dir / "gcmcp-mcp").exists()

    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise OSError("lsof unavailable")

    monkeypatch.setattr(subprocess, "run", _boom)
    lock_file = tmp_path / "lock"
    lock_file.write_text("", encoding="utf-8")
    status, pids = gate._detect_non_worker_lock_holders(lock_file, worker_pid=None)
    assert status == "probe_failed"
    assert pids == []


def test_p1_09_bounded_shutdown_budget_in_worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """P1-09: _current_busy_timeout_ms drops to 1ms near deadline and _flush_terminal_retry_queue skips DB past deadline."""
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir, enforce_local_fs=False)
    w = worker.GCmcpWorker(
        worker_config=cfg_mod.WorkerConfig(bus_dir=bus_dir, allow_network_fs=True),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=(str(tmp_path),)),
    )
    w._shutdown.set()
    w._shutdown_deadline = time.monotonic() + 0.01
    assert 1 <= w._current_busy_timeout_ms() <= 20

    w._shutdown_deadline = time.monotonic() - 1.0
    assert (w._shutdown_remaining_ms() or 0) <= 0
    w._terminal_retry_queue.append({"task_id": "t_past", "status": "done"})
    called = False

    def _should_not_call(*_a: Any, **_kw: Any) -> bool:
        nonlocal called
        called = True
        return True

    monkeypatch.setattr(db, "complete_task", _should_not_call)
    w._flush_terminal_retry_queue()
    assert called is False
    assert len(w._terminal_retry_queue) == 1


def test_p2_01_and_p2_02_install_root_readme_vs_control_plane_and_lexical_roots(tmp_path: Path) -> None:
    """P2-01 & P2-02: Install repo README allowed while src/ blocked; symlinked allowed_root validated lexically."""
    bus_dir = tmp_path / "bus"
    bus_dir.mkdir()
    inst_root = tmp_path / "repo"
    (inst_root / "src" / "gcmcp").mkdir(parents=True)
    (inst_root / "README.zh-CN.md").write_text("# hi\n", encoding="utf-8")
    (inst_root / "src" / "gcmcp" / "config.py").write_text("X = 1\n", encoding="utf-8")

    protected = isolation.build_protected_paths(
        bus_dir=bus_dir,
        install_root=inst_root,
        allowed_project_roots=(str(inst_root),),
    )
    readme_key = cfg_mod.path_comparison_key(inst_root / "README.zh-CN.md")
    src_key = cfg_mod.path_comparison_key(inst_root / "src" / "gcmcp" / "config.py")
    dir_key = cfg_mod.path_comparison_key(inst_root)

    assert protected.is_protected_for_file_key(readme_key)[0] is False
    assert protected.is_protected_for_file_key(src_key)[0] is True
    assert protected.is_protected_dir_for_file_key(dir_key)[0] is False

    # P2-02: symlink pointing to bus_dir inside allowed_project_roots is caught
    sym_root = tmp_path / "sym_to_bus"
    sym_root.symlink_to(bus_dir)
    iso_cfg = isolation.IsolationConfig(
        allowed_project_roots=(str(cfg_mod.canonicalize_path(sym_root)),),
        raw_allowed_project_roots=(str(sym_root),),
    )
    status = isolation.validate_file_roots(iso_cfg, protected)
    assert status["enabled"] is False


def test_p2_03_and_p2_04_strict_regex_cursor_and_uv_lock() -> None:
    """P2-03 & P2-04: Trailing newline rejected in sha256/tmp_name, non-canonical base64url cursor rejected, uv.lock synced."""
    assert file_ops.HEX64_RE.fullmatch("a" * 64 + "\n") is None
    assert file_ops.TMP_NAME_RE.fullmatch(".gcmcp-patch-abcd1234.tmp\n") is None
    import asyncio
    args_nl = mcp_server.PatchFileAtomicArgs(
        path="/tmp/x.txt",
        expected_sha256="a" * 64 + "\n",
        edits=[{"old_text": "a", "new_text": "b"}],
    )
    with pytest.raises(ValueError, match="64-character"):
        asyncio.run(mcp_server._handle_patch_file_atomic(args_nl))

    valid_cursor = file_ops.encode_cursor(0, 1, "a" * 64)
    assert file_ops.decode_cursor(valid_cursor) == (0, 1, "a" * 64)
    with pytest.raises(file_ops.FileOpError):
        file_ops.decode_cursor(valid_cursor + "=")
    with pytest.raises(file_ops.FileOpError):
        file_ops.decode_cursor(valid_cursor + "\n")

    raw_bytes = json.dumps({"o": 0, "l": 1, "s": "a" * 64}, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
    if len(b64) % 4 in (2, 3):
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        idx = alphabet.index(b64[-1])
        mutated = b64[:-1] + alphabet[idx ^ 1]
        if mutated != b64:
            with pytest.raises(file_ops.FileOpError):
                file_ops.decode_cursor(mutated)

    repo_root = Path(__file__).resolve().parents[1]
    uv_lock = (repo_root / "uv.lock").read_text(encoding="utf-8")
    assert 'requires-dist = [{ name = "mcp", specifier = ">=1.30.0,<2.0.0" }]' in uv_lock
