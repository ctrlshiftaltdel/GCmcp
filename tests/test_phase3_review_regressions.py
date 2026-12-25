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
    """P1-06: recover_file_tasks under max_policy='readonly' must NOT unlink tmp (while workspace cleans identical fixture)."""
    def _setup_preparing_fixture(sub: str, tmp_name: str) -> tuple[Path, Path, Path, str]:
        bus_dir = tmp_path / f"bus_{sub}"
        db.init_db(bus_dir, enforce_local_fs=False)
        proj = tmp_path / f"proj_{sub}"
        proj.mkdir()
        proj_real = cfg_mod.canonicalize_path(proj)
        proj_st = os.lstat(proj_real)
        target = proj_real / "f.txt"
        target.write_bytes(b"hello\n")
        tmp_bytes = b"world\n"
        tmp_file = proj_real / tmp_name
        tmp_file.write_bytes(tmp_bytes)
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
        mk = cfg_mod.path_comparison_key(proj_real)
        db.mark_file_task_ready(
            tid,
            canonical_root=str(proj_real),
            mutex_key=mk,
            root_dev=int(proj_st.st_dev),
            root_ino=int(proj_st.st_ino),
            parent_dev=int(proj_st.st_dev),
            parent_ino=int(proj_st.st_ino),
            rel_dir_path=".",
            bus_dir=bus_dir,
        )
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
            canonical_root=str(proj_real),
            root_dev=int(proj_st.st_dev),
            root_ino=int(proj_st.st_ino),
            parent_dev=int(proj_st.st_dev),
            parent_ino=int(proj_st.st_ino),
            rel_dir_path=".",
            tmp_name=tmp_name,
            tmp_dev=int(st.st_dev),
            tmp_ino=int(st.st_ino),
            tmp_ctime_ns=int(st.st_ctime_ns),
            tmp_size=int(st.st_size),
            new_sha256=_sha256_bytes(tmp_bytes),
            bus_dir=bus_dir,
        )
        return bus_dir, proj_real, tmp_file, tid

    valid_tmp_name = ".gcmcp.tmp.0123456789abcdef"

    # 1. Under max_policy='readonly', tmp must NOT be unlinked.
    bus_ro, proj_ro, tmp_ro, tid_ro = _setup_preparing_fixture("ro", valid_tmp_name)
    ro_cfg = isolation.IsolationConfig(
        max_policy="readonly",
        default_policy="readonly",
        allowed_project_roots=(str(proj_ro),),
    )
    protected_ro = isolation.build_protected_paths(bus_dir=bus_ro, allowed_project_roots=(str(proj_ro),))
    file_ops.recover_file_tasks(ro_cfg, protected_ro, bus_dir=bus_ro)
    assert tmp_ro.exists(), "Temp file must NOT be unlinked under max_policy='readonly'"
    ft_ro = db.get_file_task_row(tid_ro, bus_dir=bus_ro)
    assert ft_ro is not None
    assert ft_ro["cleanup_status"] == "skipped_unverified"

    # 2. Under max_policy='workspace' on the identical fixture shape, tmp MUST be verified & unlinked.
    bus_ws, proj_ws, tmp_ws, tid_ws = _setup_preparing_fixture("ws", valid_tmp_name)
    ws_cfg = isolation.IsolationConfig(
        max_policy="workspace",
        default_policy="workspace",
        allowed_project_roots=(str(proj_ws),),
    )
    protected_ws = isolation.build_protected_paths(bus_dir=bus_ws, allowed_project_roots=(str(proj_ws),))
    file_ops.recover_file_tasks(ws_cfg, protected_ws, bus_dir=bus_ws)
    assert not tmp_ws.exists(), "Identical verified tmp fixture must be unlinked under max_policy='workspace'"
    ft_ws = db.get_file_task_row(tid_ws, bus_dir=bus_ws)
    assert ft_ws is not None
    assert ft_ws["cleanup_status"] == "cleaned"


def test_p1_07_and_p1_08_maintenance_gate_snapshot_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-07 & P1-08: Blocker snapshot restore covers bus_dir/bin & local_bin; lsof failure returns probe_failed."""
    gate = _load_maintenance_gate()
    bus_dir = tmp_path / "bus"
    bin_dir = bus_dir / "bin"
    local_bin = tmp_path / "local_bin"
    bin_dir.mkdir(parents=True)
    local_bin.mkdir(parents=True)
    orig_script = "#!/bin/sh\necho original\n"
    (bin_dir / "gcmcp").write_text(orig_script, encoding="utf-8")
    (bin_dir / "gcmcp").chmod(0o755)
    fake_venv_mcp = tmp_path / "fake_venv_mcp"
    fake_venv_mcp.write_text("#!/bin/sh\necho venv\n", encoding="utf-8")
    (local_bin / "gcmcp-mcp").symlink_to(fake_venv_mcp)

    snap = gate._install_maintenance_blockers(bus_dir, local_bin=local_bin)
    assert "offline upgrade in progress" in (bin_dir / "gcmcp").read_text(encoding="utf-8").lower()
    assert (bin_dir / "gcmcp-mcp").exists()
    assert not (local_bin / "gcmcp-mcp").is_symlink()
    assert "offline upgrade in progress" in (local_bin / "gcmcp-mcp").read_text(encoding="utf-8").lower()

    gate._restore_launcher_snapshot(bus_dir, snap, local_bin=local_bin)
    assert (bin_dir / "gcmcp").read_text(encoding="utf-8") == orig_script
    assert not (bin_dir / "gcmcp-mcp").exists()
    assert (local_bin / "gcmcp-mcp").is_symlink()
    assert os.readlink(str(local_bin / "gcmcp-mcp")) == str(fake_venv_mcp)
    assert not (local_bin / "gcmcp").exists()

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
    assert file_ops.HEX64_RE.fullmatch("a" * 64) is not None
    assert file_ops.HEX64_RE.fullmatch("a" * 64 + "\n") is None
    assert file_ops.TMP_NAME_RE.fullmatch(".gcmcp.tmp.0123456789abcdef") is not None
    assert file_ops.TMP_NAME_RE.fullmatch(".gcmcp.tmp.0123456789abcdef\n") is None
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

    # Build a valid cursor whose encoded length leaves non-zero trailing padding bits when flipped.
    raw_bytes = json.dumps(
        {"v": 1, "offset": 0, "line": 1, "sha256": "a" * 64},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    assert len(raw_bytes) % 3 != 0, "Need non-multiple-of-3 byte length to exercise trailing padding bits"
    b64 = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
    assert file_ops.decode_cursor(b64) == (0, 1, "a" * 64)
    unpadded = b64.rstrip("=")
    pad_str = "=" * (len(b64) - len(unpadded))
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    idx = alphabet.index(unpadded[-1])
    mutated = unpadded[:-1] + alphabet[idx ^ 1] + pad_str
    assert mutated != b64
    with pytest.raises(file_ops.FileOpError, match="canonical"):
        file_ops.decode_cursor(mutated)

    repo_root = Path(__file__).resolve().parents[1]
    uv_lock = (repo_root / "uv.lock").read_text(encoding="utf-8")
    assert 'requires-dist = [{ name = "mcp", specifier = ">=1.30.0,<2.0.0" }]' in uv_lock


def test_r2_p0_01_gate_exec_isolated_and_exits_127_on_execvp_oserror(tmp_path: Path) -> None:
    """Round 2 P0-1: Gate wrapper runs with -I -S and catches execvp OSError without importing from untrusted cwd."""
    import sys

    marker = tmp_path / "pwned.txt"
    (tmp_path / "traceback.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\n",
        encoding="utf-8",
    )
    (tmp_path / "sitecustomize.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\n",
        encoding="utf-8",
    )
    gate_r, gate_w = os.pipe()
    try:
        os.set_inheritable(gate_r, True)
        os.write(gate_w, b"G")
        os.close(gate_w)
        gate_w = -1
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-c",
                worker._GATE_EXEC_SCRIPT,
                str(gate_r),
                "/nonexistent/gcmcp_missing_binary_xyz",
            ],
            cwd=str(tmp_path),
            env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(tmp_path)},
            pass_fds=(gate_r,),
            capture_output=True,
            timeout=5,
            check=False,
        )
    finally:
        os.close(gate_r)
        if gate_w != -1:
            os.close(gate_w)

    assert proc.returncode == 127
    assert not marker.exists(), "Untrusted cwd module must NEVER be imported by gate wrapper"


def test_r2_p1_01_maintenance_gate_drain_alignment_and_dead_worker(tmp_path: Path) -> None:
    """Round 2 P1-1: Fail-closed when launchd_pid mismatches capabilities; skip drain when dead & worker.lock free."""
    gate = _load_maintenance_gate()
    bus_dir = tmp_path / "bus"
    bus_dir.mkdir()

    # 1. Active launchd_pid with missing capabilities.json -> abort fail-closed.
    act, detail = gate._resolve_live_drain_target(bus_dir, "loaded", 99999, align_timeout=0.05)
    assert act == "abort"
    assert detail is not None

    # 2. Active launchd_pid with mismatched worker_pid -> abort fail-closed.
    (bus_dir / "capabilities.json").write_text(
        json.dumps({"worker_pid": 11111, "worker_started_at": "2026-01-01T00:00:00Z"}),
        encoding="utf-8",
    )
    act2, _ = gate._resolve_live_drain_target(bus_dir, "loaded", 99999, align_timeout=0.05)
    assert act2 == "abort"

    # 3. Active launchd_pid matching capabilities.json -> drain.
    (bus_dir / "capabilities.json").write_text(
        json.dumps({"worker_pid": 99999, "worker_started_at": "2026-01-01T00:00:00Z"}),
        encoding="utf-8",
    )
    act3, started = gate._resolve_live_drain_target(bus_dir, "loaded", 99999, align_timeout=0.05)
    assert act3 == "drain"
    assert started == "2026-01-01T00:00:00Z"

    # 4. Loaded LaunchAgent with dead Worker (launchd_pid=None) and free worker.lock -> skip stale drain.
    act4, started4 = gate._resolve_live_drain_target(bus_dir, "loaded", None, align_timeout=0.05)
    assert act4 == "skip"
    assert started4 is None

    # 5. Loaded LaunchAgent with launchd_pid=None but held worker.lock -> abort fail-closed.
    held_fd = gate._open_flock_ex(bus_dir / "worker.lock", timeout=0.0)
    assert held_fd is not None
    try:
        act5, _ = gate._resolve_live_drain_target(bus_dir, "loaded", None, align_timeout=0.05)
        assert act5 == "abort"
    finally:
        gate._close_flock(held_fd)


def test_r2_p1_02_detect_legacy_venv_processes_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 2 P1-2: _detect_legacy_venv_processes fails closed when /bin/ps errors or exits non-zero."""
    gate = _load_maintenance_gate()

    def _ps_err(*_a: Any, **_kw: Any) -> Any:
        raise OSError("ps failed")

    monkeypatch.setattr(subprocess, "run", _ps_err)
    status, procs = gate._detect_legacy_venv_processes(tmp_path, {os.getpid()})
    assert status == "probe_failed"
    assert procs == []

    def _ps_rc1(*_a: Any, **_kw: Any) -> Any:
        return subprocess.CompletedProcess(["/bin/ps"], 1, stdout="", stderr="err")

    monkeypatch.setattr(subprocess, "run", _ps_rc1)
    status2, procs2 = gate._detect_legacy_venv_processes(tmp_path, {os.getpid()})
    assert status2 == "probe_failed"
    assert procs2 == []


def test_r2_p1_03_ambiguous_keep_tmp_persists_terminal_without_unlinking_tmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 2 P1-3: ambiguous_keep_tmp keeps tmp on disk AND transitions tasks.status out of 'running'."""
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir, enforce_local_fs=False)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    target = proj / "doc.txt"
    content = b"hello\n"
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
        "edits": [{"old_text": "hello", "new_text": "world", "expected_occurrences": 1}],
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

    def _boom_cas(*_a: Any, **_kw: Any) -> Any:
        raise sqlite3.OperationalError("disk I/O error")

    orig_get_ft = db.get_file_task_row
    get_calls = 0

    def _flaky_get_ft(task_id: str, **kw: Any) -> Any:
        nonlocal get_calls
        get_calls += 1
        if get_calls == 2:
            raise sqlite3.OperationalError("disk I/O error on reread")
        return orig_get_ft(task_id, **kw)

    monkeypatch.setattr(db, "transition_file_to_committing", _boom_cas)
    monkeypatch.setattr(db, "get_file_task_row", _flaky_get_ft)

    lease = worker.LockLease(w, mutex_key=mk, is_read_only=False, session_key=None)
    w._execute_file_task(row, lease)

    t_after = db.get_task(tid, bus_dir=bus_dir)
    ft_after = orig_get_ft(tid, bus_dir=bus_dir)
    assert t_after is not None and t_after["status"] == "failed"
    assert t_after["failure_class"] == "io_error"
    assert ft_after is not None and ft_after["cleanup_status"] == "skipped_unverified"
    assert ft_after["tmp_name"]
    assert (proj / str(ft_after["tmp_name"])).exists()
    assert target.read_bytes() == content


def test_r3_p2_01_gate_w_closed_on_prelaunch_cancel_and_popen_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 3 P2-1: gate_r and gate_w are both closed on pre-launch cancel race and Popen exception."""
    import errno as errno_mod

    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir, enforce_local_fs=False)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()

    iso_cfg = isolation.IsolationConfig(
        max_policy="host",
        default_policy="host",
        allowed_project_roots=(str(proj),),
        host_allowed_roots=(str(proj),),
        allow_host_policy=True,
    )

    def _assert_fd_closed(fd: int) -> None:
        with pytest.raises(OSError) as ei:
            os.fstat(fd)
        assert ei.value.errno == errno_mod.EBADF

    orig_pipe = os.pipe

    # Case A: shutdown races right after os.pipe() and before Popen (hits `break` inside try).
    w_a = worker.GCmcpWorker(
        worker_config=cfg_mod.WorkerConfig(bus_dir=bus_dir, allow_network_fs=True),
        isolation_config=iso_cfg,
    )
    row_a, _ = db.enqueue_task(
        prompt="echo hi",
        cwd=str(proj),
        runner="shell",
        mode="full",
        write_policy="host",
        bus_dir=bus_dir,
    )
    claimed_a = db.claim_next_task(
        busy_read_cwds=set(),
        busy_write_cwds=set(),
        busy_sessions=set(),
        allowed_runners=["shell"],
        worker_pid=os.getpid(),
        bus_dir=bus_dir,
    )
    assert claimed_a is not None and claimed_a["id"] == row_a["id"]

    pipes_a: list[tuple[int, int]] = []

    def _pipe_then_shutdown() -> tuple[int, int]:
        r_fd, w_fd = orig_pipe()
        pipes_a.append((r_fd, w_fd))
        w_a._shutdown.set()
        return r_fd, w_fd

    monkeypatch.setattr(os, "pipe", _pipe_then_shutdown)
    w_a.execute_task(claimed_a)
    t_a = db.get_task(str(row_a["id"]), bus_dir=bus_dir)
    assert len(pipes_a) == 1, f"task did not reach os.pipe(): {t_a}"
    _assert_fd_closed(pipes_a[0][0])
    _assert_fd_closed(pipes_a[0][1])
    assert t_a is not None and t_a["status"] == "cancelled"

    # Case B: subprocess.Popen raises OSError.
    w_b = worker.GCmcpWorker(
        worker_config=cfg_mod.WorkerConfig(bus_dir=bus_dir, allow_network_fs=True),
        isolation_config=iso_cfg,
    )
    row_b, _ = db.enqueue_task(
        prompt="echo hi2",
        cwd=str(proj),
        runner="shell",
        mode="full",
        write_policy="host",
        bus_dir=bus_dir,
    )
    claimed_b = db.claim_next_task(
        busy_read_cwds=set(),
        busy_write_cwds=set(),
        busy_sessions=set(),
        allowed_runners=["shell"],
        worker_pid=os.getpid(),
        bus_dir=bus_dir,
    )
    assert claimed_b is not None and claimed_b["id"] == row_b["id"]

    pipes_b: list[tuple[int, int]] = []

    def _pipe_record() -> tuple[int, int]:
        r_fd, w_fd = orig_pipe()
        pipes_b.append((r_fd, w_fd))
        return r_fd, w_fd

    def _popen_boom(*_a: Any, **_kw: Any) -> Any:
        raise OSError("simulated Popen failure")

    monkeypatch.setattr(os, "pipe", _pipe_record)
    monkeypatch.setattr(subprocess, "Popen", _popen_boom)
    w_b.execute_task(claimed_b)
    assert len(pipes_b) == 1
    _assert_fd_closed(pipes_b[0][0])
    _assert_fd_closed(pipes_b[0][1])
    t_b = db.get_task(str(row_b["id"]), bus_dir=bus_dir)
    assert t_b is not None and t_b["status"] == "failed"


def test_r3_p2_02_version_change_pre_mutation_exception_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 3 P2-2: Unexpected exception after unload+blockers and before mutation_started rolls back cleanly."""
    gate = _load_maintenance_gate()
    fake_home = tmp_path / "home"
    local_bin = fake_home / ".local" / "bin"
    local_bin.mkdir(parents=True)
    install_root = tmp_path / "install"
    install_root.mkdir()
    bus_dir = tmp_path / "bus"
    bus_bin = bus_dir / "bin"
    bus_bin.mkdir(parents=True)
    plist_path = fake_home / "Library" / "LaunchAgents" / f"{gate.PLIST_LABEL}.plist"
    plist_path.parent.mkdir(parents=True)

    orig_script = "#!/bin/sh\necho original_v2\n"
    (bus_bin / "gcmcp").write_text(orig_script, encoding="utf-8")
    (bus_bin / "gcmcp").chmod(0o755)
    (local_bin / "gcmcp").symlink_to(bus_bin / "gcmcp")

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setattr(gate, "_launchagent_state", lambda _p: ("loaded", 43210))
    monkeypatch.setattr(gate, "_detect_legacy_venv_processes", lambda _r, _e: ("confirmed_none", []))

    db_calls = 0

    def _flaky_db_status(_b: Path) -> tuple[list[str], list[str], list[str]]:
        nonlocal db_calls
        db_calls += 1
        if db_calls == 1:
            return [], [], []
        raise sqlite3.OperationalError("simulated pre-mutation DB error")

    monkeypatch.setattr(gate, "_db_query_status", _flaky_db_status)

    launchctl_calls: list[list[str]] = []

    def _fake_run(cmd: list[str], *_a: Any, **_kw: Any) -> subprocess.CompletedProcess[str]:
        launchctl_calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)

    rc = gate._run_version_change(
        install_root,
        bus_dir,
        plist_path,
        is_update=False,
        no_restart=False,
    )
    assert rc == 1
    # Original launcher & symlink must be restored (no exit-75 blocker left behind).
    assert (bus_bin / "gcmcp").read_text(encoding="utf-8") == orig_script
    assert (local_bin / "gcmcp").is_symlink()
    assert os.readlink(str(local_bin / "gcmcp")) == str(bus_bin / "gcmcp")
    # LaunchAgent must have been unloaded and reloaded.
    assert any(c[:2] == ["launchctl", "unload"] for c in launchctl_calls)
    assert any(c[:2] == ["launchctl", "load"] for c in launchctl_calls)
    # Dual locks must be released before returning.
    m_fd = gate._open_flock_ex(install_root / gate.MAINT_LOCK_FILENAME, timeout=0.0)
    w_fd = gate._open_flock_ex(bus_dir / "worker.lock", timeout=0.0)
    assert m_fd is not None and w_fd is not None
    gate._close_flock(m_fd)
    gate._close_flock(w_fd)
