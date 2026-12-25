"""Phase 3 E2E tests: Worker file_ops lifecycle, presolve barrier, crash recovery, shutdown/gate_r/gate_w, pruning & MCP E2E."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import threading
import time

import pytest

from gcmcp import config, db, file_ops, isolation, mcp_server, worker
from gcmcp.runners import RunnerRegistry
from gcmcp.runners.shell import ShellRunner


def _make_git_proj(root: Path, name: str = "proj") -> Path:
    proj = root / name
    proj.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    return proj


# --- FILE-E2E: MCP -> presolve -> Worker -> read_file_slice & patch_file_atomic ---


def test_worker_and_mcp_file_tools_e2e_and_presolve_barrier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FILE-WAIT-01, FILE-PRESOLVE-02..03, FILE-REAUTH-01, FILE-DISPATCH-03: Full E2E read & patch through MCP + Worker."""
    root = config.canonicalize_path(tmp_path)
    proj = _make_git_proj(root, "proj")
    bus_dir = root / "bus"
    bus_dir.mkdir()
    db.init_db(bus_dir)
    monkeypatch.setenv("GCMCP_BUS_DIR", str(bus_dir))

    target = proj / "hello.txt"
    target.write_text("line1\nline2\nline3\n", encoding="utf-8")

    wcfg = config.WorkerConfig(
        bus_dir=bus_dir,
        wake_mode="auto",
        fallback_scan_seconds=1.0,
        heartbeat_interval=0.2,
        capabilities_interval=60.0,
        max_agent_workers=1,
        max_shell_workers=2,
        max_file_workers=2,
    )
    icfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allow_host_policy=False,
        allowed_project_roots=(str(proj),),
    )
    w = worker.GCmcpWorker(
        wcfg,
        isolation_config=icfg,
        registry=RunnerRegistry([ShellRunner()]),
        shutdown_grace_seconds=1.0,
    )
    th = threading.Thread(target=w.run_forever, daemon=True)
    th.start()
    try:
        # Wait for worker capabilities heartbeat
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            caps = db.read_capabilities(bus_dir=bus_dir)
            if caps and isinstance(caps.get("file_tools"), dict) and caps["file_tools"].get("enabled"):
                break
            time.sleep(0.03)
        caps = db.read_capabilities(bus_dir=bus_dir)
        assert caps is not None
        assert caps["file_tools"]["read_enabled"] is True
        assert caps["file_tools"]["patch_enabled"] is True

        # 1. MCP read_file_slice E2E (sync wait)
        r_read = asyncio.run(
            mcp_server.read_file_slice(
                path=str(target),
                start_line=1,
                max_lines=2,
                wait_seconds=10,
            )
        )
        assert r_read["status"] == "done"
        assert r_read["file_result"]["content"] == "line1\nline2\n"
        assert r_read["file_result"]["eof"] is False
        assert r_read["file_result"]["next_cursor"] is not None
        sha_before = r_read["file_result"]["sha256"]

        # 2. MCP patch_file_atomic E2E (sync wait)
        r_patch = asyncio.run(
            mcp_server.patch_file_atomic(
                path=str(target),
                expected_sha256=sha_before,
                edits=[{"old_text": "line2", "new_text": "LINE_TWO"}],
                dry_run=False,
                wait_seconds=10,
            )
        )
        assert r_patch["status"] == "done"
        assert r_patch["file_result"]["applied"] is True
        assert target.read_text(encoding="utf-8") == "line1\nLINE_TWO\nline3\n"

        # 3. FILE-REAUTH-01: Out-of-root path rejected at Worker execution (never reads outside allowed_project_roots)
        outside = root / "outside_secret.txt"
        outside.write_text("top secret\n", encoding="utf-8")
        r_out = asyncio.run(
            mcp_server.read_file_slice(
                path=str(outside),
                wait_seconds=10,
            )
        )
        assert r_out["status"] == "failed"
        assert r_out["failure_class"] == "policy_denied"
    finally:
        w.stop()
        th.join(timeout=5.0)


# --- FILE-RECOVERY-06..10, FILE-CRASH-01..03, FILE-CRASH-TMP-UNBOUND-01, FILE-TERMINAL-04..05 ---


def test_recover_file_tasks_all_crash_states_and_orphan_isolation(tmp_path: Path) -> None:
    """FILE-RECOVERY-06..10 & FILE-CRASH-01..03 & FILE-CRASH-TMP-UNBOUND-01: Startup file crash recovery reconciles every state safely."""
    root = config.canonicalize_path(tmp_path)
    proj = _make_git_proj(root, "proj")
    bus_dir = root / "bus"
    bus_dir.mkdir()
    db.init_db(bus_dir)
    mkey = config.path_comparison_key(proj)
    proj_st = proj.stat()

    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allowed_project_roots=(str(proj),),
    )
    protected = isolation.build_protected_paths(bus_dir=bus_dir, runners=[ShellRunner()], install_root=root / "inst")

    def _insert_file_task(
        *,
        op: str,
        target: Path,
        task_status: str,
        file_state: str,
        old_sha: str | None = None,
        new_sha: str | None = None,
        tmp_name: str | None = None,
        tmp_dev: int | None = None,
        tmp_ino: int | None = None,
        tmp_ctime_ns: int | None = None,
        tmp_size: int | None = None,
        target_dev: int | None = None,
        target_ino: int | None = None,
    ) -> str:
        t, _ = db.enqueue_file_task(
            op=op,
            target_path=str(target),
            request_payload={"op": op, "path": str(target), "nonce": time.time_ns()},
            dry_run=False,
            expected_sha256=old_sha,
            bus_dir=bus_dir,
        )
        tid = t["id"]
        p_st = target.parent.stat()
        with sqlite3.connect(str(db.get_db_path(bus_dir))) as conn:
            conn.execute(
                "UPDATE tasks SET status = ?, mutex_key = ?, started_at = created_at WHERE id = ?;",
                (task_status, mkey, tid),
            )
            conn.execute(
                """
                UPDATE file_tasks
                SET file_state = ?, canonical_root = ?, root_dev = ?, root_ino = ?,
                    parent_dev = ?, parent_ino = ?, rel_dir_path = ?,
                    tmp_name = ?, tmp_dev = ?, tmp_ino = ?, tmp_ctime_ns = ?, tmp_size = ?,
                    target_dev = ?, target_ino = ?, old_sha256 = ?, new_sha256 = ?
                WHERE task_id = ?;
                """,
                (
                    file_state,
                    str(proj),
                    proj_st.st_dev,
                    proj_st.st_ino,
                    p_st.st_dev,
                    p_st.st_ino,
                    ".",
                    tmp_name,
                    tmp_dev,
                    tmp_ino,
                    tmp_ctime_ns,
                    tmp_size,
                    target_dev,
                    target_ino,
                    old_sha,
                    new_sha,
                    tid,
                ),
            )
            conn.commit()
        return tid

    # Case 1: In-flight `reading` task -> failed/crash_recovery; excluded from list_running_tasks & recover_orphaned_tasks!
    f_read = proj / "r.txt"
    f_read.write_text("r\n", encoding="utf-8")
    tid_read = _insert_file_task(op="read", target=f_read, task_status="running", file_state="reading")
    assert db.list_running_tasks(bus_dir=bus_dir) == []
    assert db.recover_orphaned_tasks(bus_dir=bus_dir) == []

    # Case 2: `preparing` patch with bound tmp -> unlinks tmp, cleanup_status='cleaned', failed/crash_recovery
    f_bound = proj / "bound.txt"
    f_bound.write_text("old\n", encoding="utf-8")
    tmp_bound = proj / ".gcmcp.tmp.0123456789abcdef"
    tmp_bound_bytes = b"new_bound\n"
    tmp_bound.write_bytes(tmp_bound_bytes)
    st_b = tmp_bound.stat()
    tid_bound = _insert_file_task(
        op="patch",
        target=f_bound,
        task_status="running",
        file_state="preparing",
        old_sha=hashlib.sha256(b"old\n").hexdigest(),
        new_sha=hashlib.sha256(tmp_bound_bytes).hexdigest(),
        tmp_name=tmp_bound.name,
        tmp_dev=st_b.st_dev,
        tmp_ino=st_b.st_ino,
        tmp_ctime_ns=st_b.st_ctime_ns,
        tmp_size=st_b.st_size,
    )

    # Case 3: `preparing` patch with UNBOUND tmp (tmp_name present, no tmp_dev/tmp_ino) -> refuses blind unlink!
    f_unbound = proj / "unbound.txt"
    f_unbound.write_text("old\n", encoding="utf-8")
    tmp_unbound = proj / ".gcmcp.tmp.fedcba9876543210"
    tmp_unbound.write_bytes(b"keep me\n")
    tid_unbound = _insert_file_task(
        op="patch",
        target=f_unbound,
        task_status="running",
        file_state="preparing",
        old_sha=hashlib.sha256(b"old\n").hexdigest(),
        tmp_name=tmp_unbound.name,
        tmp_dev=None,
        tmp_ino=None,
    )

    # Case 4: `committing` patch where target already has (tmp_dev, tmp_ino, tmp_size, new_sha256) -> reconciles to done/ok!
    f_done = proj / "committed.txt"
    new_bytes = b"committed_content\n"
    f_done.write_bytes(new_bytes)
    st_done = f_done.stat()
    tid_done = _insert_file_task(
        op="patch",
        target=f_done,
        task_status="running",
        file_state="committing",
        old_sha=hashlib.sha256(b"before\n").hexdigest(),
        new_sha=hashlib.sha256(new_bytes).hexdigest(),
        tmp_name=".gcmcp.tmp.1111111111111111",
        tmp_dev=st_done.st_dev,
        tmp_ino=st_done.st_ino,
        tmp_ctime_ns=st_done.st_ctime_ns - 1000,  # ctime_ns differs after rename — MUST still reconcile!
        tmp_size=st_done.st_size,
    )

    # Case 5: `committing` patch where target matches NEITHER old nor new -> outcome_unknown!
    f_unk = proj / "unknown.txt"
    f_unk.write_bytes(b"mutated_by_someone_else\n")
    tid_unk = _insert_file_task(
        op="patch",
        target=f_unk,
        task_status="running",
        file_state="committing",
        old_sha=hashlib.sha256(b"before\n").hexdigest(),
        new_sha=hashlib.sha256(b"expected_after\n").hexdigest(),
        tmp_name=".gcmcp.tmp.2222222222222222",
        tmp_dev=1,
        tmp_ino=2,
        tmp_ctime_ns=3,
        tmp_size=99,
    )

    stats = file_ops.recover_file_tasks(
        iso_cfg,
        protected,
        bus_dir=bus_dir,
    )
    assert stats["recovered_inflight"] == 3
    assert stats["recovered_committing"] == 2

    r_read = db.get_task_with_file_result(tid_read, bus_dir=bus_dir)
    assert r_read is not None and r_read["status"] == "failed" and r_read["failure_class"] == "crash_recovery"

    r_bound = db.get_task_with_file_result(tid_bound, bus_dir=bus_dir)
    assert r_bound is not None and r_bound["status"] == "failed" and r_bound["failure_class"] == "crash_recovery"
    assert r_bound["file_result"]["cleanup_status"] == "cleaned"
    assert not tmp_bound.exists()

    r_unbound = db.get_task_with_file_result(tid_unbound, bus_dir=bus_dir)
    assert r_unbound is not None and r_unbound["status"] == "failed"
    assert r_unbound["file_result"]["cleanup_status"] == "skipped_unverified"
    assert tmp_unbound.exists()  # NEVER blindly unlinked!

    r_done = db.get_task_with_file_result(tid_done, bus_dir=bus_dir)
    assert r_done is not None and r_done["status"] == "done" and r_done["failure_class"] == "ok"
    assert r_done["file_result"]["applied"] is True

    r_unk = db.get_task_with_file_result(tid_unk, bus_dir=bus_dir)
    assert r_unk is not None and r_unk["status"] == "failed" and r_unk["failure_class"] == "outcome_unknown"


# --- FILE-PRUNE-03: SQL-level retention protection for file_tasks ---


def test_prune_tasks_protects_pending_cleanup_file_tasks(tmp_path: Path) -> None:
    """FILE-PRUNE-03: prune_tasks() never deletes file_tasks with cleanup_status='pending'."""
    root = config.canonicalize_path(tmp_path)
    proj = _make_git_proj(root, "proj")
    bus_dir = root / "bus"
    db.init_db(bus_dir)

    def _make_old_file_task(suffix: str, fc: str, fstate: str, cleanup: str) -> str:
        t, _ = db.enqueue_file_task(
            op="patch",
            target_path=str(proj / f"{suffix}.txt"),
            request_payload={"op": "patch", "path": str(proj / f"{suffix}.txt")},
            dry_run=False,
            bus_dir=bus_dir,
        )
        db.complete_file_task(
            t["id"],
            status="done" if fc == "ok" else "failed",
            file_state=fstate,
            exit_code=0 if fc == "ok" else 1,
            failure_class=fc,
            summary=suffix,
            result_dict={"op": "patch", "applied": fc == "ok"},
            cleanup_status=cleanup,
            bus_dir=bus_dir,
        )
        # Backdate finished_at/created_at to 2020
        with sqlite3.connect(str(db.get_db_path(bus_dir))) as conn:
            conn.execute(
                "UPDATE tasks SET finished_at = '2020-01-01T00:00:00+00:00', created_at = '2020-01-01T00:00:00+00:00' WHERE id = ?;",
                (t["id"],),
            )
            conn.commit()
        return t["id"]

    tid_normal = _make_old_file_task("normal", "ok", "applied", "cleaned")
    tid_pending_cleanup = _make_old_file_task("pending_clean", "runtime_error", "failed", "pending")

    res = db.prune_tasks(keep_days=7, keep_min=0, max_tasks=0, dry_run=False, bus_dir=bus_dir)
    assert res["deleted_tasks"] == 1
    assert db.get_task(tid_normal, bus_dir=bus_dir) is None
    assert db.get_task(tid_pending_cleanup, bus_dir=bus_dir) is not None


# --- FILE-SHUTDOWN-03..08: Supervised exec gate_r/gate_w + GCMCP_WORKER_CHILD=1 + fast SIGTERM ---


def test_supervised_launch_injects_worker_child_env_and_fast_sigterm_shutdown(tmp_path: Path) -> None:
    """FILE-SHUTDOWN-03..08: All tasks (including host) get GCMCP_WORKER_CHILD=1 via gate_r/gate_w, and idle Worker exits fast on SIGTERM."""
    root = config.canonicalize_path(tmp_path)
    proj = _make_git_proj(root, "proj")
    bus_dir = root / "bus"
    bus_dir.mkdir()
    db.init_db(bus_dir)

    # 1. Verify host shell task runs through supervised exec and receives GCMCP_WORKER_CHILD=1
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner()]),
    )
    t, _ = db.enqueue_task(
        runner="shell",
        prompt='echo "CHILD_FLAG=$GCMCP_WORKER_CHILD"',
        cwd=str(proj),
        mode="full",
        write_policy="host",
        bus_dir=bus_dir,
    )
    claimed = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)
    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None and row["status"] == "done"
    assert "CHILD_FLAG=1" in (row["summary"] or "")

    # 2. Subprocess Worker idle SIGTERM fast exit (<2.0s including Python teardown) using unique set_wakeup_fd
    env = dict(os.environ)
    env["GCMCP_BUS_DIR"] = str(bus_dir)
    env["GCMCP_ALLOWED_PROJECT_ROOTS"] = str(proj)
    env["GCMCP_FALLBACK_SCAN_SECONDS"] = "30"
    env.pop("GCMCP_WORKER_CHILD", None)
    proc = subprocess.Popen(
        [sys.executable, "-m", "gcmcp.worker"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        # Wait until capabilities.json appears (worker is in main loop)
        dl = time.monotonic() + 5.0
        while time.monotonic() < dl and db.read_capabilities(bus_dir=bus_dir) is None:
            time.sleep(0.05)
        assert proc.poll() is None

        t0 = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=4.0)
        elapsed = time.monotonic() - t0
        assert rc == 0
        assert elapsed < 2.0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)


# --- FILE-BARRIER-05: queued file writer blocks later pending tasks ---


def test_queued_file_writer_barrier_blocks_later_tasks_on_same_project(tmp_path: Path) -> None:
    """FILE-BARRIER-05: A queued file writer (file_state='queued', mutex_key=NULL) prevents later tasks from jumping ahead."""
    root = config.canonicalize_path(tmp_path)
    proj = _make_git_proj(root, "proj")
    bus_dir = root / "bus"
    db.init_db(bus_dir)

    # Enqueue a file patch writer -> starts in file_state='queued', mutex_key=NULL
    t_pre, _ = db.enqueue_file_task(
        op="patch",
        target_path=str(proj / "a.txt"),
        request_payload={"op": "patch", "path": str(proj / "a.txt")},
        dry_run=False,
        bus_dir=bus_dir,
    )

    # Enqueue a later shell writer on the same project
    t_shell, _ = db.enqueue_task(
        runner="shell",
        prompt="echo after",
        cwd=str(proj),
        mode="workspace",
        bus_dir=bus_dir,
    )

    # While queued file writer exists, claim_next_task MUST conservatively hold back t_shell!
    assert db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir) is None

    # Once t_pre is promoted to ready (with resolved mutex_key) and completed, t_shell claims cleanly
    ok = db.mark_file_task_ready(
        t_pre["id"],
        canonical_root=str(proj),
        mutex_key=config.path_comparison_key(proj),
        bus_dir=bus_dir,
    )
    assert ok is True
    c_file = db.claim_next_task(allowed_runners=["file"], bus_dir=bus_dir)
    assert c_file is not None and c_file["id"] == t_pre["id"]
    db.complete_file_task(
        c_file["id"],
        status="done",
        file_state="applied",
        exit_code=0,
        failure_class="ok",
        summary="done",
        result_dict={"op": "patch", "applied": True},
        bus_dir=bus_dir,
    )
    c_shell = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir)
    assert c_shell is not None and c_shell["id"] == t_shell["id"]
