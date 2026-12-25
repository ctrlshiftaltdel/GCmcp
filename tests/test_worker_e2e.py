"""End-to-end Worker tests: double-point wakeup, DB commit order, fast cancel, crash recovery, SIGTERM."""

from __future__ import annotations

import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

from gcmcp import config, db, isolation, worker
from gcmcp.runners import RunnerRegistry
from gcmcp.runners.base import (
    BuiltCommand,
    FailureClassification,
    ParsedRunResult,
    PoolType,
    ResolvedExecutionPolicy,
    RunnerCapabilities,
    RunnerPreparationPlan,
    SandboxWriteSpec,
    StreamUpdate,
    TaskSpec,
)
from gcmcp.runners.shell import ShellRunner, ShellStreamParser


class _MockAgentRunner:
    """Fast mock agent runner (pool_type='agent') so desktop notifications & agent-pool wakeup paths are exercised."""

    name = "mock_agent"
    pool_type: PoolType = "agent"

    def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
        pass

    def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
        return RunnerCapabilities(name=self.name, available=True, version="1.0")

    def sensitive_paths(self, env):
        return ()

    def plan_preparation(self, task: TaskSpec, policy: ResolvedExecutionPolicy, task_tmp_dir: Path, env) -> RunnerPreparationPlan:
        return RunnerPreparationPlan(sandbox_write_spec=SandboxWriteSpec(), sensitive_paths=(), child_env=dict(env))

    def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
        pass

    def build_command(self, task: TaskSpec, policy: ResolvedExecutionPolicy, task_tmp_dir: Path, plan: RunnerPreparationPlan) -> BuiltCommand:
        return BuiltCommand(argv=["/bin/bash", "-lc", task.prompt])

    def create_stream_parser(self):
        return ShellStreamParser()

    def classify_failure(self, *, exit_code, parsed, stderr_tail) -> FailureClassification:
        return FailureClassification(failure_class="ok" if exit_code == 0 else "error")


def _make_worker_in_thread(
    bus_dir: Path,
    allowed_root: Path,
    *,
    registry: RunnerRegistry | None = None,
    fallback: float = 5.0,
    heartbeat: float = 0.2,
    caps_interval: float = 60.0,
    max_agent_workers: int = 2,
    enable_notifications: bool = False,
) -> tuple[worker.GCmcpWorker, threading.Thread]:
    wcfg = config.WorkerConfig(
        bus_dir=bus_dir,
        wake_mode="auto",
        fallback_scan_seconds=fallback,
        heartbeat_interval=heartbeat,
        capabilities_interval=caps_interval,
        max_agent_workers=max_agent_workers,
        max_shell_workers=2,
        enable_notifications=enable_notifications,
    )
    icfg = isolation.IsolationConfig(
        default_policy="host",
        max_policy="host",
        allow_host_policy=True,
        allowed_project_roots=(str(allowed_root),),
        host_allowed_roots=(str(allowed_root),),
    )
    w = worker.GCmcpWorker(
        wcfg,
        isolation_config=icfg,
        registry=registry or RunnerRegistry([ShellRunner()]),
        register_signals=False,
        shutdown_grace_seconds=1.5,
    )
    t = threading.Thread(target=w.run_forever, daemon=True)
    t.start()
    # Wait until capabilities.json appears (worker ready).
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if db.read_capabilities(bus_dir=bus_dir) is not None:
            break
        time.sleep(0.02)
    return w, t


def test_double_point_wakeup_with_slow_notification_does_not_stall_same_project(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """P0-3 & P1-7: Using a real agent-pool runner with enable_notifications=True, verify:
    (1) send_notification IS actually called (blocking for 1.5s),
    (2) with max_agent_workers=2, task B on the SAME project starts via 1st wakeup BEFORE notification finishes,
    (3) with max_agent_workers=1, task B on a DIFFERENT project waits for pool slot release (2nd wakeup)
        and still finishes well before the 10s fallback scan."""
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)

    notify_calls = {"count": 0}

    def _slow_notify(*_args, **_kwargs) -> None:
        notify_calls["count"] += 1
        time.sleep(1.5)

    monkeypatch.setattr(worker, "send_notification", _slow_notify)
    reg = RunnerRegistry([ShellRunner(), _MockAgentRunner()])
    w, t = _make_worker_in_thread(
        bus,
        tmp_path,
        registry=reg,
        fallback=10.0,
        max_agent_workers=2,
        enable_notifications=True,
    )
    try:
        t1, _ = db.enqueue_task(runner="mock_agent", prompt="sleep 0.1 && echo first", cwd=str(proj), mode="full", bus_dir=bus)
        t2, _ = db.enqueue_task(runner="mock_agent", prompt="echo second", cwd=str(proj), mode="full", bus_dir=bus)

        t0 = time.monotonic()
        deadline = t0 + 3.0
        while time.monotonic() < deadline:
            r2 = db.get_task(t2["id"], bus_dir=bus)
            if r2 and r2["status"] == "done":
                break
            time.sleep(0.02)
        elapsed = time.monotonic() - t0
        r1 = db.get_task(t1["id"], bus_dir=bus)
        r2 = db.get_task(t2["id"], bus_dir=bus)
        assert r1 and r1["status"] == "done"
        assert r2 and r2["status"] == "done"
        assert notify_calls["count"] >= 1, "send_notification was never called!"
        # Task 2 MUST complete BEFORE task 1's 1.5s slow notification finishes!
        assert elapsed < 1.2, f"Task 2 stalled behind slow notification: elapsed={elapsed:.2f}s"
    finally:
        w.stop()
        t.join(timeout=5.0)

    # Now verify 2nd wakeup point (pool slot release) with max_agent_workers=1 across two projects.
    bus2 = tmp_path / "bus2"
    proj_a = tmp_path / "proj_a"
    proj_b = tmp_path / "proj_b"
    proj_a.mkdir()
    proj_b.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(proj_a), check=True)
    subprocess.run(["git", "init", "-q"], cwd=str(proj_b), check=True)
    notify_calls["count"] = 0

    def _medium_notify(*_args, **_kwargs) -> None:
        notify_calls["count"] += 1
        time.sleep(0.35)

    monkeypatch.setattr(worker, "send_notification", _medium_notify)
    w2, th2 = _make_worker_in_thread(
        bus2,
        tmp_path,
        registry=reg,
        fallback=10.0,
        max_agent_workers=1,
        enable_notifications=True,
    )
    try:
        ta, _ = db.enqueue_task(runner="mock_agent", prompt="echo a", cwd=str(proj_a), mode="full", bus_dir=bus2)
        tb, _ = db.enqueue_task(runner="mock_agent", prompt="echo b", cwd=str(proj_b), mode="full", bus_dir=bus2)
        t0 = time.monotonic()
        deadline = t0 + 4.0
        while time.monotonic() < deadline:
            rb = db.get_task(tb["id"], bus_dir=bus2)
            if rb and rb["status"] == "done":
                break
            time.sleep(0.02)
        elapsed = time.monotonic() - t0
        assert db.get_task(ta["id"], bus_dir=bus2)["status"] == "done"
        assert db.get_task(tb["id"], bus_dir=bus2)["status"] == "done"
        assert notify_calls["count"] >= 1
        assert elapsed < 2.5, f"2nd wakeup point missed (stalled until fallback): {elapsed:.2f}s"
    finally:
        w2.stop()
        th2.join(timeout=5.0)


def test_running_task_fast_cancel_via_wake(tmp_path: Path) -> None:
    """P1-6: cancel_task on a running task wakes Worker & terminates process in < 1.5s."""
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)

    w, t = _make_worker_in_thread(bus, tmp_path, fallback=10.0)
    try:
        t1, _ = db.enqueue_task(runner="shell", prompt="sleep 30", cwd=str(proj), mode="full", bus_dir=bus)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            r = db.get_task(t1["id"], bus_dir=bus)
            if r and r["status"] == "running" and r.get("child_pgid"):
                break
            time.sleep(0.02)

        t0 = time.monotonic()
        res = db.cancel_task(t1["id"], bus_dir=bus)
        assert res["cancelled"] is True and res["was_running"] is True

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            r = db.get_task(t1["id"], bus_dir=bus)
            if r and r["status"] == "cancelled":
                break
            time.sleep(0.02)
        elapsed = time.monotonic() - t0
        r = db.get_task(t1["id"], bus_dir=bus)
        assert r and r["status"] == "cancelled"
        assert elapsed < 1.5, f"Fast cancel took too long: {elapsed:.2f}s"
    finally:
        w.stop()
        t.join(timeout=5.0)


def test_startup_crash_recovery_terminates_live_orphan_pgid(tmp_path: Path) -> None:
    """P0-4: Startup crash recovery must terminate live orphan process groups before marking failed."""
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus)

    # Spawn a detached process group simulating a crashed Worker's surviving child.
    orphan = subprocess.Popen(
        ["/bin/sleep", "60"],
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        orphan_pgid = os.getpgid(orphan.pid)
        t1, _ = db.enqueue_task(runner="shell", prompt="sleep 60", cwd=str(proj), bus_dir=bus)
        claimed = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus)
        assert claimed is not None
        db.set_task_runtime_meta(task_id=claimed["id"], child_pgid=orphan_pgid, bus_dir=bus)

        # Start a new Worker; its startup recovery should kill orphan_pgid and mark t1 failed.
        w, th = _make_worker_in_thread(bus, tmp_path, fallback=5.0)
        try:
            rc = orphan.wait(timeout=4.0)
            assert rc != 0
            after = db.get_task(t1["id"], bus_dir=bus)
            assert after is not None
            assert after["status"] == "failed"
            assert after["failure_class"] == "crash_recovery"
        finally:
            w.stop()
            th.join(timeout=5.0)
    finally:
        if orphan.poll() is None:
            orphan.kill()
            orphan.wait(timeout=2.0)


def test_sigterm_ignoring_grandchild_killed_cleanly_on_cancel(tmp_path: Path) -> None:
    """P0-7: A child/grandchild ignoring SIGTERM is escalated to SIGKILL without hanging pump threads."""
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)

    w, t = _make_worker_in_thread(bus, tmp_path, fallback=10.0)
    try:
        # Trap SIGTERM so only SIGKILL can terminate the process group.
        cmd = "trap '' TERM; sleep 60 & wait"
        t1, _ = db.enqueue_task(runner="shell", prompt=cmd, cwd=str(proj), mode="full", bus_dir=bus)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            r = db.get_task(t1["id"], bus_dir=bus)
            if r and r["status"] == "running" and r.get("child_pgid"):
                break
            time.sleep(0.02)

        time.sleep(0.15)  # allow trap + background sleep to settle
        t0 = time.monotonic()
        db.cancel_task(t1["id"], bus_dir=bus)
        deadline = time.monotonic() + 4.5
        while time.monotonic() < deadline:
            r = db.get_task(t1["id"], bus_dir=bus)
            if r and r["status"] == "cancelled":
                break
            time.sleep(0.05)
        elapsed = time.monotonic() - t0
        r = db.get_task(t1["id"], bus_dir=bus)
        assert r and r["status"] == "cancelled"
        assert elapsed < 4.0, f"SIGKILL escalation took too long: {elapsed:.2f}s"
    finally:
        w.stop()
        t.join(timeout=5.0)


def test_slow_capability_probe_does_not_block_heartbeat(tmp_path: Path) -> None:
    """P1-5: A runner whose probe_capabilities() blocks for 2s must NOT stall the heartbeat thread."""
    bus = tmp_path / "bus"

    class _SlowProbeRunner:
        name = "slow"
        pool_type: PoolType = "agent"

        def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
            pass

        def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
            time.sleep(2.0)
            return RunnerCapabilities(name="slow", available=False, error="timeout")

        def sensitive_paths(self, env):
            return ()

        def plan_preparation(self, task: TaskSpec, policy: ResolvedExecutionPolicy, task_tmp_dir: Path, env) -> RunnerPreparationPlan:
            return RunnerPreparationPlan(sandbox_write_spec=SandboxWriteSpec(), sensitive_paths=(), child_env=dict(env))

        def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
            pass

        def build_command(self, task: TaskSpec, policy: ResolvedExecutionPolicy, task_tmp_dir: Path, plan: RunnerPreparationPlan) -> BuiltCommand:
            return BuiltCommand(argv=["/bin/true"])

        def create_stream_parser(self):
            raise NotImplementedError

        def classify_failure(self, *, exit_code, parsed, stderr_tail) -> FailureClassification:
            return FailureClassification(failure_class="ok")

    w, t = _make_worker_in_thread(
        bus,
        tmp_path,
        registry=RunnerRegistry([ShellRunner(), _SlowProbeRunner()]),
        heartbeat=0.15,
        caps_interval=60.0,
    )
    try:
        hb1 = db.read_capabilities(bus_dir=bus)["heartbeat_at"]
        time.sleep(0.4)
        hb2 = db.read_capabilities(bus_dir=bus)["heartbeat_at"]
        assert hb2 != hb1
    finally:
        w.stop()
        t.join(timeout=5.0)


def test_db_terminal_commit_failure_recovers_without_permanent_mutex_deadlock(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """P0-3: Transient DB failure during complete_task retries and never wedges project mutex."""
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)

    orig_complete = db.complete_task
    calls = {"n": 0}

    def _flaky_complete(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] <= 2:
            raise RuntimeError("simulated transient SQLITE_BUSY")
        return orig_complete(*args, **kwargs)

    monkeypatch.setattr(db, "complete_task", _flaky_complete)
    w, t = _make_worker_in_thread(bus, tmp_path, fallback=5.0)
    try:
        t1, _ = db.enqueue_task(runner="shell", prompt="echo ok1", cwd=str(proj), mode="full", bus_dir=bus)
        t2, _ = db.enqueue_task(runner="shell", prompt="echo ok2", cwd=str(proj), mode="full", bus_dir=bus)

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            r2 = db.get_task(t2["id"], bus_dir=bus)
            if r2 and r2["status"] == "done":
                break
            time.sleep(0.05)

        r1 = db.get_task(t1["id"], bus_dir=bus)
        r2 = db.get_task(t2["id"], bus_dir=bus)
        assert r1 and r1["status"] == "done"
        assert r2 and r2["status"] == "done"
        assert calls["n"] >= 3
    finally:
        w.stop()
        t.join(timeout=5.0)


def test_worker_sigterm_4_stage_shutdown_with_long_running_task(tmp_path: Path) -> None:
    """P0-1 & P0-4: Real Worker subprocess with an active sleep 60 task exits cleanly in < 5s on SIGTERM."""
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)

    env = {
        **os.environ,
        "GCMCP_BUS_DIR": str(bus),
        "GCMCP_WAKE_MODE": "auto",
        "GCMCP_FALLBACK_SCAN_SECONDS": "10.0",
        "GCMCP_DEFAULT_WRITE_POLICY": "host",
        "GCMCP_MAX_WRITE_POLICY": "host",
        "GCMCP_ALLOW_HOST_POLICY": "1",
        "GCMCP_ALLOWED_PROJECT_ROOTS": str(tmp_path),
        "GCMCP_HOST_ALLOWED_ROOTS": str(tmp_path),
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", "gcmcp.worker"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if db.read_capabilities(bus_dir=bus) is not None:
                break
            time.sleep(0.05)
        assert db.read_capabilities(bus_dir=bus) is not None

        t1, _ = db.enqueue_task(runner="shell", prompt="sleep 60", cwd=str(proj), mode="full", bus_dir=bus)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            r = db.get_task(t1["id"], bus_dir=bus)
            if r and r["status"] == "running" and r.get("child_pgid"):
                break
            time.sleep(0.05)

        t0 = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=5.0)
        elapsed = time.monotonic() - t0
        assert proc.returncode == 0
        assert elapsed < 4.5, f"4-stage shutdown exceeded SLA: {elapsed:.2f}s"

        r = db.get_task(t1["id"], bus_dir=bus)
        assert r is not None and r["status"] == "cancelled"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)


def test_worker_idle_sigterm_exits_fast(tmp_path: Path) -> None:
    """Idle Worker exits promptly (< 500ms) on SIGTERM."""
    bus = tmp_path / "bus"
    env = {
        **os.environ,
        "GCMCP_BUS_DIR": str(bus),
        "GCMCP_WAKE_MODE": "auto",
        "GCMCP_FALLBACK_SCAN_SECONDS": "10.0",
        "GCMCP_DEFAULT_WRITE_POLICY": "workspace",
        "GCMCP_MAX_WRITE_POLICY": "workspace",
        "GCMCP_ALLOWED_PROJECT_ROOTS": str(tmp_path),
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", "gcmcp.worker"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if db.read_capabilities(bus_dir=bus) is not None:
                break
            time.sleep(0.05)
        assert db.read_capabilities(bus_dir=bus) is not None

        t0 = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=3.0)
        elapsed = time.monotonic() - t0
        assert proc.returncode == 0
        assert elapsed < 0.5, f"Idle SIGTERM took too long: {elapsed:.3f}s"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)


def test_orphan_pgid_cleanup_fail_safe_on_ps_failure_and_start_time_mismatch(monkeypatch) -> None:
    """P1-R2-2: _terminate_orphan_pgid fails safe on ps errors and rejects PID-reused start-time mismatches."""
    orphan = subprocess.Popen(
        ["/bin/sleep", "60"],
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        pgid = os.getpgid(orphan.pid)
        # 1. Start-time mismatch (>60s stale) must NOT kill the live process group.
        assert worker._terminate_orphan_pgid(pgid, started_at="2020-01-01T00:00:00.000+00:00") is False
        assert orphan.poll() is None

        # 2. If process verification fails (returns None), fail safe (do NOT kill).
        orig_probe = worker._probe_pgid_processes
        monkeypatch.setattr(worker, "_probe_pgid_processes", lambda _pgid: None)
        assert worker._terminate_orphan_pgid(pgid, started_at=db.utc_now_iso()) is False
        assert orphan.poll() is None

        # 3. Restore real probe: matching started_at terminates orphan cleanly.
        monkeypatch.setattr(worker, "_probe_pgid_processes", orig_probe)
        assert worker._terminate_orphan_pgid(pgid, started_at=db.utc_now_iso(), grace_seconds=0.5) is True
        rc = orphan.wait(timeout=3.0)
        assert rc != 0
    finally:
        if orphan.poll() is None:
            orphan.kill()
            orphan.wait(timeout=2.0)

