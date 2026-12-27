"""Tests for operational hardening, observability, and read-only CLI lock/SQLite support (Batches 1-4)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import platform
import shutil
import sqlite3
import subprocess
import sys
import time
import pytest

from gcmcp import cli, config, db, isolation, mcp_server, worker
from gcmcp.runners.shell import verify_readonly_shell_command


def _load_script_module(name: str, rel_path: str):
    script_path = Path(__file__).resolve().parent.parent / rel_path
    spec = importlib.util.spec_from_file_location(name, script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Batch 1: Unified Prune Policy
# ---------------------------------------------------------------------------

def test_prune_defaults_unified(monkeypatch: pytest.MonkeyPatch) -> None:
    for k in ("GCMCP_PRUNE_KEEP_DAYS", "GCMCP_PRUNE_KEEP_MIN", "GCMCP_PRUNE_MAX_TASKS"):
        monkeypatch.delenv(k, raising=False)
    cfg = config.WorkerConfig.from_env()
    assert cfg.prune_keep_days == config.DEFAULT_PRUNE_KEEP_DAYS == 7
    assert cfg.prune_keep_min == config.DEFAULT_PRUNE_KEEP_MIN == 50
    assert cfg.prune_max_tasks == config.DEFAULT_PRUNE_MAX_TASKS == 5000

    monkeypatch.setenv("GCMCP_PRUNE_KEEP_DAYS", "14")
    monkeypatch.setenv("GCMCP_PRUNE_KEEP_MIN", "25")
    monkeypatch.setenv("GCMCP_PRUNE_MAX_TASKS", "2000")
    cfg2 = config.WorkerConfig.from_env()
    assert cfg2.prune_keep_days == 14
    assert cfg2.prune_keep_min == 25
    assert cfg2.prune_max_tasks == 2000

    # Clamp lower/upper bounds
    monkeypatch.setenv("GCMCP_PRUNE_MAX_TASKS", "999999")
    assert config.WorkerConfig.from_env().prune_max_tasks == 100000
    monkeypatch.setenv("GCMCP_PRUNE_MAX_TASKS", "0")
    assert config.WorkerConfig.from_env().prune_max_tasks == 0


def test_maintenance_gate_preserves_prune_env_keys(tmp_path: Path) -> None:
    gate = _load_script_module("maintenance_gate_test_b1", "scripts/maintenance_gate.py")
    for key in (
        "GCMCP_PRUNE_KEEP_DAYS",
        "GCMCP_PRUNE_KEEP_MIN",
        "GCMCP_PRUNE_MAX_TASKS",
        "GCMCP_PRUNE_INTERVAL",
    ):
        assert key in gate.PRESERVE_ENV_KEYS

    plist_path = tmp_path / "com.local.gcmcp.worker.plist"
    existing = {
        "Label": "com.local.gcmcp.worker",
        "EnvironmentVariables": {
            "GCMCP_PRUNE_KEEP_DAYS": "10",
            "GCMCP_PRUNE_KEEP_MIN": "80",
            "GCMCP_PRUNE_MAX_TASKS": "3000",
            "GCMCP_PRUNE_INTERVAL": "7200",
        },
    }
    plist_path.write_bytes(plistlib.dumps(existing))
    bus_dir = tmp_path / "bus"
    bus_dir.mkdir()
    repo_root = Path(__file__).resolve().parent.parent
    gate._write_plist_atomic(repo_root, bus_dir, plist_path)
    written = plistlib.loads(plist_path.read_bytes())
    env_vars = written["EnvironmentVariables"]
    assert env_vars["GCMCP_PRUNE_KEEP_DAYS"] == "10"
    assert env_vars["GCMCP_PRUNE_KEEP_MIN"] == "80"
    assert env_vars["GCMCP_PRUNE_MAX_TASKS"] == "3000"
    assert env_vars["GCMCP_PRUNE_INTERVAL"] == "7200"


def test_prune_tasks_max_tasks_and_protections(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    db.init_db(bus)

    # Create 6 terminal tasks (recent) + 1 running task + 1 pending-cleanup file task
    ids: list[str] = []
    for i in range(6):
        t, _ = db.enqueue_task(runner="shell", prompt=f"echo {i}", cwd=str(proj), bus_dir=bus)
        claimed = db.claim_next_task(bus_dir=bus)
        assert claimed is not None and claimed["id"] == t["id"]
        db.complete_task(task_id=t["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
        ids.append(t["id"])

    # Make the oldest 2 tasks 10 days old so keep_days=7 catches them too
    old_ts = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat(timespec="milliseconds")
    with db._db_conn(bus) as conn:
        conn.execute("UPDATE tasks SET created_at = ? WHERE id IN (?, ?);", (old_ts, ids[0], ids[1]))

    # Add a running task (older timestamp) - must NEVER be pruned
    t_run, _ = db.enqueue_task(runner="shell", prompt="sleep 10", cwd=str(proj), bus_dir=bus)
    db.claim_next_task(bus_dir=bus)
    with db._db_conn(bus) as conn:
        conn.execute("UPDATE tasks SET created_at = ? WHERE id = ?;", (old_ts, t_run["id"]))

    # Dry-run with keep_min=2, max_tasks=3, keep_days=7
    dry = db.prune_tasks(keep_days=7, keep_min=2, max_tasks=3, dry_run=True, bus_dir=bus)
    assert dry["max_tasks"] == 3
    assert dry["keep_days"] == 7
    assert dry["keep_min"] == 2
    assert dry["deleted_tasks"] == 3  # 6 done tasks + 1 running = 7 rows; idx>=3 and done => 3 tasks

    real = db.prune_tasks(keep_days=7, keep_min=2, max_tasks=3, dry_run=False, bus_dir=bus)
    assert real["deleted_tasks"] == 3
    assert real["max_tasks"] == 3
    remaining = db.list_tasks(limit=20, bus_dir=bus)
    rem_ids = {r["id"] for r in remaining}
    assert t_run["id"] in rem_ids
    assert len(remaining) == 4


def test_cli_clean_defaults_and_max_tasks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    monkeypatch.setenv("GCMCP_BUS_DIR", str(bus))
    with pytest.raises(SystemExit) as exc:
        cli.main(["clean", "--dry-run"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "retention=7d" in out
    assert "keep_min=50" in out
    assert "max_tasks=5000" in out

    with pytest.raises(SystemExit) as exc2:
        cli.main(["clean", "--dry-run", "--max-tasks", "123"])
    assert exc2.value.code == 0
    assert "max_tasks=123" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Batch 2: Sandbox Per-Task Cache Env Injection
# ---------------------------------------------------------------------------

def test_apply_sandbox_cache_env_policies(tmp_path: Path) -> None:
    task_tmp = tmp_path / "task_tmp"
    task_tmp.mkdir()
    orig_os_env = dict(os.environ)

    # 1. workspace / readonly -> injects UV_CACHE_DIR & XDG_CACHE_HOME
    for pol in ("readonly", "workspace"):
        env = {"HOME": "/Users/fake", "PATH": "/usr/bin"}
        worker._apply_sandbox_cache_env(env, effective_write_policy=pol, task_tmp_dir=task_tmp)
        assert env["UV_CACHE_DIR"] == str(task_tmp / "uv-cache")
        assert env["XDG_CACHE_HOME"] == str(task_tmp / "xdg-cache")
        assert Path(env["UV_CACHE_DIR"]).is_dir()
        assert Path(env["XDG_CACHE_HOME"]).is_dir()
        assert env["HOME"] == "/Users/fake"
        assert "XDG_CONFIG_HOME" not in env
        assert "GH_CONFIG_DIR" not in env
        assert "CODEX_HOME" not in env

    # 2. explicit non-empty values are preserved; blank strings are overridden
    env_custom = {"UV_CACHE_DIR": "/custom/uv", "XDG_CACHE_HOME": "   "}
    worker._apply_sandbox_cache_env(env_custom, effective_write_policy="workspace", task_tmp_dir=task_tmp)
    assert env_custom["UV_CACHE_DIR"] == "/custom/uv"
    assert env_custom["XDG_CACHE_HOME"] == str(task_tmp / "xdg-cache")

    # 3. host policy -> untouched
    env_host = {"PATH": "/usr/bin"}
    worker._apply_sandbox_cache_env(env_host, effective_write_policy="host", task_tmp_dir=task_tmp)
    assert "UV_CACHE_DIR" not in env_host
    assert "XDG_CACHE_HOME" not in env_host

    # 4. never mutates os.environ
    assert dict(os.environ) == orig_os_env


def test_worker_shell_task_gets_writable_cache_dirs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    db.init_db(bus)
    monkeypatch.delenv("UV_CACHE_DIR", raising=False)
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)

    monkeypatch.setattr(
        isolation,
        "wrap_command_with_isolation",
        lambda argv, **kwargs: (list(argv), None),
    )
    monkeypatch.setattr(
        isolation,
        "check_isolation_backend_ready",
        lambda policy, cfg: None,
    )
    cfg = config.WorkerConfig(bus_dir=bus)
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allow_host_policy=False,
        allowed_project_roots=(str(proj),),
    )
    w = worker.GCmcpWorker(cfg, isolation_config=iso_cfg)
    monkeypatch.setattr(w, "_reverify_runner_cwd_identity", lambda *a, **kw: None)
    t, _ = db.enqueue_task(
        runner="shell",
        prompt='printf "%s|%s" "$UV_CACHE_DIR" "$XDG_CACHE_HOME" && touch "$UV_CACHE_DIR/ok" "$XDG_CACHE_HOME/ok"',
        cwd=str(proj),
        mode="workspace",
        bus_dir=bus,
    )
    claimed = db.claim_next_task(bus_dir=bus)
    assert claimed is not None and claimed["id"] == t["id"]
    w.execute_task(claimed)
    done = db.get_task(t["id"], bus_dir=bus)
    assert done is not None and done["status"] == "done" and done["exit_code"] == 0
    parts = (done["summary"] or "").split("|")
    assert len(parts) == 2
    assert parts[0].endswith("/uv-cache")
    assert parts[1].endswith("/xdg-cache")


# ---------------------------------------------------------------------------
# Batch 3: Queue Observability, gh Pre-Flags, Hints & strict_read_only
# ---------------------------------------------------------------------------

def test_gh_readonly_pre_flags_and_hints() -> None:
    # Allowed gh forms
    for cmd in (
        "gh pr view 123",
        "gh -R ctrlshiftaltdel/GCmcp run watch 12345",
        "gh --repo ctrlshiftaltdel/GCmcp pr checks 42 --watch",
        "gh --repo=ctrlshiftaltdel/GCmcp issue list",
        "gh -R owner.name/repo_1.2 workflow view ci.yml",
    ):
        ok, reason = verify_readonly_shell_command(cmd)
        assert ok is True, f"expected ok for {cmd!r}, got {reason}"
        assert reason is None

    # Rejected gh forms
    for bad in (
        "gh -R",
        "gh -R badslug pr view 1",
        "gh -R ../evil pr view 1",
        "gh -R -owner/repo pr view 1",
        "gh --repo=owner/repo/extra pr view 1",
        "gh --hostname github.com pr view 1",
        "gh -R owner/repo pr merge 1",
        "gh -R owner/repo",
    ):
        ok, reason = verify_readonly_shell_command(bad)
        assert ok is False, f"expected reject for {bad!r}"
        assert reason

    # Actionable hint for inline env var prefix (even with slashes in path!)
    ok_env, reason_env = verify_readonly_shell_command("XDG_CACHE_HOME=/tmp/x git status")
    assert ok_env is False
    assert reason_env is not None
    assert "UV_CACHE_DIR/XDG_CACHE_HOME" in reason_env

    # Actionable hint for shell operators
    ok_pipe, reason_pipe = verify_readonly_shell_command("git log -n 5 | head -n 2")
    assert ok_pipe is False
    assert reason_pipe is not None
    assert "single command" in reason_pipe


def test_run_host_command_strict_read_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    db.init_db(bus)
    monkeypatch.setenv("GCMCP_BUS_DIR", str(bus))

    # 1. strict_read_only=True rejects unverified command without enqueuing
    with pytest.raises(ValueError, match="strict_read_only rejected command"):
        asyncio.run(
            mcp_server.run_host_command(
                command="git status | head -n 1",
                cwd=str(proj),
                read_only=True,
                strict_read_only=True,
                wait_seconds=0,
            )
        )
    assert db.list_tasks(limit=10, bus_dir=bus) == []

    # 2. strict_read_only=True accepts verified command
    res_ok = asyncio.run(
        mcp_server.run_host_command(
            command="gh -R owner/repo pr view 1",
            cwd=str(proj),
            read_only=True,
            strict_read_only=True,
            wait_seconds=0,
        )
    )
    assert res_ok["mode"] == "read_only"
    assert res_ok["read_only"] is True
    assert res_ok["read_only_downgraded"] is False

    # 3. strict_read_only=False preserves downgrade behavior
    res_dg = asyncio.run(
        mcp_server.run_host_command(
            command="XDG_CACHE_HOME=/tmp/x git status",
            cwd=str(proj),
            read_only=True,
            strict_read_only=False,
            wait_seconds=0,
        )
    )
    assert res_dg["mode"] == "workspace"
    assert res_dg["read_only_downgraded"] is True
    assert "UV_CACHE_DIR/XDG_CACHE_HOME" in (res_dg["read_only_reason"] or "")


def test_queue_wait_run_seconds_and_blocking_diagnosis(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    db.init_db(bus)

    # 1. project_write_lock: writer running, next task pending on same project
    t_w1, _ = db.enqueue_task(runner="shell", prompt="echo w1", cwd=str(proj), mode="workspace", bus_dir=bus)
    db.claim_next_task(bus_dir=bus)
    t_w2, _ = db.enqueue_task(runner="shell", prompt="echo w2", cwd=str(proj), mode="workspace", bus_dir=bus)
    reason, blocker = db.inspect_pending_task_block(t_w2["id"], bus_dir=bus)
    assert reason == "project_write_lock"
    assert blocker == t_w1["id"]

    # Format response exposes queue_wait_seconds, run_seconds, blocked_reason, blocking_task_id
    resp = mcp_server._format_task_response(t_w2, bus_dir=bus)
    assert resp["queue_wait_seconds"] is not None and resp["queue_wait_seconds"] >= 0.0
    assert resp["run_seconds"] is None
    assert resp["blocked_reason"] == "project_write_lock"
    assert resp["blocking_task_id"] == t_w1["id"]

    # Finish w1 -> claim w2 -> complete w2
    db.complete_task(task_id=t_w1["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
    db.claim_next_task(bus_dir=bus)
    db.complete_task(task_id=t_w2["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
    done_w2 = db.get_task(t_w2["id"], bus_dir=bus)
    assert done_w2 is not None
    resp_done = mcp_server._format_task_response(done_w2, bus_dir=bus)
    assert resp_done["queue_wait_seconds"] is not None
    assert resp_done["run_seconds"] is not None
    assert resp_done["blocked_reason"] is None
    assert resp_done["blocking_task_id"] is None

    # 2. project_read_lock & writer_waiting
    t_r1, _ = db.enqueue_task(runner="shell", prompt="ls", cwd=str(proj), mode="read_only", read_only=True, bus_dir=bus)
    db.claim_next_task(bus_dir=bus)
    t_w3, _ = db.enqueue_task(runner="shell", prompt="echo w3", cwd=str(proj), mode="workspace", bus_dir=bus)
    t_r2, _ = db.enqueue_task(runner="shell", prompt="pwd", cwd=str(proj), mode="read_only", read_only=True, bus_dir=bus)
    assert db.inspect_pending_task_block(t_w3["id"], bus_dir=bus) == ("project_read_lock", t_r1["id"])
    assert db.inspect_pending_task_block(t_r2["id"], bus_dir=bus) == ("writer_waiting", t_w3["id"])
    db.complete_task(task_id=t_r1["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
    db.cancel_task(t_w3["id"], bus_dir=bus)
    db.cancel_task(t_r2["id"], bus_dir=bus)

    # 3. session_lock on separate projects/read_only
    db.register_session_binding("sess-obs-1", "codex", str(proj), policy_domain="restricted", bus_dir=bus)
    t_s1, _ = db.enqueue_task(runner="codex", prompt="p1", cwd=str(proj), mode="read_only", session_id="sess-obs-1", bus_dir=bus)
    db.claim_next_task(bus_dir=bus)
    t_s2, _ = db.enqueue_task(runner="codex", prompt="p2", cwd=str(proj), mode="read_only", session_id="sess-obs-1", bus_dir=bus)
    assert db.inspect_pending_task_block(t_s2["id"], bus_dir=bus) == ("session_lock", t_s1["id"])
    db.complete_task(task_id=t_s1["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
    db.cancel_task(t_s2["id"], bus_dir=bus)

    # 4. file_presolve & file_presolve_barrier
    t_f1, _ = db.enqueue_file_task(
        op="patch",
        target_path=str(proj / "a.txt"),
        request_payload={"op": "patch", "path": str(proj / "a.txt")},
        dry_run=False,
        bus_dir=bus,
    )
    t_after, _ = db.enqueue_task(runner="shell", prompt="ls", cwd=str(proj), mode="read_only", read_only=True, bus_dir=bus)
    assert db.inspect_pending_task_block(t_f1["id"], bus_dir=bus) == ("file_presolve", None)
    assert db.inspect_pending_task_block(t_after["id"], bus_dir=bus) == ("file_presolve_barrier", t_f1["id"])


# ---------------------------------------------------------------------------
# Batch 4: launcher.py Read-Only Shared Lock & Read-Only SQLite Status
# ---------------------------------------------------------------------------

def _make_fake_target_script(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def test_launcher_readonly_shared_lock_and_fail_closed(tmp_path: Path) -> None:
    src_launcher = Path(__file__).resolve().parent.parent / "scripts" / "launcher.py"
    inst_root = tmp_path / "inst"
    (inst_root / "scripts").mkdir(parents=True)
    (inst_root / ".venv" / "bin").mkdir(parents=True)
    launcher_path = inst_root / "scripts" / "launcher.py"
    shutil.copy2(src_launcher, launcher_path)

    lock_file = inst_root / ".gcmcp-maintenance.lock"
    lock_file.write_text("", encoding="utf-8")

    # Fake .venv/bin/python verifies that LOCK_EX fails (because LOCK_SH is inherited across exec!)
    _make_fake_target_script(
        inst_root / ".venv" / "bin" / "python",
        """
import fcntl, os, sys
lock_path = sys.argv[-1]
fd_env = os.environ.get("GCMCP_MAINT_LOCK_FD")
assert fd_env and fd_env.isdigit(), f"missing lock fd env: {fd_env}"
fd = os.open(lock_path, os.O_RDONLY)
try:
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print("LOCK_EX_UNEXPECTEDLY_SUCCEEDED")
        sys.exit(99)
    except BlockingIOError:
        print("LOCK_SH_ACTIVE")
        sys.exit(0)
finally:
    os.close(fd)
""",
    )

    # 1. Read-only subcommand succeeds even when install_root is 0o555 (no write perm!)
    os.chmod(inst_root, 0o555)
    try:
        env = dict(os.environ)
        env["GCMCP_WORKER_CHILD"] = "1"
        proc = subprocess.run(
            [sys.executable, "-I", "-S", str(launcher_path), "cli", "doctor", str(lock_file)],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout} stderr={proc.stderr}"
        assert "LOCK_SH_ACTIVE" in proc.stdout
    finally:
        os.chmod(inst_root, 0o700)

    # 2. When LOCK_EX is held, read-only subcommand exits 75 immediately without executing target
    ex_fd = os.open(str(lock_file), os.O_RDWR)
    try:
        fcntl.flock(ex_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        proc2 = subprocess.run(
            [sys.executable, "-I", "-S", str(launcher_path), "cli", "status", str(lock_file)],
            env=dict(os.environ),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert proc2.returncode == 75
        assert "LOCK_SH_ACTIVE" not in proc2.stdout
    finally:
        os.close(ex_fd)

    # 3. Missing lock file inside GCMCP_WORKER_CHILD=1 fails closed without creating file
    lock_file.unlink()
    env_child = dict(os.environ)
    env_child["GCMCP_WORKER_CHILD"] = "1"
    proc3 = subprocess.run(
        [sys.executable, "-I", "-S", str(launcher_path), "cli", "logs", str(lock_file)],
        env=env_child,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc3.returncode == 75
    assert not lock_file.exists()

    # 4. Symlink lock file is rejected fail-closed
    real_other = tmp_path / "other.lock"
    real_other.write_text("", encoding="utf-8")
    lock_file.symlink_to(real_other)
    proc4 = subprocess.run(
        [sys.executable, "-I", "-S", str(launcher_path), "cli", "doctor", str(lock_file)],
        env=env_child,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc4.returncode == 75
    lock_file.unlink()

    # 5. Maintenance subcommand inside GCMCP_WORKER_CHILD=1 is still refused
    proc5 = subprocess.run(
        [sys.executable, "-I", "-S", str(launcher_path), "cli", "update"],
        env=env_child,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc5.returncode == 2


def test_readonly_sqlite_list_tasks_and_status_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    db.init_db(bus)
    t, _ = db.enqueue_task(runner="shell", prompt="echo hi", cwd=str(proj), bus_dir=bus)

    # Keep a live WAL connection open (simulating active Worker) so -shm exists
    with db._db_conn(bus) as _live_conn:
        os.chmod(bus, 0o555)
        try:
            tasks = db.list_tasks(limit=10, bus_dir=bus, read_only_conn=True)
            assert len(tasks) == 1
            assert tasks[0]["id"] == t["id"]

            monkeypatch.setenv("GCMCP_BUS_DIR", str(bus))
            rc = cli._cmd_status(10, None, None)
            assert rc == 0
            assert t["id"] in capsys.readouterr().out
        finally:
            os.chmod(bus, 0o700)

    # Verify _cmd_status handles sqlite3.OperationalError cleanly
    def _raise_op(*args, **kwargs):
        raise sqlite3.OperationalError("unable to open database file")

    monkeypatch.setenv("GCMCP_BUS_DIR", str(bus))
    monkeypatch.setattr(db, "list_tasks", _raise_op)
    rc_err = cli._cmd_status(10, None, None)
    assert rc_err == 1
    assert "Cannot read task database in read-only mode" in capsys.readouterr().err


@pytest.mark.skipif(platform.system() != "Darwin" or not shutil.which("sandbox-exec"), reason="macOS sandbox-exec required")
def test_readonly_cli_under_real_seatbelt_stage5(tmp_path: Path) -> None:
    """Verify doctor/status/logs succeed under real macOS Seatbelt denying writes to bus_dir."""
    # Skip if already inside a nested Seatbelt sandbox where sandbox-exec cannot nest
    probe = subprocess.run(
        ["sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        pytest.skip("nested sandbox-exec unavailable in current environment")

    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    db.init_db(bus)
    (bus / "logs" / "worker.log").write_text("worker started\n", encoding="utf-8")
    db.enqueue_task(runner="shell", prompt="echo sb", cwd=str(proj), bus_dir=bus)

    repo_root = Path(__file__).resolve().parent.parent
    launcher_path = repo_root / "scripts" / "launcher.py"
    venv_python = repo_root / ".venv" / "bin" / "python"
    if not venv_python.is_file() or not (repo_root / ".gcmcp-maintenance.lock").is_file():
        pytest.skip("repo .venv or .gcmcp-maintenance.lock not present")

    bus_real = os.path.realpath(str(bus))
    repo_real = os.path.realpath(str(repo_root))
    profile = (
        f'(version 1)(allow default)'
        f'(deny file-write* (subpath "{bus_real}"))'
        f'(deny file-write* (subpath "{repo_real}"))'
    )
    env = dict(os.environ)
    env["GCMCP_BUS_DIR"] = bus_real
    env["GCMCP_WORKER_CHILD"] = "1"

    # Keep a live WAL connection open (simulating active Worker)
    with db._db_conn(bus) as _live_conn:
        for subcmd in (["doctor", "--json"], ["status"], ["logs", "-n", "5"]):
            proc = subprocess.run(
                [
                    "sandbox-exec",
                    "-p",
                    profile,
                    sys.executable,
                    "-I",
                    "-S",
                    str(launcher_path),
                    "cli",
                    *subcmd,
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            assert proc.returncode == 0, f"subcmd={subcmd} rc={proc.returncode} out={proc.stdout} err={proc.stderr}"
