"""Tests for operational hardening, observability, and read-only CLI lock/SQLite support (Batches 1-4)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import fcntl
import importlib.util
import os
from pathlib import Path
import plistlib
import platform
import shutil
import sqlite3
import subprocess
import sys
import threading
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


def _seatbelt_available() -> bool:
    if platform.system() != "Darwin" or not shutil.which("sandbox-exec"):
        return False
    probe = subprocess.run(
        ["sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
        capture_output=True,
        text=True,
        check=False,
    )
    return probe.returncode == 0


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
    (proj / ".git").mkdir()
    db.init_db(bus)

    # Create 6 terminal tasks + 1 running task + 1 terminal pending-cleanup file task
    ids: list[str] = []
    for i in range(6):
        t, _ = db.enqueue_task(runner="shell", prompt=f"echo {i}", cwd=str(proj), bus_dir=bus)
        claimed = db.claim_next_task(bus_dir=bus)
        assert claimed is not None and claimed["id"] == t["id"]
        db.complete_task(task_id=t["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
        ids.append(t["id"])

    # Real terminal file task with cleanup_status='pending' (must NEVER be pruned)
    t_pending_cleanup, _ = db.enqueue_file_task(
        op="patch",
        target_path=str(proj / "a.txt"),
        request_payload={"op": "patch", "path": str(proj / "a.txt")},
        dry_run=False,
        bus_dir=bus,
    )
    db.complete_file_task(
        t_pending_cleanup["id"],
        status="failed",
        file_state="failed",
        exit_code=1,
        failure_class="io_error",
        summary="pending cleanup",
        result_dict=db.build_default_file_result(
            op="patch",
            path=str(proj / "a.txt"),
            dry_run=False,
            file_state="failed",
            cleanup_status="pending",
            ok=False,
            applied=False,
        ),
        cleanup_status="pending",
        bus_dir=bus,
    )

    # Running task (older timestamp) - must NEVER be pruned
    t_run, _ = db.enqueue_task(runner="shell", prompt="sleep 10", cwd=str(proj), bus_dir=bus)
    db.claim_next_task(bus_dir=bus)

    # Make the oldest 2 done tasks, the running task, and the pending-cleanup task 10 days old
    old_ts = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat(timespec="milliseconds")
    with db._db_conn(bus) as conn:
        conn.execute(
            "UPDATE tasks SET created_at = ? WHERE id IN (?, ?, ?, ?);",
            (old_ts, ids[0], ids[1], t_run["id"], t_pending_cleanup["id"]),
        )

    # 1. Age-only with max_tasks=0: deletes only the 2 old done tasks; protects running & pending-cleanup
    dry_age = db.prune_tasks(keep_days=7, keep_min=0, max_tasks=0, dry_run=True, bus_dir=bus)
    assert dry_age["max_tasks"] == 0
    assert dry_age["deleted_tasks"] == 2

    # 2. keep_min > max_tasks: keep_min=5 protects the 5 newest rows even when max_tasks=2
    dry_kmin = db.prune_tasks(keep_days=0, keep_min=5, max_tasks=2, dry_run=True, bus_dir=bus)
    # Total rows = 8; newest 5 protected (ids[2..5] + one more); remaining 3 are old (ids[0], ids[1], running/pending)
    # Only terminal non-pending-cleanup outside newest 5 are pruned: at most 1..2 done tasks
    assert dry_kmin["deleted_tasks"] <= 2

    # 3. Count-only (keep_days=0, keep_min=2, max_tasks=3): deletes oldest 3 done tasks, preserves running & pending-cleanup
    dry_cnt = db.prune_tasks(keep_days=0, keep_min=2, max_tasks=3, dry_run=True, bus_dir=bus)
    assert dry_cnt["deleted_tasks"] == 3

    real = db.prune_tasks(keep_days=7, keep_min=2, max_tasks=3, dry_run=False, bus_dir=bus)
    assert real["deleted_tasks"] == 3
    assert real["max_tasks"] == 3
    remaining = db.list_tasks(limit=20, bus_dir=bus)
    rem_ids = {r["id"] for r in remaining}
    assert t_run["id"] in rem_ids
    assert t_pending_cleanup["id"] in rem_ids
    assert len(remaining) == 5


def test_cli_clean_defaults_and_max_tasks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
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

def test_apply_sandbox_cache_env_policies_and_security(tmp_path: Path) -> None:
    task_tmp = tmp_path / "task_tmp"
    task_tmp.mkdir(mode=0o700)
    st = os.stat(task_tmp)
    identity = (st.st_dev, st.st_ino)
    orig_os_env = dict(os.environ)

    # 1. workspace / readonly -> injects UV_CACHE_DIR & XDG_CACHE_HOME with verified identity
    for pol in ("readonly", "workspace"):
        env = {"HOME": "/Users/fake", "PATH": "/usr/bin"}
        worker._apply_sandbox_cache_env(
            env,
            effective_write_policy=pol,
            task_tmp_dir=task_tmp,
            task_tmp_identity=identity,
        )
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
    worker._apply_sandbox_cache_env(
        env_custom,
        effective_write_policy="workspace",
        task_tmp_dir=task_tmp,
        task_tmp_identity=identity,
    )
    assert env_custom["UV_CACHE_DIR"] == "/custom/uv"
    assert env_custom["XDG_CACHE_HOME"] == str(task_tmp / "xdg-cache")

    # 3. host policy -> untouched
    env_host = {"PATH": "/usr/bin"}
    worker._apply_sandbox_cache_env(env_host, effective_write_policy="host", task_tmp_dir=task_tmp)
    assert "UV_CACHE_DIR" not in env_host
    assert "XDG_CACHE_HOME" not in env_host

    # 4. Identity mismatch (parent replaced) -> fail-closed IsolationError
    with pytest.raises(isolation.IsolationError, match="identity mismatch"):
        worker._apply_sandbox_cache_env(
            {},
            effective_write_policy="workspace",
            task_tmp_dir=task_tmp,
            task_tmp_identity=(st.st_dev, st.st_ino + 999999),
        )

    # 5. Missing parent dir is NOT recreated (fail-closed)
    missing_dir = tmp_path / "missing_parent" / "task_tmp"
    with pytest.raises(isolation.IsolationError):
        worker._apply_sandbox_cache_env({}, effective_write_policy="workspace", task_tmp_dir=missing_dir)
    assert not missing_dir.parent.exists()

    # 6. Symlink cache subdir is rejected fail-closed
    sym_parent = tmp_path / "sym_parent"
    sym_parent.mkdir(mode=0o700)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (sym_parent / "uv-cache").symlink_to(elsewhere)
    with pytest.raises(isolation.IsolationError, match="symlink"):
        worker._apply_sandbox_cache_env({}, effective_write_policy="workspace", task_tmp_dir=sym_parent)

    # 7. never mutates os.environ
    assert dict(os.environ) == orig_os_env


def test_worker_shell_task_gets_writable_cache_dirs_unit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    db.init_db(bus)
    monkeypatch.delenv("UV_CACHE_DIR", raising=False)
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.setattr(isolation, "wrap_command_with_isolation", lambda argv, **kwargs: (list(argv), None))
    monkeypatch.setattr(isolation, "check_isolation_backend_ready", lambda policy, cfg: None)

    cfg = config.WorkerConfig(bus_dir=bus)
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allow_host_policy=False,
        allowed_project_roots=(str(proj),),
    )
    w = worker.GCmcpWorker(cfg, isolation_config=iso_cfg)
    monkeypatch.setattr(w, "_reverify_runner_cwd_identity", lambda *a, **kw: None)

    probe_cmd = (
        'printf "%s|%s" "$UV_CACHE_DIR" "$XDG_CACHE_HOME" '
        '&& touch "$UV_CACHE_DIR/ok" "$XDG_CACHE_HOME/ok"'
    )
    t, _ = db.enqueue_task(runner="shell", prompt=probe_cmd, cwd=str(proj), mode="workspace", bus_dir=bus)
    claimed = db.claim_next_task(bus_dir=bus)
    assert claimed is not None and claimed["id"] == t["id"]
    w.execute_task(claimed)
    done = db.get_task(t["id"], bus_dir=bus)
    assert done is not None and done["status"] == "done" and done["exit_code"] == 0, f"done={done}"
    parts = (done["summary"] or "").split("|")
    assert len(parts) == 2
    assert parts[0].endswith("/uv-cache")
    assert parts[1].endswith("/xdg-cache")

    # Cache dir creation failure aborts fail-closed without launching subprocess
    def _boom(*args, **kwargs):
        raise isolation.IsolationError("simulated cache dir tamper")

    monkeypatch.setattr(worker, "_apply_sandbox_cache_env", _boom)
    t_fail, _ = db.enqueue_task(runner="shell", prompt="echo SHOULD_NOT_RUN", cwd=str(proj), mode="workspace", bus_dir=bus)
    c_fail = db.claim_next_task(bus_dir=bus)
    assert c_fail is not None
    w.execute_task(c_fail)
    d_fail = db.get_task(t_fail["id"], bus_dir=bus)
    assert d_fail is not None and d_fail["status"] == "failed" and d_fail["failure_class"] == "policy_denied"
    assert "SHOULD_NOT_RUN" not in (d_fail["summary"] or "")


@pytest.mark.skipif(platform.system() != "Darwin" or not shutil.which("sandbox-exec"), reason="macOS sandbox-exec required")
def test_worker_shell_task_gets_writable_cache_dirs_real_seatbelt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not _seatbelt_available():
        pytest.skip("nested sandbox-exec unavailable in current environment")

    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    db.init_db(bus)
    monkeypatch.delenv("UV_CACHE_DIR", raising=False)
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)

    cfg = config.WorkerConfig(bus_dir=bus)
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allow_host_policy=False,
        allowed_project_roots=(str(proj),),
    )
    w = worker.GCmcpWorker(cfg, isolation_config=iso_cfg)

    # 1. workspace mode under real Seatbelt: cache dirs writable, bus_dir write denied
    probe_cmd = (
        'printf "%s|%s" "$UV_CACHE_DIR" "$XDG_CACHE_HOME" '
        '&& touch "$UV_CACHE_DIR/ok" "$XDG_CACHE_HOME/ok" '
        f'&& ! touch "{bus}/should_fail" 2>/dev/null'
    )
    t, _ = db.enqueue_task(runner="shell", prompt=probe_cmd, cwd=str(proj), mode="workspace", bus_dir=bus)
    claimed = db.claim_next_task(bus_dir=bus)
    assert claimed is not None and claimed["id"] == t["id"]
    w.execute_task(claimed)
    done = db.get_task(t["id"], bus_dir=bus)
    assert done is not None and done["status"] == "done" and done["exit_code"] == 0, f"done={done}"
    parts = (done["summary"] or "").split("|")
    assert len(parts) == 2
    assert parts[0].endswith("/uv-cache")
    assert parts[1].endswith("/xdg-cache")
    assert not (bus / "should_fail").exists()

    # 2. readonly policy under real Seatbelt: cache dirs still writable, project write denied
    ro_cmd = (
        'touch "$UV_CACHE_DIR/ro_ok" "$XDG_CACHE_HOME/ro_ok" '
        f'&& ! touch "{proj}/ro_blocked" 2>/dev/null && echo RO_CACHE_OK'
    )
    t_ro, _ = db.enqueue_task(
        runner="shell",
        prompt=ro_cmd,
        cwd=str(proj),
        mode="workspace",
        write_policy="readonly",
        bus_dir=bus,
    )
    c_ro = db.claim_next_task(bus_dir=bus)
    assert c_ro is not None and c_ro["id"] == t_ro["id"]
    w.execute_task(c_ro)
    d_ro = db.get_task(t_ro["id"], bus_dir=bus)
    assert d_ro is not None and d_ro["status"] == "done" and "RO_CACHE_OK" in (d_ro["summary"] or "")
    assert not (proj / "ro_blocked").exists()


# ---------------------------------------------------------------------------
# Batch 3: Queue Observability, gh Pre-Flags, Hints & strict_read_only
# ---------------------------------------------------------------------------

def test_gh_readonly_pre_flags_and_hints() -> None:
    # Allowed gh forms (including subcommand-specific & bundled short flags)
    for cmd in (
        "gh pr view 123",
        "gh -R ctrlshiftaltdel/GCmcp run watch 12345",
        "gh --repo ctrlshiftaltdel/GCmcp pr checks 42 --watch",
        "gh --repo=ctrlshiftaltdel/GCmcp issue list",
        "gh -R owner.name/repo_1.2 workflow view ci.yml",
        "gh pr view 123 -R owner/repo",
        "gh pr list -Sworkflow",
        "gh run list -w ci.yml",
        "gh run list -wci.yml",
        "gh run list -aw ci.yml",
        "gh workflow view ci.yml -rnew",
        "gh pr list -dSworkflow",
        "gh pr view 123 -cRowner/web",
    ):
        ok, reason = verify_readonly_shell_command(cmd)
        assert ok is True, f"expected ok for {cmd!r}, got {reason}"
        assert reason is None

    # Rejected gh forms (including --web / -w, combined short flags, and ambiguous -- terminator)
    for bad in (
        "gh -R",
        "gh -R badslug pr view 1",
        "gh -R ../evil pr view 1",
        "gh -R -owner/repo pr view 1",
        "gh --repo=owner/repo/extra pr view 1",
        "gh --hostname github.com pr view 1",
        "gh -R owner/repo pr merge 1",
        "gh -R owner/repo",
        "gh pr view 123 --web",
        "gh -R owner/repo pr view 123 --web",
        "gh -R owner/repo pr view 123 -w",
        "gh pr list -w",
        "gh pr view 123 -cw",
        "gh run list --web",
        "gh workflow view ci.yml -yw",
        "gh pr list --search -- --web",
        "gh pr view 123 --repo=owner/repo/extra",
        "gh pr view 123 -Rbadslug",
        "gh pr view 123 -cRbadslug",
        "gh pr view 123 -cR badslug",
        "gh pr view 123 -cR",
        "gh pr list --search -S --web",
        "gh pr list --search -S -w",
        "gh pr list --search -S -Rbadslug",
    ):
        ok, reason = verify_readonly_shell_command(bad)
        assert ok is False, f"expected reject for {bad!r}"
        assert reason

    # Actionable hint for inline env var prefix with secret value REDACTED
    secret = "ghp_SUPER_SECRET_TOKEN_987654"
    ok_env, reason_env = verify_readonly_shell_command(f"GH_TOKEN={secret} git status")
    assert ok_env is False
    assert reason_env is not None
    assert "GH_TOKEN=<redacted>" in reason_env
    assert secret not in reason_env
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
    (proj / ".git").mkdir()
    db.init_db(bus)
    monkeypatch.setenv("GCMCP_BUS_DIR", str(bus))

    # 1. strict_read_only=True ALONE (without read_only=True) rejects non-allowlisted command without enqueuing
    secret = "sk-secret-value-xyz"
    with pytest.raises(ValueError, match="strict_read_only rejected command") as exc_info:
        asyncio.run(
            mcp_server.run_host_command(
                command=f"API_KEY={secret} git status",
                cwd=str(proj),
                strict_read_only=True,
                wait_seconds=0,
            )
        )
    assert secret not in str(exc_info.value)
    assert "API_KEY=<redacted>" in str(exc_info.value)
    assert db.list_tasks(limit=10, bus_dir=bus) == []

    # 2. strict_read_only=True conflicts with write_policy='workspace' or 'host' (no enqueue)
    for bad_wp in ("workspace", "host"):
        with pytest.raises(ValueError, match="conflicts with write_policy"):
            asyncio.run(
                mcp_server.run_host_command(
                    command="git status",
                    cwd=str(proj),
                    strict_read_only=True,
                    write_policy=bad_wp,
                    wait_seconds=0,
                )
            )
    assert db.list_tasks(limit=10, bus_dir=bus) == []

    # 3. strict_read_only=True ALONE accepts allowlisted command and sets mode='read_only', read_only=True
    res_ok = asyncio.run(
        mcp_server.run_host_command(
            command="gh -R owner/repo pr view 1",
            cwd=str(proj),
            strict_read_only=True,
            wait_seconds=0,
        )
    )
    assert res_ok["mode"] == "read_only"
    assert res_ok["read_only"] is True
    assert res_ok["read_only_downgraded"] is False

    # 4. strict_read_only=False preserves downgrade behavior and redacts inline env secret
    res_dg = asyncio.run(
        mcp_server.run_host_command(
            command=f"GH_TOKEN={secret} git status",
            cwd=str(proj),
            read_only=True,
            strict_read_only=False,
            wait_seconds=0,
        )
    )
    assert res_dg["mode"] == "workspace"
    assert res_dg["read_only_downgraded"] is True
    assert secret not in (res_dg["read_only_reason"] or "")
    assert "GH_TOKEN=<redacted>" in (res_dg["read_only_reason"] or "")


def test_queue_wait_run_seconds_and_blocking_diagnosis(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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

    # 3. session_lock
    db.register_session_binding("sess-obs-1", "codex", str(proj), policy_domain="restricted", bus_dir=bus)
    t_s1, _ = db.enqueue_task(runner="codex", prompt="p1", cwd=str(proj), mode="read_only", session_id="sess-obs-1", bus_dir=bus)
    db.claim_next_task(bus_dir=bus)
    t_s2, _ = db.enqueue_task(runner="codex", prompt="p2", cwd=str(proj), mode="read_only", session_id="sess-obs-1", bus_dir=bus)
    assert db.inspect_pending_task_block(t_s2["id"], bus_dir=bus) == ("session_lock", t_s1["id"])
    db.complete_task(task_id=t_s1["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
    db.cancel_task(t_s2["id"], bus_dir=bus)

    # 4. file_presolve & file_presolve_barrier (active non-expired)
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

    # 5. Expired queued file task does NOT erect file_presolve_barrier (matches claim_next_task!)
    past_ms = db.now_ms() - 5000
    with db._db_conn(bus) as conn:
        conn.execute("UPDATE file_tasks SET deadline_ms = ? WHERE task_id = ?;", (past_ms, t_f1["id"]))
    assert db.inspect_pending_task_block(t_f1["id"], bus_dir=bus) == (None, None)
    assert db.inspect_pending_task_block(t_after["id"], bus_dir=bus) == (None, None)
    claimed_after = db.claim_next_task(bus_dir=bus)
    assert claimed_after is not None and claimed_after["id"] == t_after["id"]
    db.complete_task(task_id=t_after["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)

    # 6. Expired ready file write task does NOT erect writer_waiting (matches claim_next_task!)
    t_f2, _ = db.enqueue_file_task(
        op="patch",
        target_path=str(proj / "b.txt"),
        request_payload={"op": "patch", "path": str(proj / "b.txt")},
        dry_run=False,
        bus_dir=bus,
    )
    mkey = config.path_comparison_key(proj)
    assert db.mark_file_task_ready(t_f2["id"], canonical_root=str(proj), mutex_key=mkey, bus_dir=bus)
    t_after2, _ = db.enqueue_task(runner="shell", prompt="pwd", cwd=str(proj), mode="read_only", read_only=True, bus_dir=bus)
    assert db.inspect_pending_task_block(t_after2["id"], bus_dir=bus) == ("writer_waiting", t_f2["id"])
    with db._db_conn(bus) as conn:
        conn.execute("UPDATE file_tasks SET deadline_ms = ? WHERE task_id = ?;", (past_ms, t_f2["id"]))
    assert db.inspect_pending_task_block(t_after2["id"], bus_dir=bus) == (None, None)
    claimed_after2 = db.claim_next_task(bus_dir=bus)
    assert claimed_after2 is not None and claimed_after2["id"] == t_after2["id"]
    db.complete_task(task_id=t_after2["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)

    # 7. Single-snapshot transaction consistency: concurrent claim between running/pending queries
    t_snap1, _ = db.enqueue_task(runner="shell", prompt="echo s1", cwd=str(proj), mode="workspace", bus_dir=bus)
    t_snap2, _ = db.enqueue_task(runner="shell", prompt="echo s2", cwd=str(proj), mode="workspace", bus_dir=bus)
    orig_ro = db._db_conn_readonly
    in_tx_states: list[bool] = []

    class _SpyConn:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner
            self._claimed_concurrent = False

        @property
        def in_transaction(self) -> bool:
            return self._inner.in_transaction

        def execute(self, sql: str, *args, **kwargs):
            if "FROM tasks" in sql:
                in_tx_states.append(self._inner.in_transaction)
            res = self._inner.execute(sql, *args, **kwargs)
            if "WHERE status = 'running'" in sql and not self._claimed_concurrent:
                self._claimed_concurrent = True
                # Mutate on a separate connection mid-inspection: snapshot isolation must still see t_snap1 as pending!
                db.claim_next_task(bus_dir=bus)
            return res

    from contextlib import contextmanager

    @contextmanager
    def _spy_ro(bdir, **kw):
        with orig_ro(bdir, **kw) as c:
            yield _SpyConn(c)

    monkeypatch.setattr(db, "_db_conn_readonly", _spy_ro)
    snap_reason, snap_blocker = db.inspect_pending_task_block(t_snap2["id"], bus_dir=bus)
    assert all(in_tx_states) and len(in_tx_states) >= 3
    # Because of BEGIN snapshot isolation, t_snap1 did NOT vanish between the two SELECTs!
    assert snap_reason == "writer_waiting"
    assert snap_blocker == t_snap1["id"]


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

    # Fake .venv/bin/python verifies:
    # 1) Inherited lock FD is opened O_RDONLY (O_ACCMODE == O_RDONLY)
    # 2) Inherited lock FD inode matches lock_file inode
    # 3) LOCK_EX fails (because LOCK_SH is active & inherited across exec)
    _make_fake_target_script(
        inst_root / ".venv" / "bin" / "python",
        """
import fcntl, os, sys
lock_path = sys.argv[-1]
fd_env = os.environ.get("GCMCP_MAINT_LOCK_FD")
assert fd_env and fd_env.isdigit(), f"missing lock fd env: {fd_env}"
inherited_fd = int(fd_env)
fl = fcntl.fcntl(inherited_fd, fcntl.F_GETFL)
accmode = fl & os.O_ACCMODE
assert accmode == os.O_RDONLY, f"expected O_RDONLY, got accmode={accmode}"
assert os.fstat(inherited_fd).st_ino == os.stat(lock_path).st_ino, "lock inode mismatch"
fd = os.open(lock_path, os.O_RDONLY)
try:
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print("LOCK_EX_UNEXPECTEDLY_SUCCEEDED")
        sys.exit(99)
    except BlockingIOError:
        print("LOCK_SH_RDONLY_VERIFIED")
        sys.exit(0)
finally:
    os.close(fd)
""",
    )

    # 1. Read-only subcommand succeeds even when BOTH install_root (0o555) AND lock_file (0o444) are read-only!
    os.chmod(lock_file, 0o444)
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
        assert "LOCK_SH_RDONLY_VERIFIED" in proc.stdout
    finally:
        os.chmod(inst_root, 0o700)
        os.chmod(lock_file, 0o600)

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
        assert "LOCK_SH_RDONLY_VERIFIED" not in proc2.stdout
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

    # 5. FIFO at lock_path does NOT hang (O_NONBLOCK) and exits 75 fail-closed
    os.mkfifo(str(lock_file))
    try:
        proc_fifo = subprocess.run(
            [sys.executable, "-I", "-S", str(launcher_path), "cli", "doctor", str(lock_file)],
            env=env_child,
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        assert proc_fifo.returncode == 75
        assert "LOCK_SH_RDONLY_VERIFIED" not in proc_fifo.stdout
    finally:
        lock_file.unlink()

    # 6. Maintenance subcommand inside GCMCP_WORKER_CHILD=1 is still refused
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
    (proj / ".git").mkdir()
    db.init_db(bus)
    # Seed a completed terminal task so Worker has zero pending work on startup
    t, _ = db.enqueue_task(runner="shell", prompt="echo hi", cwd=str(proj), bus_dir=bus)
    claimed = db.claim_next_task(bus_dir=bus)
    assert claimed is not None and claimed["id"] == t["id"]
    db.complete_task(task_id=t["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)

    # 1. Verify _db_conn_readonly sets PRAGMA query_only=1 and rejects writes
    with db._db_conn_readonly(bus) as ro_conn:
        assert int(ro_conn.execute("PRAGMA query_only;").fetchone()[0]) == 1
        with pytest.raises(sqlite3.OperationalError):
            ro_conn.execute("DELETE FROM tasks;")

    # 2. Keepalive connection (as held by idle Worker) keeps WAL/SHM usable even when bus_dir=0555 & bus.db=0444
    keepalive = db.open_wal_keepalive_conn(bus)
    try:
        os.chmod(bus / "bus.db", 0o444)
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
            os.chmod(bus / "bus.db", 0o600)
    finally:
        keepalive.close()

    # 3. Real idle GCmcpWorker deterministically opens WAL keepalive and keeps WAL/SHM alive while idle
    keepalive_opened = threading.Event()
    orig_open_ka = db.open_wal_keepalive_conn

    def _wrapped_open_ka(*args, **kwargs):
        conn = orig_open_ka(*args, **kwargs)
        keepalive_opened.set()
        return conn

    monkeypatch.setattr(db, "open_wal_keepalive_conn", _wrapped_open_ka)
    cfg = config.WorkerConfig(
        bus_dir=bus,
        heartbeat_interval=60.0,
        capabilities_interval=300.0,
        fallback_scan_seconds=0.2,
    )
    iso_cfg = isolation.IsolationConfig(allowed_project_roots=(str(proj),))
    w = worker.GCmcpWorker(cfg, isolation_config=iso_cfg)
    th = threading.Thread(target=w.run_forever, daemon=True)
    th.start()
    try:
        assert keepalive_opened.wait(timeout=5.0), "Worker did not open WAL keepalive connection"
        # Wait through a full idle scan cycle so any transient init/heartbeat connections are closed
        time.sleep(0.35)
        assert (bus / "bus.db-shm").exists()
        if _seatbelt_available():
            # Verify from an independent read-only Seatbelt child without mutating live Worker bus_dir perms
            bus_real = os.path.realpath(str(bus))
            profile = f'(version 1)(allow default)(deny file-write* (subpath "{bus_real}"))'
            env = dict(os.environ)
            env["GCMCP_BUS_DIR"] = bus_real
            proc = subprocess.run(
                ["sandbox-exec", "-p", profile, sys.executable, "-m", "gcmcp.cli", "status"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            assert proc.returncode == 0, f"out={proc.stdout} err={proc.stderr}"
            assert t["id"] in proc.stdout
        else:
            monkeypatch.setenv("GCMCP_BUS_DIR", str(bus))
            rc_w = cli._cmd_status(10, None, None)
            assert rc_w == 0
            assert t["id"] in capsys.readouterr().out
    finally:
        w.stop()
        th.join(timeout=5.0)
        assert not th.is_alive(), "Worker thread did not exit cleanly"

    # 4. After Worker stops and WAL/SHM are cleaned up, read-only bus_dir fails cleanly (exit 1, clear message)
    assert not (bus / "bus.db-shm").exists()
    os.chmod(bus, 0o555)
    try:
        monkeypatch.setenv("GCMCP_BUS_DIR", str(bus))
        rc_no_shm = cli._cmd_status(10, None, None)
        assert rc_no_shm == 1
        assert "Cannot read task database in read-only mode" in capsys.readouterr().err
    finally:
        os.chmod(bus, 0o700)


@pytest.mark.skipif(platform.system() != "Darwin" or not shutil.which("sandbox-exec"), reason="macOS sandbox-exec required")
def test_readonly_cli_under_real_seatbelt_stage5(tmp_path: Path) -> None:
    """Verify doctor/status/logs succeed under production 5-stage SBPL denying writes to bus_dir & install_root."""
    if not _seatbelt_available():
        pytest.skip("nested sandbox-exec unavailable in current environment")

    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    task_tmp = tmp_path / "task_tmp"
    task_tmp.mkdir(mode=0o700)
    db.init_db(bus)
    (bus / "logs" / "worker.log").write_text("worker started\n", encoding="utf-8")
    db.enqueue_task(runner="shell", prompt="echo sb", cwd=str(proj), bus_dir=bus)

    repo_root = Path(__file__).resolve().parent.parent
    launcher_path = repo_root / "scripts" / "launcher.py"
    venv_python = repo_root / ".venv" / "bin" / "python"
    if not venv_python.is_file() or not (repo_root / ".gcmcp-maintenance.lock").is_file():
        pytest.skip("repo .venv or .gcmcp-maintenance.lock not present")

    iso_cfg = isolation.IsolationConfig(
        default_policy="readonly",
        max_policy="workspace",
        allowed_project_roots=(str(proj),),
    )
    protected = isolation.build_protected_paths(
        bus_dir=bus,
        runners=(),
        allowed_project_roots=iso_cfg.allowed_project_roots,
    )

    bus_real = os.path.realpath(str(bus))
    env = dict(os.environ)
    env["GCMCP_BUS_DIR"] = bus_real
    env["GCMCP_WORKER_CHILD"] = "1"
    env["TMPDIR"] = str(task_tmp)

    # Hold WAL keepalive connection (same as live idle Worker)
    keepalive = db.open_wal_keepalive_conn(bus)
    try:
        for subcmd in (["doctor", "--json"], ["status"], ["logs", "-n", "5"]):
            raw_cmd = [sys.executable, "-I", "-S", str(launcher_path), "cli", *subcmd]
            wrapped_cmd, _sbpl = isolation.wrap_command_with_isolation(
                raw_cmd,
                policy="readonly",
                project_root=proj,
                task_tmp_dir=task_tmp,
                bus_dir=bus,
                config=iso_cfg,
                protected=protected,
            )
            proc = subprocess.run(
                wrapped_cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            assert proc.returncode == 0, f"subcmd={subcmd} rc={proc.returncode} out={proc.stdout} err={proc.stderr}"
    finally:
        keepalive.close()
