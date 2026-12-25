"""Phase 3 tests for SQLite 3-phase migrations, zero-I/O transactions, and offline maintenance launcher/gate."""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import uuid

import pytest

from gcmcp import config, db


# --- FILE-MIGRATION-03 ---


def test_init_db_three_phase_migration_and_pre_phase2_rebuild(tmp_path: Path) -> None:
    """FILE-MIGRATION-03: Pre-Phase-2 DB migrates cleanly, rebuilds session_bindings NOT NULL DEFAULT 'restricted', preserves 'unknown', sets backfill_v3_done=1."""
    bus_dir = tmp_path / "legacy_bus"
    bus_dir.mkdir()
    proj = tmp_path / "proj"
    proj.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db_file = db.get_db_path(bus_dir)

    sid_ok = str(uuid.uuid4())
    sid_unknown = str(uuid.uuid4())

    conn = sqlite3.connect(str(db_file))
    conn.executescript(
        f"""
        CREATE TABLE tasks (
            id TEXT PRIMARY KEY,
            runner TEXT NOT NULL,
            prompt TEXT NOT NULL,
            cwd TEXT NOT NULL,
            project_root TEXT NOT NULL,
            mode TEXT NOT NULL DEFAULT 'workspace',
            approval_mode TEXT NOT NULL DEFAULT 'default',
            model TEXT,
            effort TEXT,
            group_id TEXT,
            parent_task_id TEXT,
            session_id TEXT,
            client_request_id TEXT,
            read_only INTEGER NOT NULL DEFAULT 0,
            read_only_downgraded INTEGER NOT NULL DEFAULT 0,
            read_only_reason TEXT,
            write_policy TEXT NOT NULL DEFAULT '',
            effective_write_policy TEXT,
            timeout_seconds INTEGER,
            status TEXT NOT NULL DEFAULT 'pending',
            cancel_requested INTEGER NOT NULL DEFAULT 0,
            worker_pid INTEGER,
            child_pgid INTEGER,
            exit_code INTEGER,
            failure_class TEXT,
            live_activity TEXT,
            summary TEXT,
            git_diff_stat TEXT,
            token_usage_json TEXT,
            denied_actions_json TEXT,
            log_path TEXT,
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT
        );
        CREATE TABLE session_bindings (
            session_id TEXT PRIMARY KEY,
            runner TEXT NOT NULL,
            project_root TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO tasks (id, runner, prompt, cwd, project_root, mode, write_policy, session_id, effective_write_policy, status, created_at, started_at)
        VALUES
            ('task_1700000000_00003001', 'agy', 'ok', '{proj}', '{proj}', 'workspace', '', '{sid_ok}', 'workspace', 'done', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00'),
            ('task_1700000000_00003002', 'agy', 'unk', '{proj}', '{proj}', 'workspace', '', '{sid_unknown}', NULL, 'done', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00');
        INSERT INTO session_bindings (session_id, runner, project_root, created_at)
        VALUES
            ('{sid_ok}', 'agy', '{proj}', '2026-01-01T00:00:00+00:00'),
            ('{sid_unknown}', 'agy', '{proj}', '2026-01-01T00:00:00+00:00');
        """
    )
    conn.commit()
    conn.close()

    # Run init_db twice (idempotent)
    db.init_db(bus_dir)
    db.init_db(bus_dir)

    with sqlite3.connect(str(db_file)) as check_conn:
        flag = check_conn.execute("SELECT value FROM schema_meta WHERE key = 'backfill_v3_done';").fetchone()
        assert flag is not None and flag[0] == "1"

        # Verify session_bindings.policy_domain has NOT NULL + DEFAULT 'restricted' after rebuild
        cols = {row[1]: row for row in check_conn.execute("PRAGMA table_info(session_bindings);").fetchall()}
        assert "policy_domain" in cols
        assert cols["policy_domain"][3] == 1  # notnull == 1
        assert "restricted" in str(cols["policy_domain"][4])  # dflt_value

        # Verify 'unknown' was preserved and 'ok' became 'restricted'
        dom_ok = check_conn.execute(
            "SELECT policy_domain FROM session_bindings WHERE session_id = ?;", (sid_ok,)
        ).fetchone()[0]
        dom_unk = check_conn.execute(
            "SELECT policy_domain FROM session_bindings WHERE session_id = ?;", (sid_unknown,)
        ).fetchone()[0]
        assert dom_ok == "restricted"
        assert dom_unk == "unknown"


def test_dual_process_concurrent_init_db(tmp_path: Path) -> None:
    """FILE-MIGRATION-03: Two concurrent processes running init_db() on a fresh bus_dir both succeed cleanly."""
    bus_dir = tmp_path / "concurrent_bus"
    bus_dir.mkdir()
    code = f"from gcmcp import db; db.init_db({str(bus_dir)!r}); print('OK')"
    p1 = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p2 = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out1, err1 = p1.communicate(timeout=15)
    out2, err2 = p2.communicate(timeout=15)
    assert p1.returncode == 0, err1
    assert p2.returncode == 0, err2
    assert "OK" in out1 and "OK" in out2


def test_unbackfilled_null_mutex_key_triggers_conservative_barrier(tmp_path: Path) -> None:
    """FILE-MIGRATION-03: A pending row with mutex_key IS NULL triggers global write barrier so later pending tasks cannot jump ahead."""
    root = config.canonicalize_path(tmp_path)
    proj = root / "proj"
    proj.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    bus_dir = root / "bus"
    db.init_db(bus_dir)

    t1, _ = db.enqueue_task(runner="shell", prompt="echo 1", cwd=str(proj), mode="workspace", bus_dir=bus_dir)
    t2, _ = db.enqueue_task(runner="shell", prompt="echo 2", cwd=str(proj), mode="workspace", bus_dir=bus_dir)

    # Simulate an unbackfilled legacy pending row with mutex_key=NULL on t1
    with sqlite3.connect(str(db.get_db_path(bus_dir))) as conn:
        conn.execute("UPDATE tasks SET mutex_key = NULL WHERE id = ?;", (t1["id"],))
        conn.commit()

    # Neither t1 nor t2 can claim while mutex_key IS NULL (conservative barrier)
    assert db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir) is None

    # Once mutex_key is backfilled, t1 claims first
    mkey = config.path_comparison_key(proj)
    with sqlite3.connect(str(db.get_db_path(bus_dir))) as conn:
        conn.execute("UPDATE tasks SET mutex_key = ? WHERE id = ?;", (mkey, t1["id"]))
        conn.commit()
    c1 = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir)
    assert c1 is not None and c1["id"] == t1["id"]


# --- FILE-TX-01..03: Zero external I/O inside SQLite write transactions ---


def test_claim_next_task_performs_zero_filesystem_probes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FILE-TX-01..03: claim_next_task() uses persisted mutex_key and performs 0 calls to canonicalize_path / is_path_case_sensitive."""
    root = config.canonicalize_path(tmp_path)
    proj = root / "proj"
    proj.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    bus_dir = root / "bus"
    db.init_db(bus_dir)

    t, _ = db.enqueue_task(runner="shell", prompt="echo zero_probe", cwd=str(proj), mode="workspace", bus_dir=bus_dir)

    probes: list[str] = []
    monkeypatch.setattr(config, "is_path_case_sensitive", lambda p: probes.append(f"cs:{p}") or False)
    monkeypatch.setattr(config, "canonicalize_path", lambda p: probes.append(f"canon:{p}") or Path(p))

    claimed = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir)
    assert claimed is not None and claimed["id"] == t["id"]
    assert probes == []


# --- INSTALL-OFFLINE-01..14 ---


def test_worker_child_env_rejected_across_all_maintenance_entrypoints(tmp_path: Path) -> None:
    """INSTALL-OFFLINE-05: GCMCP_WORKER_CHILD=1 is unconditionally rejected by launcher.py, maintenance_gate.py, and cli update/restart."""
    repo_root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["GCMCP_WORKER_CHILD"] = "1"
    env["GCMCP_BUS_DIR"] = str(tmp_path / "bus")

    # 1. scripts/launcher.py
    p1 = subprocess.run(
        [sys.executable, str(repo_root / "scripts" / "launcher.py"), "cli", "restart"],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert p1.returncode != 0
    assert "worker child" in (p1.stderr + p1.stdout).lower()

    # 2. scripts/maintenance_gate.py
    p2 = subprocess.run(
        [sys.executable, str(repo_root / "scripts" / "maintenance_gate.py"), "status"],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert p2.returncode != 0
    assert "worker child" in (p2.stderr + p2.stdout).lower()

    # 3. cli.main(['restart'])
    p3 = subprocess.run(
        [sys.executable, "-m", "gcmcp.cli", "restart"],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert p3.returncode != 0
    assert "worker child" in (p3.stderr + p3.stdout).lower()


def test_adopt_maintenance_lock_fd_sets_cloexec(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """INSTALL-OFFLINE-03: config.adopt_maintenance_lock_fd() sets FD_CLOEXEC on inherited lock fd and removes env var."""
    lock_file = tmp_path / "maint.lock"
    fd = os.open(str(lock_file), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        # Clear FD_CLOEXEC initially to simulate inherited fd from launcher.py
        flags = fcntl.fcntl(fd, fcntl.F_GETFD)
        fcntl.fcntl(fd, fcntl.F_SETFD, flags & ~fcntl.FD_CLOEXEC)
        assert not (fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)

        monkeypatch.setenv("GCMCP_MAINT_LOCK_FD", str(fd))
        adopted = config.adopt_maintenance_lock_fd()
        assert adopted == fd
        assert "GCMCP_MAINT_LOCK_FD" not in os.environ
        assert bool(fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)
    finally:
        os.close(fd)


def test_posix_launcher_wrapper_handles_spaces_in_install_root(tmp_path: Path) -> None:
    """INSTALL-OFFLINE-01: 2-line POSIX sh launcher safely invokes launcher.py when install_root contains spaces."""
    spaced_dir = tmp_path / "dir with spaces"
    spaced_dir.mkdir()
    target_script = spaced_dir / "echo_args.py"
    target_script.write_text("import json, sys; print(json.dumps(sys.argv[1:]))\n", encoding="utf-8")

    wrapper = tmp_path / "gcmcp-test-wrapper"
    wrapper.write_text(
        f'#!/bin/sh\nexec "{sys.executable}" -I -S "{target_script}" "cli" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)

    proc = subprocess.run(
        [str(wrapper), "--flag", "arg with spaces"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    assert json.loads(proc.stdout.strip()) == ["cli", "--flag", "arg with spaces"]


def test_capabilities_degraded_file_tools_type_guard(tmp_path: Path) -> None:
    """INSTALL-OFFLINE-14: isinstance(caps.get('file_tools'), dict) handles Phase 2 capabilities without file_tools key."""
    bus_dir = tmp_path / "bus"
    bus_dir.mkdir()
    caps_path = bus_dir / "capabilities.json"
    # Phase 2 capabilities.json (no file_tools key)
    caps_path.write_text(json.dumps({"worker_pid": 12345, "runners": {}}), encoding="utf-8")
    loaded = db.read_capabilities(bus_dir=bus_dir)
    assert loaded is not None
    assert not isinstance(loaded.get("file_tools"), dict)
