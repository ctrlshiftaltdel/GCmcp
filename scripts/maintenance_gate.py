#!/usr/bin/env python3
"""Offline maintenance coordinator for GCmcp (`install`, `update`, `restart`).

Stdlib-only, Python 3.9+ compatible, executed via `<base_python> -I -S scripts/maintenance_gate.py`.
Never imports from `.venv` so upgrades/syncs remain strictly isolated from the runtime environment.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
import uuid
from typing import Any

PLIST_LABEL = "com.local.gcmcp.worker"
INSTALL_ID_FILENAME = ".gcmcp-install-id"
MAINT_LOCK_FILENAME = ".gcmcp-maintenance.lock"
MAINT_COORD_LOCK_FILENAME = ".gcmcp-maint-coord.lock"
MIN_SQLITE_VERSION = (3, 35, 0)

PRESERVE_ENV_KEYS = (
    "GCMCP_ALLOWED_PROJECT_ROOTS",
    "GCMCP_HOST_ALLOWED_ROOTS",
    "GCMCP_ALLOW_HOST_POLICY",
    "GCMCP_ALLOW_AUTO_APPROVAL",
    "GCMCP_DEFAULT_WRITE_POLICY",
    "GCMCP_MAX_WRITE_POLICY",
    "GCMCP_WAKE_MODE",
    "GCMCP_MAX_FILE_WORKERS",
)


def _eprint(msg: str) -> None:
    sys.stderr.write(f"[gcmcp-maint] {msg}\n")
    sys.stderr.flush()


def _info(msg: str) -> None:
    sys.stdout.write(f"==> {msg}\n")
    sys.stdout.flush()


def _get_bus_dir(plist_path: Path) -> Path:
    env_bus = os.environ.get("GCMCP_BUS_DIR", "").strip()
    if env_bus:
        return Path(os.path.expanduser(env_bus)).resolve()
    if plist_path.is_file():
        try:
            with plist_path.open("rb") as fh:
                data = plistlib.load(fh)
            env_vars = data.get("EnvironmentVariables") if isinstance(data, dict) else None
            raw = env_vars.get("GCMCP_BUS_DIR") if isinstance(env_vars, dict) else None
            if isinstance(raw, str) and raw.strip():
                return Path(os.path.expanduser(raw.strip())).resolve()
        except Exception:
            pass
    return (Path.home() / ".gcmcp").resolve()


def _plist_bus_dir(plist_path: Path) -> Path | None:
    if not plist_path.is_file():
        return None
    try:
        with plist_path.open("rb") as fh:
            data = plistlib.load(fh)
        env_vars = data.get("EnvironmentVariables") if isinstance(data, dict) else None
        raw = env_vars.get("GCMCP_BUS_DIR") if isinstance(env_vars, dict) else None
        if isinstance(raw, str) and raw.strip():
            return Path(os.path.expanduser(raw.strip())).resolve()
    except Exception:
        return None
    return None


def _read_capabilities(bus_dir: Path) -> dict[str, Any] | None:
    p = bus_dir / "capabilities.json"
    if not p.is_file() or p.is_symlink():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def _signal_wake(bus_dir: Path) -> None:
    wake_path = bus_dir / "wake"
    try:
        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(str(wake_path), flags, 0o600)
        try:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid():
                os.pwrite(fd, b"1", 0)
        finally:
            os.close(fd)
    except OSError:
        pass


def _launchagent_state(plist_path: Path) -> tuple[str, int | None]:
    """Return ('loaded' | 'installed_unloaded' | 'not_installed', pid_or_none)."""
    if sys.platform != "darwin":
        return "not_installed", None
    uid = os.getuid()
    proc = subprocess.run(
        ["launchctl", "print", f"gui/{uid}/{PLIST_LABEL}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        pid_match = re.search(r"^\s*pid\s*=\s*(\d+)\s*$", proc.stdout, re.MULTILINE)
        pid = int(pid_match.group(1)) if pid_match else None
        return "loaded", pid
    if plist_path.is_file():
        return "installed_unloaded", None
    return "not_installed", None


def _open_flock_ex(lock_path: Path, *, timeout: float) -> int | None:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError as exc:
            if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                os.close(fd)
                raise
            if time.monotonic() >= deadline:
                os.close(fd)
                return None
            time.sleep(0.1)


def _close_flock(fd: int | None) -> None:
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def _detect_non_worker_lock_holders(lock_path: Path, worker_pid: int | None) -> tuple[str, list[int]]:
    """Use `lsof -t` to detect non-Worker processes holding `.gcmcp-maintenance.lock` (fail-closed on probe failure).

    Returns: ('confirmed_none', []) | ('holders_found', pids) | ('probe_failed', [])
    """
    if not lock_path.exists():
        return "confirmed_none", []
    lsof_bin = shutil.which("lsof")
    if not lsof_bin:
        return "probe_failed", []
    try:
        proc = subprocess.run([lsof_bin, "-t", str(lock_path)], capture_output=True, text=True, timeout=5, check=False)
    except Exception:
        return "probe_failed", []
    if proc.returncode not in (0, 1):
        return "probe_failed", []
    if proc.returncode == 1 and proc.stderr.strip():
        return "probe_failed", []
    holders: list[int] = []
    my_pid = os.getpid()
    for line in proc.stdout.splitlines():
        s = line.strip()
        if not s.isdigit():
            return "probe_failed", []
        pid = int(s)
        if pid == my_pid or (worker_pid is not None and pid == worker_pid):
            continue
        holders.append(pid)
    if holders:
        return "holders_found", sorted(set(holders))
    return "confirmed_none", []


def _detect_legacy_venv_processes(
    install_root: Path,
    exclude_pids: set[int],
) -> tuple[str, list[tuple[int, str]]]:
    """Detect processes running from `<install_root>/.venv` during Phase 2 -> Phase 3 first switch (fail-closed).

    Returns: ('confirmed_none', []) | ('procs_found', [(pid, cmd), ...]) | ('probe_failed', [])
    """
    venv_prefix = str((install_root / ".venv").resolve())
    try:
        proc = subprocess.run(
            ["/bin/ps", "-axo", "pid=,command="],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception:
        return "probe_failed", []
    if proc.returncode != 0:
        return "probe_failed", []
    found: list[tuple[int, str]] = []
    for line in proc.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        pid = int(parts[0])
        if pid in exclude_pids:
            continue
        cmd = parts[1]
        if venv_prefix in cmd:
            found.append((pid, cmd))
    if found:
        return "procs_found", found
    return "confirmed_none", []


def _db_query_status(bus_dir: Path) -> tuple[list[str], list[str], list[str]]:
    """Return (running_task_ids, committing_file_ids, pending_cleanup_ids) using stdlib sqlite3."""
    db_path = bus_dir / "bus.db"
    if not db_path.is_file():
        return [], [], []
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        conn.execute("PRAGMA busy_timeout=5000;")
        running = [str(r[0]) for r in conn.execute("SELECT id FROM tasks WHERE status = 'running';").fetchall()]
        tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
        committing: list[str] = []
        pending_cleanup: list[str] = []
        if "file_tasks" in tables:
            committing = [
                str(r[0])
                for r in conn.execute("SELECT task_id FROM file_tasks WHERE file_state = 'committing';").fetchall()
            ]
            pending_cleanup = [
                str(r[0])
                for r in conn.execute("SELECT task_id FROM file_tasks WHERE cleanup_status = 'pending';").fetchall()
            ]
        return running, committing, pending_cleanup
    finally:
        conn.close()


def _set_maintenance_drain(bus_dir: Path, target_worker_started_at: str, ttl_seconds: float = 30.0) -> bool:
    db_path = bus_dir / "bus.db"
    if not db_path.is_file():
        return False
    conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
    try:
        conn.execute("PRAGMA busy_timeout=5000;")
        tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
        if "schema_meta" not in tables:
            return False
        payload = json.dumps(
            {
                "target_worker_started_at": target_worker_started_at,
                "requested_by_pid": os.getpid(),
                "expires_at_ms": int((time.time() + ttl_seconds) * 1000),
            }
        )
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute("INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('maintenance_drain', ?);", (payload,))
        conn.execute("COMMIT;")
        return True
    except Exception:
        try:
            conn.execute("ROLLBACK;")
        except Exception:
            pass
        return False
    finally:
        conn.close()


def _clear_maintenance_drain(bus_dir: Path) -> None:
    db_path = bus_dir / "bus.db"
    if not db_path.is_file():
        return
    conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
    try:
        conn.execute("PRAGMA busy_timeout=5000;")
        tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
        if "schema_meta" not in tables:
            return
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute("DELETE FROM schema_meta WHERE key = 'maintenance_drain';")
        conn.execute("COMMIT;")
    except Exception:
        try:
            conn.execute("ROLLBACK;")
        except Exception:
            pass
    finally:
        conn.close()


def _resolve_base_python(install_root: Path) -> str:
    """Resolve base Python outside `<install_root>` (pyvenv.cfg home -> uv python find -> /usr/bin/python3)."""
    pyvenv_cfg = install_root / ".venv" / "pyvenv.cfg"
    if pyvenv_cfg.is_file():
        try:
            for line in pyvenv_cfg.read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    if k.strip().lower() == "home":
                        cand = Path(v.strip()) / "python3"
                        if cand.is_file() and os.access(str(cand), os.X_OK):
                            return str(cand)
        except OSError:
            pass
    uv_bin = shutil.which("uv")
    if uv_bin:
        proc = subprocess.run([uv_bin, "python", "find", ">=3.11"], capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            cand = Path(proc.stdout.strip())
            if cand.is_file() and os.access(str(cand), os.X_OK):
                return str(cand)
    return "/usr/bin/python3"


def _write_atomic_executable(dst: Path, content: str) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o755)
    try:
        os.write(fd, content.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(str(tmp), str(dst))


def _install_launchers(install_root: Path, bus_dir: Path, base_python: str) -> None:
    """Install 2-line POSIX wrappers at `$BUS_DIR/bin/gcmcp*` and symlink `~/.local/bin/gcmcp*`."""
    launcher_py = str(install_root / "scripts" / "launcher.py")
    bus_bin = bus_dir / "bin"
    local_bin = Path.home() / ".local" / "bin"
    bus_bin.mkdir(parents=True, exist_ok=True)
    local_bin.mkdir(parents=True, exist_ok=True)

    mapping = (
        ("gcmcp", "cli"),
        ("gcmcp-worker", "worker"),
        ("gcmcp-mcp", "mcp"),
    )
    for name, mode in mapping:
        script = (
            "#!/bin/sh\n"
            f"exec {shlex.quote(base_python)} -I -S {shlex.quote(launcher_py)} {shlex.quote(mode)} \"$@\"\n"
        )
        dst = bus_bin / name
        if dst.is_symlink():
            dst.unlink()
        _write_atomic_executable(dst, script)
        link = local_bin / name
        if link.is_symlink() or link.exists():
            link.unlink()
        os.symlink(str(dst), str(link))


def _install_maintenance_blockers(
    bus_dir: Path,
    *,
    local_bin: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Snapshot existing `$BUS_DIR/bin/gcmcp*` and `~/.local/bin/gcmcp*` entries and install temporary blockers."""
    bus_bin = bus_dir / "bin"
    eff_local_bin = local_bin if local_bin is not None else (Path.home() / ".local" / "bin")
    bus_bin.mkdir(parents=True, exist_ok=True)
    eff_local_bin.mkdir(parents=True, exist_ok=True)
    snapshot: dict[str, dict[str, Any]] = {}
    script = (
        "#!/bin/sh\n"
        "echo 'GCmcp Phase 2->3 offline upgrade in progress; retry after install.sh completes.' >&2\n"
        "exit 75\n"
    )
    seen: set[str] = set()
    for tdir in (bus_bin, eff_local_bin):
        for name in ("gcmcp", "gcmcp-worker", "gcmcp-mcp"):
            dst = tdir / name
            key = str(dst)
            if key in seen:
                continue
            seen.add(key)
            if dst.is_symlink():
                snapshot[key] = {"kind": "symlink", "target": os.readlink(key)}
                dst.unlink()
            elif dst.is_file():
                st = dst.stat()
                snapshot[key] = {"kind": "file", "bytes": dst.read_bytes(), "mode": st.st_mode & 0o777}
            else:
                snapshot[key] = {"kind": "absent"}
            _write_atomic_executable(dst, script)
    return snapshot


def _restore_launcher_snapshot(
    bus_dir: Path,
    snapshot: dict[str, dict[str, Any]] | None,
    *,
    local_bin: Path | None = None,
) -> None:
    """Restore pre-blocker `$BUS_DIR/bin/gcmcp*` and `~/.local/bin/gcmcp*` entries on pre-mutation abort."""
    if not snapshot:
        return
    del local_bin  # Keys in snapshot are full target paths.
    bus_bin = bus_dir / "bin"
    for key, meta in snapshot.items():
        dst = Path(key) if os.path.isabs(key) else (bus_bin / key)
        kind = meta.get("kind")
        try:
            if dst.is_symlink() or dst.exists():
                dst.unlink()
            if kind == "symlink":
                os.symlink(str(meta["target"]), str(dst))
            elif kind == "file":
                tmp = dst.parent / f".{dst.name}.{os.getpid()}.restore.tmp"
                fd = os.open(
                    str(tmp),
                    os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
                    int(meta.get("mode", 0o755)),
                )
                try:
                    os.write(fd, meta["bytes"])
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.replace(str(tmp), str(dst))
        except OSError as exc:
            _eprint(f"Warning: failed restoring {dst}: {exc}")


def _is_phase2_first_switch(install_root: Path, bus_dir: Path) -> bool:
    if not (install_root / INSTALL_ID_FILENAME).is_file():
        return True
    worker_bin = bus_dir / "bin" / "gcmcp-worker"
    if worker_bin.is_symlink():
        try:
            target = os.readlink(str(worker_bin))
            if ".venv" in target:
                return True
        except OSError:
            pass
    return False


def _ensure_install_instance_id(install_root: Path) -> str:
    id_path = install_root / INSTALL_ID_FILENAME
    if id_path.is_file() and not id_path.is_symlink():
        existing = id_path.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    new_id = str(uuid.uuid4())
    tmp = install_root / f".{INSTALL_ID_FILENAME}.{os.getpid()}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, (new_id + "\n").encode("ascii"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(str(tmp), str(id_path))
    return new_id


def _write_plist_atomic(install_root: Path, bus_dir: Path, plist_path: Path) -> None:
    tpl_path = install_root / "scripts" / f"{PLIST_LABEL}.plist.example"
    home_dir = str(Path.home())
    proj_root = str(install_root)
    bus_str = str(bus_dir)

    def _subst(val: Any) -> Any:
        if isinstance(val, str):
            return val.replace("__PROJECT_ROOT__", proj_root).replace("__HOME__", home_dir)
        if isinstance(val, list):
            return [_subst(v) for v in val]
        if isinstance(val, dict):
            return {k: _subst(v) for k, v in val.items()}
        return val

    with tpl_path.open("rb") as fh:
        data = _subst(plistlib.load(fh))

    bus_bin_dir = str(bus_dir / "bin")
    data["ProgramArguments"] = [str(bus_dir / "bin" / "gcmcp-worker")]
    env = data.setdefault("EnvironmentVariables", {})
    env["GCMCP_BUS_DIR"] = bus_str
    cur_path = env.get("PATH", "")
    if bus_bin_dir not in cur_path.split(":"):
        env["PATH"] = f"{bus_bin_dir}:{cur_path}" if cur_path else bus_bin_dir
    data["StandardOutPath"] = str(bus_dir / "logs" / "worker.launchd.stdout.log")
    data["StandardErrorPath"] = str(bus_dir / "logs" / "worker.launchd.stderr.log")

    if plist_path.is_file():
        try:
            with plist_path.open("rb") as fh:
                old = plistlib.load(fh)
            old_env = old.get("EnvironmentVariables") if isinstance(old, dict) else None
            if isinstance(old_env, dict):
                for k in PRESERVE_ENV_KEYS:
                    if k in old_env:
                        env[k] = old_env[k]
        except Exception:
            pass

    plist_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = plist_path.parent / f".{plist_path.name}.{os.getpid()}.tmp"
    with tmp_path.open("wb") as fh:
        plistlib.dump(data, fh)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(str(tmp_path), str(plist_path))


def _check_venv_sqlite_version(install_root: Path) -> None:
    venv_py = install_root / ".venv" / "bin" / "python"
    proc = subprocess.run(
        [str(venv_py), "-I", "-c", "import sqlite3, sys; print(sqlite3.sqlite_version); sys.exit(0 if sqlite3.sqlite_version_info >= (3, 35, 0) else 1)"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f".venv Python SQLite version check failed (need >= 3.35.0): {proc.stdout.strip()} {proc.stderr.strip()}")


def _wait_for_drain(bus_dir: Path, target_started_at: str, *, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        caps = _read_capabilities(bus_dir)
        if caps and caps.get("worker_started_at") == target_started_at:
            if caps.get("draining") is True and caps.get("active_tasks") == 0:
                return True
        time.sleep(0.15)
    return False


def _verify_fresh_worker_heartbeat(
    bus_dir: Path,
    plist_path: Path,
    *,
    old_started_at: str | None,
    expected_install_id: str | None,
    timeout: float = 5.0,
) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout
    last_reason = "no capabilities.json"
    while time.monotonic() < deadline:
        caps = _read_capabilities(bus_dir)
        state, launchd_pid = _launchagent_state(plist_path)
        if caps and isinstance(caps, dict):
            new_started = caps.get("worker_started_at")
            w_pid = caps.get("worker_pid")
            w_inst = caps.get("install_instance_id")
            ft = caps.get("file_tools")
            if new_started and new_started != old_started_at:
                if launchd_pid is not None and w_pid != launchd_pid:
                    last_reason = f"worker_pid={w_pid} != launchd_pid={launchd_pid}"
                elif expected_install_id and w_inst != expected_install_id:
                    last_reason = f"install_instance_id={w_inst!r} != {expected_install_id!r}"
                elif not isinstance(ft, dict):
                    last_reason = "capabilities missing file_tools dict"
                else:
                    return True, f"pid={w_pid}, file_tools={ft}"
            else:
                last_reason = f"stale worker_started_at={new_started!r}"
        time.sleep(0.15)
    return False, last_reason


def _resolve_live_drain_target(
    bus_dir: Path,
    state: str,
    launchd_pid: int | None,
    *,
    align_timeout: float = 2.0,
) -> tuple[str, str | None]:
    """Decide whether to drain, skip drain, or abort fail-closed based on launchd_pid vs capabilities.json.

    Returns:
        ('drain', worker_started_at) | ('skip', None) | ('abort', error_reason)
    """
    if state != "loaded":
        return "skip", None

    if launchd_pid is not None:
        deadline = time.monotonic() + max(0.0, align_timeout)
        last_reason = "capabilities.json missing"
        while True:
            caps = _read_capabilities(bus_dir)
            if isinstance(caps, dict):
                w_pid = caps.get("worker_pid")
                started = caps.get("worker_started_at")
                if w_pid == launchd_pid and isinstance(started, str) and started:
                    return "drain", started
                last_reason = f"capabilities worker_pid={w_pid!r} != launchd_pid={launchd_pid} (started_at={started!r})"
            if time.monotonic() >= deadline:
                return "abort", f"Active LaunchAgent PID {launchd_pid} did not align with capabilities.json ({last_reason})"
            time.sleep(0.1)

    # state == 'loaded' and launchd_pid is None (dead/crashed Worker): probe worker.lock non-blocking.
    wlock = _open_flock_ex(bus_dir / "worker.lock", timeout=0.0)
    if wlock is not None:
        _close_flock(wlock)
        return "skip", None
    return "abort", "LaunchAgent reports no active PID, yet worker.lock is still held by a running process."


def _run_restart(install_root: Path, bus_dir: Path, plist_path: Path) -> int:
    if not plist_path.is_file():
        _eprint(f"LaunchAgent plist not found: {plist_path}")
        return 1

    state, launchd_pid = _launchagent_state(plist_path)
    caps = _read_capabilities(bus_dir)
    old_started_at = (caps or {}).get("worker_started_at")
    drain_set = False

    try:
        drain_action, drain_target = _resolve_live_drain_target(bus_dir, state, launchd_pid)
        if drain_action == "abort":
            _eprint(f"Refusing restart without confirmed drain alignment (fail-closed): {drain_target}")
            return 1
        if drain_action == "drain" and drain_target:
            old_started_at = drain_target
            drain_set = _set_maintenance_drain(bus_dir, drain_target)
            if not drain_set:
                _eprint("Failed setting maintenance_drain flag before restart; aborting fail-closed.")
                return 1
            _signal_wake(bus_dir)
            if not _wait_for_drain(bus_dir, drain_target, timeout=10.0):
                _eprint("Timed out waiting for Worker to drain active tasks before restart; aborting fail-closed.")
                return 1

        if state == "loaded":
            subprocess.run(["launchctl", "unload", "-w", str(plist_path)], capture_output=True, text=True, check=False)

        wlock = _open_flock_ex(bus_dir / "worker.lock", timeout=6.0)
        if wlock is None:
            _eprint("Timed out waiting for previous Worker to release worker.lock; refusing to reload LaunchAgent.")
            return 1
        _close_flock(wlock)
    finally:
        if drain_set:
            _clear_maintenance_drain(bus_dir)

    load = subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
    if load.returncode != 0:
        _eprint(f"Failed to reload {PLIST_LABEL} (exit={load.returncode})")
        return load.returncode

    inst_id_path = install_root / INSTALL_ID_FILENAME
    expected_id = inst_id_path.read_text(encoding="utf-8").strip() if inst_id_path.is_file() else None
    ok, detail = _verify_fresh_worker_heartbeat(
        bus_dir,
        plist_path,
        old_started_at=old_started_at,
        expected_install_id=expected_id,
        timeout=5.0,
    )
    if ok:
        _info(f"Restarted LaunchAgent {PLIST_LABEL} ({detail})")
        return 0
    _eprint(f"LaunchAgent reloaded, but fresh Worker heartbeat verification failed: {detail}")
    return 1


def _run_version_change(
    install_root: Path,
    bus_dir: Path,
    plist_path: Path,
    *,
    is_update: bool,
    no_restart: bool,
) -> int:
    # Check bus_dir consistency with existing plist.
    p_bus = _plist_bus_dir(plist_path)
    if p_bus is not None and p_bus != bus_dir:
        _eprint(f"Refusing maintenance: GCMCP_BUS_DIR ({bus_dir}) differs from LaunchAgent plist ({p_bus}).")
        return 1

    state, launchd_pid = _launchagent_state(plist_path)
    was_loaded = state == "loaded"
    caps = _read_capabilities(bus_dir)
    old_started_at = (caps or {}).get("worker_started_at")
    worker_pid = launchd_pid or (caps.get("worker_pid") if isinstance(caps, dict) else None)
    first_switch = _is_phase2_first_switch(install_root, bus_dir)

    if first_switch and is_update:
        _eprint(
            "Detected Phase 2 -> Phase 3 first-time upgrade. "
            "Run `./install.sh` directly from an external terminal instead of `gcmcp update`."
        )
        return 1

    # Step 1: Pre-check resident non-Worker lock holders BEFORE unloading LaunchAgent (fail-closed)!
    maint_lock_path = install_root / MAINT_LOCK_FILENAME
    if not first_switch:
        probe_status, holders = _detect_non_worker_lock_holders(
            maint_lock_path,
            worker_pid if isinstance(worker_pid, int) else None,
        )
        if probe_status == "probe_failed":
            _eprint(
                f"Refusing maintenance: failed probing resident lock holders on {maint_lock_path} via lsof (fail-closed)."
            )
            return 1
        if probe_status == "holders_found":
            _eprint(
                f"Refusing maintenance: resident non-Worker process(es) hold {maint_lock_path} (PIDs: {holders}). "
                "Close/disconnect all MCP clients (e.g. Gemini Desktop) and retry."
            )
            return 1

    drain_set = False
    unloaded = False
    maint_lock_fd: int | None = None
    worker_lock_fd: int | None = None
    launcher_snapshot: dict[str, dict[str, Any]] | None = None
    mutation_started = False

    try:
        # Step 2: Running task & drain checks.
        if first_switch:
            running_ids, _, _ = _db_query_status(bus_dir)
            if running_ids:
                _eprint(f"Refusing Phase 2->3 upgrade while {len(running_ids)} task(s) are running: {', '.join(running_ids)}")
                return 1
        else:
            drain_action, drain_target = _resolve_live_drain_target(bus_dir, state, launchd_pid)
            if drain_action == "abort":
                _eprint(f"Refusing upgrade without confirmed drain alignment (fail-closed): {drain_target}")
                return 1
            if drain_action == "drain" and drain_target:
                old_started_at = drain_target
                drain_set = _set_maintenance_drain(bus_dir, drain_target)
                if not drain_set:
                    _eprint("Failed setting maintenance_drain flag before upgrade; aborting fail-closed.")
                    return 1
                _signal_wake(bus_dir)
                if not _wait_for_drain(bus_dir, drain_target, timeout=15.0):
                    _eprint("Timed out waiting for Worker to drain active tasks; aborting without killing tasks.")
                    return 1
            _, committing_ids, pending_cleanup_ids = _db_query_status(bus_dir)
            if committing_ids or pending_cleanup_ids:
                _eprint(
                    f"Refusing upgrade with unrecovered file tasks (committing={committing_ids}, "
                    f"cleanup_pending={pending_cleanup_ids}). Run `gcmcp restart` first to recover."
                )
                return 1

        # Step 3: Unload LaunchAgent (if loaded), install blockers (on first_switch), and acquire exclusive dual locks.
        if was_loaded:
            subprocess.run(["launchctl", "unload", "-w", str(plist_path)], capture_output=True, text=True, check=False)
            unloaded = True

        if first_switch:
            launcher_snapshot = _install_maintenance_blockers(bus_dir)

        maint_lock_fd = _open_flock_ex(maint_lock_path, timeout=6.0)
        worker_lock_fd = _open_flock_ex(bus_dir / "worker.lock", timeout=6.0) if maint_lock_fd is not None else None
        if maint_lock_fd is None or worker_lock_fd is None:
            _eprint(
                "Failed acquiring exclusive maintenance & worker locks within 6s "
                "(a resident MCP client or Worker may still be active)."
            )
            _close_flock(worker_lock_fd)
            _close_flock(maint_lock_fd)
            worker_lock_fd = None
            maint_lock_fd = None
            if drain_set:
                _clear_maintenance_drain(bus_dir)
                drain_set = False
            _restore_launcher_snapshot(bus_dir, launcher_snapshot)
            if was_loaded:
                subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
            return 1

        # On Phase 2->3 first switch, probe lingering .venv processes ONLY AFTER worker.lock is held.
        if first_switch:
            legacy_status, legacy_procs = _detect_legacy_venv_processes(install_root, {os.getpid()})
            if legacy_status == "probe_failed":
                _eprint(
                    f"Refusing Phase 2->3 upgrade: failed probing lingering {install_root}/.venv processes via /bin/ps (fail-closed)."
                )
                _close_flock(worker_lock_fd)
                _close_flock(maint_lock_fd)
                worker_lock_fd = None
                maint_lock_fd = None
                _restore_launcher_snapshot(bus_dir, launcher_snapshot)
                if was_loaded:
                    subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
                return 1
            if legacy_status == "procs_found":
                _eprint(f"Detected lingering processes using {install_root}/.venv: {legacy_procs}")
                _eprint("Close/disconnect all MCP clients and retry `./install.sh`.")
                _close_flock(worker_lock_fd)
                _close_flock(maint_lock_fd)
                worker_lock_fd = None
                maint_lock_fd = None
                _restore_launcher_snapshot(bus_dir, launcher_snapshot)
                if was_loaded:
                    subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
                return 1

        # Double-check DB under exclusive locks before mutating anything.
        running_ids, committing_ids, pending_cleanup_ids = _db_query_status(bus_dir)
        if running_ids or committing_ids or pending_cleanup_ids:
            _eprint(
                f"Refusing upgrade: DB still has active/unrecovered tasks "
                f"(running={running_ids}, committing={committing_ids}, cleanup_pending={pending_cleanup_ids})."
            )
            _close_flock(worker_lock_fd)
            _close_flock(maint_lock_fd)
            worker_lock_fd = None
            maint_lock_fd = None
            if drain_set:
                _clear_maintenance_drain(bus_dir)
                drain_set = False
            _restore_launcher_snapshot(bus_dir, launcher_snapshot)
            if was_loaded:
                subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
            return 1

        # Step 4: Perform mutations under exclusive dual locks.
        mutation_started = True
        if is_update and (install_root / ".git").exists():
            git_bin = shutil.which("git")
            if git_bin:
                _info("Pulling latest GCmcp changes...")
                pull = subprocess.run([git_bin, "-C", str(install_root), "pull", "--ff-only"], check=False)
                if pull.returncode != 0:
                    raise RuntimeError(f"git pull --ff-only failed with exit={pull.returncode}")

        uv_bin = shutil.which("uv")
        if not uv_bin:
            raise RuntimeError("uv is required. Install uv first (https://docs.astral.sh/uv/).")
        _info("Syncing Python virtual environment with uv...")
        sync = subprocess.run([uv_bin, "--directory", str(install_root), "sync"], check=False)
        if sync.returncode != 0:
            raise RuntimeError(f"uv sync failed with exit={sync.returncode}")

        _check_venv_sqlite_version(install_root)

        bus_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(bus_dir), 0o700)
        except OSError:
            pass
        (bus_dir / "logs").mkdir(parents=True, exist_ok=True)
        (bus_dir / "scripts").mkdir(parents=True, exist_ok=True)

        base_python = _resolve_base_python(install_root)
        install_id = _ensure_install_instance_id(install_root)
        _install_launchers(install_root, bus_dir, base_python)

        wait_ci_src = install_root / "scripts" / "wait_pr_ci.sh"
        if wait_ci_src.is_file():
            dst_ci = bus_dir / "scripts" / "wait_pr_ci.sh"
            shutil.copy2(str(wait_ci_src), str(dst_ci))
            os.chmod(str(dst_ci), 0o755)

        if sys.platform == "darwin":
            _write_plist_atomic(install_root, bus_dir, plist_path)

        # Step 5: Clear drain, release dual locks, reload LaunchAgent, verify fresh heartbeat.
        if drain_set:
            _clear_maintenance_drain(bus_dir)
            drain_set = False
        _close_flock(worker_lock_fd)
        _close_flock(maint_lock_fd)
        worker_lock_fd = None
        maint_lock_fd = None

        if no_restart or sys.platform != "darwin":
            _info("Maintenance completed (--no-restart).")
            return 0

        load = subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
        if load.returncode != 0:
            _eprint(f"Failed loading LaunchAgent {PLIST_LABEL} (exit={load.returncode}).")
            return load.returncode

        ok, detail = _verify_fresh_worker_heartbeat(
            bus_dir,
            plist_path,
            old_started_at=old_started_at,
            expected_install_id=install_id,
            timeout=5.0,
        )
        if not ok:
            _eprint(f"New Worker heartbeat verification failed: {detail}")
            return 1

        _info(f"Installed & verified LaunchAgent {PLIST_LABEL} ({detail})")
        if first_switch:
            _info(
                f"Note: If your MCP client config previously pointed directly to `{install_root}/.venv/bin/gcmcp-mcp`, "
                f"update it to `{bus_dir}/bin/gcmcp-mcp`."
            )
        return 0
    except Exception as exc:
        _eprint(f"Maintenance failed: {exc}")
        if mutation_started:
            _eprint(
                "Service was NOT automatically reloaded to avoid running a partially updated installation. "
                "Fix the issue and re-run `./install.sh`."
            )
        else:
            _close_flock(worker_lock_fd)
            _close_flock(maint_lock_fd)
            worker_lock_fd = None
            maint_lock_fd = None
            if drain_set:
                _clear_maintenance_drain(bus_dir)
                drain_set = False
            _restore_launcher_snapshot(bus_dir, launcher_snapshot)
            if unloaded:
                subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
        return 1
    finally:
        if drain_set:
            _clear_maintenance_drain(bus_dir)
        _close_flock(worker_lock_fd)
        _close_flock(maint_lock_fd)


def main(argv: list[str] | None = None) -> None:
    if os.environ.get("GCMCP_WORKER_CHILD") == "1":
        _eprint(
            "Refusing maintenance inside a Worker child process (GCMCP_WORKER_CHILD=1). "
            "Run maintenance from an external terminal."
        )
        sys.exit(2)

    parser = argparse.ArgumentParser(prog="maintenance_gate.py", description="GCmcp offline maintenance coordinator.")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("install", help="Install or upgrade GCmcp offline.")
    p_upd = sub.add_parser("update", help="Pull latest GCmcp, sync deps, and restart Worker offline.")
    p_upd.add_argument("--no-restart", action="store_true")
    sub.add_parser("restart", help="Drain and restart LaunchAgent Worker.")

    args = parser.parse_args(argv)
    install_root = Path(__file__).resolve().parent.parent
    plist_path = Path.home() / "Library" / "LaunchAgents" / f"{PLIST_LABEL}.plist"
    bus_dir = _get_bus_dir(plist_path)

    coord_lock_path = install_root / MAINT_COORD_LOCK_FILENAME
    coord_fd = _open_flock_ex(coord_lock_path, timeout=2.0)
    if coord_fd is None:
        _eprint(f"Another GCmcp maintenance operation already holds {coord_lock_path}.")
        sys.exit(75)

    try:
        if args.action == "restart":
            rc = _run_restart(install_root, bus_dir, plist_path)
        elif args.action == "update":
            rc = _run_version_change(
                install_root,
                bus_dir,
                plist_path,
                is_update=True,
                no_restart=bool(args.no_restart),
            )
        else:
            rc = _run_version_change(
                install_root,
                bus_dir,
                plist_path,
                is_update=False,
                no_restart=False,
            )
        sys.exit(rc)
    finally:
        _close_flock(coord_fd)


if __name__ == "__main__":
    main()
