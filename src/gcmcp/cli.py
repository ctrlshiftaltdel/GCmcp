"""Unified CLI for GCmcp (`gcmcp doctor|status|logs|clean|restart|update|worker|mcp`)."""

from __future__ import annotations

import argparse
from collections import deque
import fcntl
import json
import os
from pathlib import Path
import platform
import plistlib
import shutil
import stat as stat_mod
import subprocess
import sys
import time

from gcmcp import config, db, isolation, mcp_server, worker
from gcmcp.runners import build_default_registry

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _dir_size_bytes(path: Path) -> int:
    total = 0
    if not path.exists():
        return 0
    for p in path.rglob("*"):
        if p.is_file():
            try:
                total += p.stat().st_size
            except OSError:
                pass
    return total


def _format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def _pid_is_alive(pid: int | None) -> bool:
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _is_worker_lock_free(bus_dir: Path) -> bool:
    """Non-destructively probe whether `<bus_dir>/worker.lock` is free (without overwriting PID)."""
    lock_path = bus_dir / "worker.lock"
    if not lock_path.exists():
        return True
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(lock_path), flags)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return True
    except OSError:
        return False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _wait_for_worker_exit(bus_dir: Path | None, *, timeout: float = 6.0) -> bool:
    """Wait for the previous Worker to release worker.lock before reloading (returns True if free)."""
    resolved_bus = db.get_bus_dir(bus_dir)
    deadline = time.monotonic() + max(0.5, timeout)
    while time.monotonic() < deadline:
        if _is_worker_lock_free(resolved_bus):
            return True
        time.sleep(0.1)
    return _is_worker_lock_free(resolved_bus)


def _cmd_doctor(as_json: bool = False) -> int:
    """Read-only health check (never mutates/creates bus.db as a side effect)."""
    bus_dir = db.get_bus_dir()
    is_net_fs, fs_type = config.is_network_filesystem(bus_dir)
    db_path = db.get_db_path(bus_dir)
    db_exists = db_path.is_file()
    caps = db.read_capabilities(bus_dir=bus_dir)
    worker_alive, hb_age = mcp_server.compute_worker_liveness(caps)

    bus_mcp = bus_dir / "bin" / "gcmcp-mcp"
    venv_mcp = Path(sys.executable).parent / "gcmcp-mcp"
    if bus_mcp.exists():
        mcp_path = str(bus_mcp)
    elif venv_mcp.exists():
        mcp_path = str(venv_mcp)
    else:
        mcp_path = shutil.which("gcmcp-mcp") or str(bus_mcp)
    cli_in_path = shutil.which("gcmcp")

    registry = build_default_registry()
    local_runners = {r.name: r.probe_capabilities(timeout=6.0).to_dict() for r in registry.all()}
    local_iso = isolation.probe_isolation_backend(isolation.IsolationConfig.from_env())
    worker_iso = caps.get("isolation") if (worker_alive and isinstance(caps, dict) and isinstance(caps.get("isolation"), dict)) else None
    effective_iso = worker_iso or local_iso
    iso_source = "worker" if worker_iso is not None else "local_env"
    bus_size_bytes = _dir_size_bytes(bus_dir)

    healthy = bool(not is_net_fs and effective_iso.get("valid", False))

    if as_json:
        payload = {
            "ok": healthy,
            "platform": platform.system(),
            "python_version": platform.python_version(),
            "bus_dir": str(bus_dir),
            "bus_fs_type": fs_type,
            "is_network_fs": is_net_fs,
            "bus_size_bytes": bus_size_bytes,
            "db_ok": db_exists,
            "cli_in_path": cli_in_path,
            "mcp_command": mcp_path,
            "worker_alive": worker_alive,
            "worker_pid": caps.get("worker_pid") if caps else None,
            "wake_mode": caps.get("wake_mode") if caps else None,
            "heartbeat_age_seconds": hb_age,
            "isolation_source": iso_source,
            "isolation": effective_iso,
            "local_isolation_probe": local_iso,
            "runners": local_runners,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if healthy else 1

    print("gcmcp doctor")
    print("=" * 60)
    print(f"Platform       : {platform.system()} {platform.release()} (Python {platform.python_version()})")
    print(f"Bus directory  : {bus_dir} ({_format_bytes(bus_size_bytes)}, fs={fs_type or 'unknown'})")
    if is_net_fs:
        print("WARNING        : bus_dir is on a network filesystem; SQLite WAL requires local FS!")
    print(f"SQLite DB      : {db_path} ({'OK' if db_exists else 'NOT INITIALIZED YET'})")
    print(f"gcmcp in PATH  : {cli_in_path or 'NOT IN PATH'}")
    for name, rinfo in local_runners.items():
        st_str = f"OK ({rinfo.get('version')})" if rinfo.get("available") else f"UNAVAILABLE ({rinfo.get('error')})"
        print(f"Runner [{name:<5}] : {rinfo.get('binary')} -> {st_str}")
    print(
        f"Isolation ({iso_source}): {effective_iso['backend']} (valid={effective_iso.get('valid')}, "
        f"default={effective_iso['default_policy']}, max={effective_iso['max_policy']}, "
        f"allow_host={effective_iso['allow_host_policy']}, allow_auto={effective_iso.get('allow_auto_approval')})"
    )
    if effective_iso.get("config_error"):
        print(f"Isolation ERR  : {effective_iso['config_error']}")
    if worker_alive:
        print(
            f"Worker status  : RUNNING (pid={caps.get('worker_pid')}, "
            f"wake={caps.get('wake_mode')}, heartbeat {hb_age}s ago)"
        )
    elif caps is not None:
        print(f"Worker status  : STALE / OFFLINE (last heartbeat {hb_age}s ago)")
    else:
        print("Worker status  : NOT STARTED (run `gcmcp worker` or `gcmcp restart`)")
    print("-" * 60)
    print(f"MCP Command    : {mcp_path}")
    return 0 if healthy else 1


def _cmd_status(limit: int, status: str | None, runner: str | None) -> int:
    bus_dir = db.get_bus_dir()
    caps = db.read_capabilities(bus_dir=bus_dir)
    alive, hb_age = mcp_server.compute_worker_liveness(caps)
    print(f"Worker: {'ONLINE' if alive else 'OFFLINE'}" + (f" (heartbeat {hb_age}s ago)" if hb_age is not None else ""))

    tasks = db.list_tasks(limit=limit, status=status or None, runner=runner or None, bus_dir=bus_dir)
    if not tasks:
        print("No tasks found.")
        return 0

    print(f"\n{'TASK ID':<26} {'RUNNER':<8} {'STATUS':<10} {'EXIT':<6} {'TIME':<8} {'MODE':<10} {'CWD'}")
    print("-" * 104)
    for t in tasks:
        exit_str = "-" if t["exit_code"] is None else str(t["exit_code"])
        elapsed = mcp_server.compute_elapsed_seconds(t)
        time_str = "-" if elapsed is None else f"{elapsed:.1f}s"
        print(
            f"{t['id']:<26} {t['runner']:<8} {t['status']:<10} {exit_str:<6} {time_str:<8} {t['mode']:<10} {t['cwd']}"
        )
    return 0


def _cmd_logs(task_id: str | None, lines: int) -> int:
    bus_dir = db.get_bus_dir()
    safe_lines = max(1, min(int(lines), 1000))
    if task_id:
        try:
            fh, actual_path = db.open_trusted_log_for_read(task_id, bus_dir=bus_dir)
        except (FileNotFoundError, PermissionError, OSError) as exc:
            print(f"Cannot read task log: {exc}", file=sys.stderr)
            return 1
        with fh:
            tail = deque(fh, maxlen=safe_lines)
        print(f"==> {actual_path} (last {safe_lines} lines) <==")
        sys.stdout.write("".join(tail))
        return 0

    candidates: list[Path] = []
    for name in ("worker.log", "worker.launchd.stderr.log", "worker.launchd.stdout.log"):
        try:
            target = db.verify_trusted_service_log_target(name, bus_dir=bus_dir, create_dir=False)
        except (FileNotFoundError, PermissionError, OSError):
            continue
        if target.is_file() and not target.is_symlink():
            candidates.append(target)
    if not candidates:
        print(f"No trusted worker log files found in {db.get_logs_dir(bus_dir)}", file=sys.stderr)
        return 1

    target = max(candidates, key=lambda p: p.stat().st_mtime)
    try:
        dir_fd = db.open_trusted_logs_dir_fd(bus_dir, create=False)
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            fd = os.open(target.name, flags, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
    except (FileNotFoundError, PermissionError, OSError) as exc:
        print(f"Cannot open worker log {target}: {exc}", file=sys.stderr)
        return 1

    st = os.fstat(fd)
    if not stat_mod.S_ISREG(st.st_mode):
        os.close(fd)
        print(f"Refused non-regular log: {target}", file=sys.stderr)
        return 1
    with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
        tail = deque(fh, maxlen=safe_lines)
    print(f"==> {target} (last {safe_lines} lines) <==")
    sys.stdout.write("".join(tail))
    return 0


def _cmd_clean(days: int, keep_min: int, dry_run: bool) -> int:
    res = db.prune_tasks(keep_days=days, keep_min=keep_min, dry_run=dry_run)
    prefix = "[dry-run] Would prune" if dry_run else "Pruned"
    print(
        f"{prefix} {res['deleted_tasks']} task(s) and {res['deleted_logs']} log file(s) "
        f"({_format_bytes(res['freed_bytes'])}; retention={res['keep_days']}d, keep_min={res['keep_min']})."
    )
    return 0


def _resolve_launchagent_bus_dir(plist_path: Path) -> Path | None:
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
        pass
    return None


def _check_no_running_tasks(bus_dir: Path | None = None) -> tuple[bool, str | None]:
    resolved = db.get_bus_dir(bus_dir)
    running = db.list_tasks(limit=200, status="running", bus_dir=resolved)
    if running:
        ids = ", ".join(t["id"] for t in running)
        return False, f"Refusing restart while {len(running)} task(s) are running in {resolved}: {ids}"
    return True, None


def _cmd_restart() -> int:
    plist = Path.home() / "Library" / "LaunchAgents" / f"{config.PLIST_LABEL}.plist"
    if not plist.is_file():
        print(f"macOS LaunchAgent plist not found: {plist}", file=sys.stderr)
        return 1
    bus_dir = _resolve_launchagent_bus_dir(plist)
    ok, err = _check_no_running_tasks(bus_dir)
    if not ok:
        print(err, file=sys.stderr)
        return 1

    # Tolerate "not loaded" on unload, then wait for old Worker to exit & release worker.lock (P1-6).
    subprocess.run(["launchctl", "unload", "-w", str(plist)], capture_output=True, text=True, check=False)
    if not _wait_for_worker_exit(bus_dir, timeout=6.0):
        print("Warning: timed out waiting for previous Worker to release worker.lock", file=sys.stderr)

    load = subprocess.run(["launchctl", "load", "-w", str(plist)], check=False)
    if load.returncode == 0:
        print(f"Restarted LaunchAgent: {config.PLIST_LABEL}")
        return 0
    print(f"Failed to reload {config.PLIST_LABEL} (exit={load.returncode})", file=sys.stderr)
    return load.returncode


def _cmd_update(no_restart: bool) -> int:
    if not no_restart:
        plist = Path.home() / "Library" / "LaunchAgents" / f"{config.PLIST_LABEL}.plist"
        ok, err = _check_no_running_tasks(_resolve_launchagent_bus_dir(plist))
        if not ok:
            print(err, file=sys.stderr)
            return 1
    git_bin = shutil.which("git")
    uv_bin = shutil.which("uv")
    if (PROJECT_ROOT / ".git").exists() and git_bin:
        pull = subprocess.run([git_bin, "-C", str(PROJECT_ROOT), "pull", "--ff-only"], check=False)
        if pull.returncode != 0:
            return pull.returncode
    if uv_bin:
        sync = subprocess.run([uv_bin, "--directory", str(PROJECT_ROOT), "sync"], check=False)
        if sync.returncode != 0:
            return sync.returncode
    return 0 if no_restart else _cmd_restart()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="gcmcp", description="GCmcp local multi-agent MCP task bus.")
    sub = parser.add_subparsers(dest="command")

    p_doc = sub.add_parser("doctor", help="Check environment, local FS, runners, isolation, and Worker health.")
    p_doc.add_argument("--json", action="store_true", dest="as_json")

    p_st = sub.add_parser("status", help="Show Worker status and recent tasks.")
    p_st.add_argument("--limit", type=int, default=10)
    p_st.add_argument("--status", default="")
    p_st.add_argument("--runner", default="")

    p_log = sub.add_parser("logs", help="View recent Worker logs or a specific task log.")
    p_log.add_argument("task_id", nargs="?", default=None)
    p_log.add_argument("--lines", "-n", type=int, default=60)

    p_clean = sub.add_parser("clean", help="Prune old terminal tasks and log files.")
    p_clean.add_argument("--days", type=int, default=14)
    p_clean.add_argument("--keep-min", type=int, default=50)
    p_clean.add_argument("--dry-run", action="store_true")

    sub.add_parser("restart", help="Restart macOS LaunchAgent Worker.")
    p_upd = sub.add_parser("update", help="Pull latest GCmcp, sync deps, and restart Worker.")
    p_upd.add_argument("--no-restart", action="store_true")
    sub.add_parser("worker", help="Run Worker in foreground.")
    sub.add_parser("mcp", help="Run stdio MCP server.")

    args = parser.parse_args(argv)
    if args.command == "doctor":
        sys.exit(_cmd_doctor(as_json=args.as_json))
    elif args.command == "status":
        sys.exit(_cmd_status(args.limit, args.status or None, args.runner or None))
    elif args.command == "logs":
        sys.exit(_cmd_logs(args.task_id, args.lines))
    elif args.command == "clean":
        sys.exit(_cmd_clean(args.days, args.keep_min, args.dry_run))
    elif args.command == "restart":
        sys.exit(_cmd_restart())
    elif args.command == "update":
        sys.exit(_cmd_update(args.no_restart))
    elif args.command == "worker":
        worker.main()
    elif args.command == "mcp":
        mcp_server.main()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
