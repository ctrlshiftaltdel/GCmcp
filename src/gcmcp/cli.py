"""Unified CLI for GCmcp (`gcmcp doctor|status|logs|clean|restart|update|uninstall|worker|mcp`)."""

from __future__ import annotations

import argparse
from collections import deque
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import sqlite3
import stat as stat_mod
import subprocess
import sys
from typing import Any

from gcmcp import __version__, config, db, isolation, mcp_server, worker
from gcmcp.runners import build_default_registry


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


def _is_outside_root(candidate: Path, root: Path) -> bool:
    try:
        return not config.paths_overlap(candidate, root)
    except (OSError, RuntimeError):
        return False


def _probe_isolated_python(candidate: Path) -> bool:
    """Verify candidate is a real executable Python >= 3.9 that runs cleanly with `-I -S` (rejects CLT stub)."""
    if not candidate.is_file() or not os.access(str(candidate), os.X_OK):
        return False
    try:
        proc = subprocess.run(
            [str(candidate), "-I", "-S", "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _resolve_external_base_python() -> str | None:
    """Resolve an executable base Python strictly outside `<install_root>` and `<runtime_root>/.venv`."""
    layout = config.resolve_install_layout()
    candidates: list[Path] = []

    pyvenv_cfg = Path(sys.prefix) / "pyvenv.cfg"
    if pyvenv_cfg.is_file():
        try:
            for line in pyvenv_cfg.read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    if k.strip().lower() == "home":
                        candidates.append(Path(v.strip()) / "python3")
                        break
        except OSError:
            pass

    if sys.base_prefix and sys.base_prefix != sys.prefix:
        candidates.append(Path(sys.base_prefix) / "bin" / "python3")

    uv_bin = shutil.which("uv")
    if uv_bin:
        try:
            proc = subprocess.run([uv_bin, "python", "find", ">=3.11"], capture_output=True, text=True, timeout=5, check=False)
            if proc.returncode == 0 and proc.stdout.strip():
                candidates.append(Path(proc.stdout.strip()))
        except Exception:
            pass

    candidates.append(Path("/usr/bin/python3"))

    seen: set[str] = set()
    for cand in candidates:
        key = str(cand)
        if key in seen:
            continue
        seen.add(key)
        if not _is_outside_root(cand, layout.install_root):
            continue
        if not _is_outside_root(cand, layout.runtime_root):
            continue
        if _probe_isolated_python(cand):
            return str(cand)
    return None


def _inspect_bus_wrappers(bus_dir: Path) -> dict[str, Any]:
    """Check `$BUS_DIR/bin/gcmcp*` wrappers and their configured `base_python` executability."""
    wrappers: dict[str, Any] = {}
    detected_base_python: str | None = None
    all_ok = True
    for name in ("gcmcp", "gcmcp-worker", "gcmcp-mcp"):
        p = bus_dir / "bin" / name
        info: dict[str, Any] = {
            "path": str(p),
            "exists": p.is_file(),
            "executable": p.is_file() and os.access(str(p), os.X_OK),
            "base_python": None,
            "base_python_ok": False,
        }
        if info["executable"]:
            try:
                lines = [ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
                for ln in lines:
                    if ln.startswith("exec "):
                        parts = shlex.split(ln)
                        if len(parts) >= 2:
                            bp = parts[1]
                            info["base_python"] = bp
                            info["base_python_ok"] = Path(bp).is_file() and os.access(bp, os.X_OK)
                            if detected_base_python is None:
                                detected_base_python = bp
                        break
            except Exception:
                pass
        if not (info["exists"] and info["executable"] and info["base_python_ok"]):
            all_ok = False
        wrappers[name] = info
    return {
        "wrappers_ok": all_ok,
        "base_python": detected_base_python,
        "base_python_ok": bool(wrappers) and all(w["base_python_ok"] for w in wrappers.values()),
        "wrappers": wrappers,
    }


def _cmd_doctor(as_json: bool = False) -> int:
    """Read-only health check (never mutates/creates bus.db as a side effect)."""
    layout = config.resolve_install_layout()
    bus_dir = db.get_bus_dir()
    is_net_fs, fs_type = config.is_network_filesystem(bus_dir)
    db_path = db.get_db_path(bus_dir)
    db_exists = db_path.is_file()
    caps = db.read_capabilities(bus_dir=bus_dir)
    worker_alive, hb_age = mcp_server.compute_worker_liveness(caps)

    local_install_id = config.read_install_instance_id(layout.install_root)
    worker_install_id = caps.get("install_instance_id") if isinstance(caps, dict) else None
    install_id_mismatch = bool(
        worker_alive
        and local_install_id
        and worker_install_id
        and local_install_id != worker_install_id
    )

    bus_mcp = bus_dir / "bin" / "gcmcp-mcp"
    mcp_path = str(bus_mcp)
    cli_in_path = shutil.which("gcmcp")
    wrapper_check = _inspect_bus_wrappers(bus_dir)

    registry = build_default_registry()
    local_runners = {r.name: r.probe_capabilities(timeout=6.0).to_dict() for r in registry.all()}
    local_iso_cfg = isolation.IsolationConfig.from_env()
    local_iso = isolation.probe_isolation_backend(local_iso_cfg)
    local_protected = isolation.build_protected_paths(
        bus_dir=bus_dir,
        runners=registry.all(),
        allowed_project_roots=local_iso_cfg.allowed_project_roots,
    )
    local_file_tools = isolation.validate_file_roots(local_iso_cfg, local_protected)

    worker_iso = caps.get("isolation") if (worker_alive and isinstance(caps, dict) and isinstance(caps.get("isolation"), dict)) else None
    worker_ft = caps.get("file_tools") if (worker_alive and isinstance(caps, dict) and isinstance(caps.get("file_tools"), dict)) else None
    effective_iso = worker_iso or local_iso
    effective_ft = worker_ft or local_file_tools
    iso_source = "worker" if worker_iso is not None else "local_env"
    bus_size_bytes = _dir_size_bytes(bus_dir)

    try:
        db_bytes = db_path.stat().st_size if (db_path.is_file() and not db_path.is_symlink()) else 0
    except OSError:
        db_bytes = 0
    wal_path = bus_dir / "bus.db-wal"
    try:
        wal_bytes = wal_path.stat().st_size if (wal_path.is_file() and not wal_path.is_symlink()) else 0
    except OSError:
        wal_bytes = 0
    logs_dir = db.get_logs_dir(bus_dir)
    log_file_count = 0
    try:
        if logs_dir.is_dir() and not logs_dir.is_symlink():
            with os.scandir(logs_dir) as it:
                for entry in it:
                    try:
                        if (
                            entry.name.endswith(".log")
                            and not entry.is_symlink()
                            and entry.is_file(follow_symlinks=False)
                        ):
                            log_file_count += 1
                    except OSError:
                        continue
    except OSError:
        log_file_count = 0
    prune_keep_days = config.parse_env_int(
        "GCMCP_PRUNE_KEEP_DAYS",
        config.DEFAULT_PRUNE_KEEP_DAYS,
        minimum=1,
        maximum=365,
    )

    healthy = bool(not is_net_fs and effective_iso.get("valid", False) and not install_id_mismatch)

    if as_json:
        payload = {
            "ok": healthy,
            "version": __version__,
            "install_mode": layout.install_mode,
            "install_root": str(layout.install_root),
            "runtime_root": str(layout.runtime_root),
            "release_tag": layout.release_tag,
            "platform": platform.system(),
            "python_version": platform.python_version(),
            "bus_dir": str(bus_dir),
            "bus_fs_type": fs_type,
            "is_network_fs": is_net_fs,
            "bus_size_bytes": bus_size_bytes,
            "db_ok": db_exists,
            "db_bytes": db_bytes,
            "wal_bytes": wal_bytes,
            "log_file_count": log_file_count,
            "prune_keep_days": prune_keep_days,
            "cli_in_path": cli_in_path,
            "mcp_command": mcp_path,
            "wrappers_ok": wrapper_check["wrappers_ok"],
            "base_python": wrapper_check["base_python"],
            "base_python_ok": wrapper_check["base_python_ok"],
            "wrappers": wrapper_check["wrappers"],
            "worker_alive": worker_alive,
            "worker_pid": caps.get("worker_pid") if caps else None,
            "local_install_instance_id": local_install_id,
            "install_instance_id": worker_install_id,
            "install_id_mismatch": install_id_mismatch,
            "wake_mode": caps.get("wake_mode") if caps else None,
            "heartbeat_age_seconds": hb_age,
            "isolation_source": iso_source,
            "isolation": effective_iso,
            "local_isolation_probe": local_iso,
            "file_tools": effective_ft,
            "runners": local_runners,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if healthy else 1

    print("gcmcp doctor")
    print("=" * 60)
    print(f"Version        : {__version__} (mode={layout.install_mode}" + (f", tag={layout.release_tag})" if layout.release_tag else ")"))
    print(f"Install root   : {layout.install_root}")
    print(f"Runtime root   : {layout.runtime_root}")
    print(f"Platform       : {platform.system()} {platform.release()} (Python {platform.python_version()})")
    print(f"Bus directory  : {bus_dir} ({_format_bytes(bus_size_bytes)}, fs={fs_type or 'unknown'})")
    if is_net_fs:
        print("WARNING        : bus_dir is on a network filesystem; SQLite WAL requires local FS!")
    print(f"SQLite DB      : {db_path} ({'OK' if db_exists else 'NOT INITIALIZED YET'})")
    print(f"gcmcp in PATH  : {cli_in_path or 'NOT IN PATH'}")
    print(
        f"Bus wrappers   : {'OK' if wrapper_check['wrappers_ok'] else 'MISSING/BROKEN'} "
        f"(base_python={wrapper_check['base_python'] or 'unknown'}, ok={wrapper_check['base_python_ok']})"
    )
    if install_id_mismatch:
        print(
            f"WARNING        : install_instance_id mismatch! local={local_install_id} vs active worker={worker_install_id}"
        )
    for name, rinfo in local_runners.items():
        st_str = f"OK ({rinfo.get('version')})" if rinfo.get("available") else f"UNAVAILABLE ({rinfo.get('error')})"
        print(f"Runner [{name:<5}] : {rinfo.get('binary')} -> {st_str}")
    print(
        f"Isolation ({iso_source}): {effective_iso['backend']} (valid={effective_iso.get('valid')}, "
        f"default={effective_iso['default_policy']}, max={effective_iso['max_policy']}, "
        f"allow_host={effective_iso['allow_host_policy']}, allow_auto={effective_iso.get('allow_auto_approval')})"
    )
    print(
        f"File tools     : read={effective_ft.get('read_enabled')}, patch={effective_ft.get('patch_enabled')}"
        + (f" (disabled: {effective_ft.get('disabled_reason')})" if effective_ft.get("disabled_reason") else "")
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

    try:
        tasks = db.list_tasks(
            limit=limit,
            status=status or None,
            runner=runner or None,
            bus_dir=bus_dir,
            read_only_conn=True,
        )
    except sqlite3.OperationalError as exc:
        print(f"Cannot read task database in read-only mode: {exc}", file=sys.stderr)
        return 1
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


def _cmd_clean(days: int, keep_min: int, max_tasks: int, dry_run: bool) -> int:
    res = db.prune_tasks(keep_days=days, keep_min=keep_min, max_tasks=max_tasks, dry_run=dry_run)
    prefix = "[dry-run] Would prune" if dry_run else "Pruned"
    print(
        f"{prefix} {res['deleted_tasks']} task(s) and {res['deleted_logs']} log file(s) "
        f"({_format_bytes(res['freed_bytes'])}; retention={res['keep_days']}d, "
        f"keep_min={res['keep_min']}, max_tasks={res['max_tasks']})."
    )
    return 0


def _run_maintenance_gate(subcmd: str, extra_args: list[str] | None = None) -> int:
    if os.environ.get("GCMCP_WORKER_CHILD") == "1":
        print(
            f"Error: refusing `gcmcp {subcmd}` inside a Worker child process (GCMCP_WORKER_CHILD=1).",
            file=sys.stderr,
        )
        return 2
    gate = config.get_runtime_root() / "scripts" / "maintenance_gate.py"
    if not gate.is_file():
        print(f"Error: maintenance_gate.py not found at {gate}", file=sys.stderr)
        return 1
    base_python = _resolve_external_base_python()
    if not base_python:
        print(
            "Error: unable to locate an external base Python outside the GCmcp virtual environment (fail-closed).",
            file=sys.stderr,
        )
        return 1
    cmd = [base_python, "-I", "-S", str(gate), subcmd, *(extra_args or [])]
    config.release_adopted_maintenance_lock_fd()
    os.execv(base_python, cmd)
    return 1  # pragma: no cover


def _cmd_restart() -> int:
    return _run_maintenance_gate("restart")


def _cmd_update(
    *,
    version: str | None = None,
    check: bool = False,
    force: bool = False,
    no_restart: bool = False,
    no_launchagent: bool = False,
    repo: str | None = None,
    bundle_file: str | None = None,
    checksums_file: str | None = None,
) -> int:
    extra: list[str] = []
    if version:
        extra.extend(["--version", version])
    if check:
        extra.append("--check")
    if force:
        extra.append("--force")
    if no_restart:
        extra.append("--no-restart")
    if no_launchagent:
        extra.append("--no-launchagent")
    if repo:
        extra.extend(["--repo", repo])
    if bundle_file:
        extra.extend(["--bundle-file", bundle_file])
    if checksums_file:
        extra.extend(["--checksums-file", checksums_file])
    return _run_maintenance_gate("update", extra)


def _cmd_uninstall(
    *,
    purge_bus: bool = False,
    purge_cache: bool = False,
    remove_venv: bool = False,
    yes: bool = False,
    force: bool = False,
    no_launchagent: bool = False,
    bus_dir: str | None = None,
) -> int:
    extra: list[str] = []
    if purge_bus:
        extra.append("--purge-bus")
    if purge_cache:
        extra.append("--purge-cache")
    if remove_venv:
        extra.append("--remove-venv")
    if yes:
        extra.append("--yes")
    if force:
        extra.append("--force")
    if no_launchagent:
        extra.append("--no-launchagent")
    if bus_dir:
        extra.extend(["--bus-dir", bus_dir])
    return _run_maintenance_gate("uninstall", extra)


def main(argv: list[str] | None = None) -> None:
    config.adopt_maintenance_lock_fd()
    parser = argparse.ArgumentParser(prog="gcmcp", description="GCmcp local multi-agent MCP task bus.")
    sub = parser.add_subparsers(dest="command")

    p_doc = sub.add_parser("doctor", help="Check environment, local FS, runners, isolation, file tools, and Worker health.")
    p_doc.add_argument("--json", action="store_true", dest="as_json")

    p_st = sub.add_parser("status", help="Show Worker status and recent tasks.")
    p_st.add_argument("--limit", type=int, default=10)
    p_st.add_argument("--status", default="")
    p_st.add_argument("--runner", default="")

    p_log = sub.add_parser("logs", help="View recent Worker logs or a specific task log.")
    p_log.add_argument("task_id", nargs="?", default=None)
    p_log.add_argument("--lines", "-n", type=int, default=60)

    p_clean = sub.add_parser("clean", help="Prune old terminal tasks and log files.")
    p_clean.add_argument("--days", type=int, default=config.DEFAULT_PRUNE_KEEP_DAYS)
    p_clean.add_argument("--keep-min", type=int, default=config.DEFAULT_PRUNE_KEEP_MIN)
    p_clean.add_argument("--max-tasks", type=int, default=config.DEFAULT_PRUNE_MAX_TASKS)
    p_clean.add_argument("--dry-run", action="store_true")

    sub.add_parser("restart", help="Restart macOS LaunchAgent Worker.")

    p_upd = sub.add_parser("update", help="Update GCmcp (release bundle or editable git repo) and restart Worker.")
    p_upd.add_argument("--version", default=None, help="Target release tag (e.g. v1.1.0 or latest; release mode only).")
    p_upd.add_argument("--check", action="store_true", help="Check for available updates without modifying installation.")
    p_upd.add_argument("--force", action="store_true", help="Force reinstall even if already on the target version.")
    p_upd.add_argument("--no-restart", action="store_true", help="Complete update without starting/reloading LaunchAgent.")
    p_upd.add_argument("--no-launchagent", action="store_true", help="Skip LaunchAgent operations (for isolated/CI installs).")
    p_upd.add_argument("--repo", default=None, help="Override GitHub release repository slug (owner/repo).")
    p_upd.add_argument("--bundle-file", default=None, help="Offline release bundle tar.gz (requires --checksums-file).")
    p_upd.add_argument("--checksums-file", default=None, help="Offline SHA256SUMS.txt (requires --bundle-file).")

    p_un = sub.add_parser("uninstall", help="Safely uninstall GCmcp LaunchAgent, wrappers, and runtime.")
    p_un.add_argument("--purge-bus", action="store_true", help="Also delete GCMCP_BUS_DIR (bus.db, logs, etc.). Requires --yes or TTY.")
    p_un.add_argument("--purge-cache", action="store_true", help="Also delete ~/.cache/gcmcp (never touches ~/.codex or ~/.gemini).")
    p_un.add_argument("--remove-venv", action="store_true", help="In editable mode, also remove <repo>/.venv.")
    p_un.add_argument("--yes", "-y", action="store_true", help="Confirm destructive flags like --purge-bus non-interactively.")
    p_un.add_argument("--force", action="store_true", help="Proceed when LaunchAgent is not loaded or unresponsive.")
    p_un.add_argument("--no-launchagent", action="store_true", help="Skip LaunchAgent unload/removal (for isolated/CI installs).")
    p_un.add_argument("--bus-dir", default=None, help="Override GCmcp bus directory.")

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
        sys.exit(_cmd_clean(args.days, args.keep_min, args.max_tasks, args.dry_run))
    elif args.command == "restart":
        sys.exit(_cmd_restart())
    elif args.command == "update":
        sys.exit(
            _cmd_update(
                version=args.version,
                check=args.check,
                force=args.force,
                no_restart=args.no_restart,
                no_launchagent=args.no_launchagent,
                repo=args.repo,
                bundle_file=args.bundle_file,
                checksums_file=args.checksums_file,
            )
        )
    elif args.command == "uninstall":
        sys.exit(
            _cmd_uninstall(
                purge_bus=args.purge_bus,
                purge_cache=args.purge_cache,
                remove_venv=args.remove_venv,
                yes=args.yes,
                force=args.force,
                no_launchagent=args.no_launchagent,
                bus_dir=args.bus_dir,
            )
        )
    elif args.command == "worker":
        worker.main()
    elif args.command == "mcp":
        mcp_server.main()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
