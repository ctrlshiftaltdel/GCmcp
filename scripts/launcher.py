#!/usr/bin/env python3
"""Independent trusted launcher for GCmcp (stdlib-only, Python 3.9+, runs with `base_python -I -S`).

Never loads `.venv`, `.pth`, or `sitecustomize.py` before acquiring the maintenance shared lock
or delegating maintenance commands to `scripts/maintenance_gate.py`.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
from pathlib import Path
import stat
import sys

MAINT_LOCK_FILENAME = ".gcmcp-maintenance.lock"
RELEASE_META_FILENAME = ".gcmcp-release-meta.json"
MAINT_SUBCOMMANDS = ("update", "restart", "uninstall")
READONLY_CLI_SUBCOMMANDS = frozenset({"doctor", "status", "logs"})
MODE_TO_MODULE = {
    "cli": "gcmcp.cli",
    "worker": "gcmcp.worker",
    "mcp": "gcmcp.mcp_server",
}


def _fail(msg: str, code: int = 2) -> None:
    sys.stderr.write(f"[gcmcp-launcher] Error: {msg}\n")
    sys.exit(code)


def _read_trusted_release_meta(runtime_root: Path) -> dict | None:
    meta_path = runtime_root / RELEASE_META_FILENAME
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(str(meta_path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_size > 65536:
            return None
        raw = os.read(fd, 65536).decode("utf-8", errors="strict")
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except Exception:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _resolve_roots() -> tuple[Path, Path, str]:
    """Return (install_root, runtime_root, install_mode) deterministically without env trust."""
    runtime_root = Path(__file__).resolve().parent.parent
    meta = _read_trusted_release_meta(runtime_root)
    if (
        meta is not None
        and meta.get("install_mode") == "release"
        and runtime_root.parent.name == "releases"
    ):
        return runtime_root.parent.parent, runtime_root, "release"
    return runtime_root, runtime_root, "editable"


def main(argv: list[str] | None = None) -> None:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in MODE_TO_MODULE:
        _fail(f"Expected mode in {sorted(MODE_TO_MODULE)}, got {args[:1]!r}", code=2)

    mode = args[0]
    rest = args[1:]
    install_root, runtime_root, _install_mode = _resolve_roots()

    # Maintenance subcommands bypass shared lock and delegate directly to maintenance_gate.py.
    if mode == "cli" and rest and rest[0] in MAINT_SUBCOMMANDS:
        if os.environ.get("GCMCP_WORKER_CHILD") == "1":
            _fail(
                f"Refusing `gcmcp {rest[0]}` inside a Worker child process (GCMCP_WORKER_CHILD=1). "
                "Run maintenance from an external terminal.",
                code=2,
            )
        gate_script = runtime_root / "scripts" / "maintenance_gate.py"
        if not gate_script.is_file():
            _fail(f"Missing maintenance gate script: {gate_script}", code=2)
        os.execv(sys.executable, [sys.executable, "-I", "-S", str(gate_script), rest[0], *rest[1:]])

    # Runtime entrypoints: acquire non-blocking shared lock on `.gcmcp-maintenance.lock` BEFORE loading `.venv`.
    lock_path = install_root / MAINT_LOCK_FILENAME
    readonly_cli = mode == "cli" and bool(rest) and rest[0] in READONLY_CLI_SUBCOMMANDS
    worker_child = os.environ.get("GCMCP_WORKER_CHILD") == "1"
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    if readonly_cli:
        try:
            lock_fd = os.open(str(lock_path), os.O_RDONLY | nofollow | nonblock)
        except FileNotFoundError:
            if worker_child:
                _fail(f"Maintenance lock missing inside Worker child process: {lock_path}", code=75)
            try:
                lock_fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | nofollow, 0o600)
            except OSError as exc:
                _fail(f"Unable to open maintenance lock {lock_path}: {exc}", code=75)
        except OSError as exc:
            _fail(f"Unable to open maintenance lock {lock_path}: {exc}", code=75)
    else:
        flags = os.O_RDWR | os.O_CREAT | nofollow
        try:
            lock_fd = os.open(str(lock_path), flags, 0o600)
        except OSError as exc:
            _fail(f"Unable to open maintenance lock {lock_path}: {exc}", code=75)

    try:
        st = os.fstat(lock_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            os.close(lock_fd)
            _fail(f"Refusing non-regular or untrusted maintenance lock {lock_path}", code=75)
    except OSError as exc:
        os.close(lock_fd)
        _fail(f"Failed inspecting maintenance lock {lock_path}: {exc}", code=75)

    try:
        fcntl.flock(lock_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(lock_fd)
        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
            _fail("GCmcp offline maintenance is currently in progress; retry after maintenance finishes.", code=75)
        _fail(f"Failed acquiring shared maintenance lock {lock_path}: {exc}", code=75)

    try:
        os.set_inheritable(lock_fd, True)
    except OSError as exc:
        os.close(lock_fd)
        _fail(f"Failed marking maintenance lock FD inheritable: {exc}", code=75)

    venv_python = runtime_root / ".venv" / "bin" / "python"
    if not venv_python.is_file():
        os.close(lock_fd)
        _fail(f"GCmcp virtual environment python not found: {venv_python}", code=2)

    os.environ["GCMCP_MAINT_LOCK_FD"] = str(lock_fd)
    module_name = MODE_TO_MODULE[mode]
    # `-I` isolates PYTHONPATH / user-site / sys.path[0]=cwd while keeping `.venv/lib/python*/site-packages`.
    os.execv(str(venv_python), [str(venv_python), "-I", "-m", module_name, *rest])


if __name__ == "__main__":
    main()
