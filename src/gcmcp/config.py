"""Centralized configuration and environment parsing for GCmcp."""

from __future__ import annotations

from dataclasses import dataclass
import math
import os
from pathlib import Path
import stat
import subprocess
import sys
from typing import Any

DEFAULT_BUS_DIR = Path.home() / ".gcmcp"
PLIST_LABEL = "com.local.gcmcp.worker"

VALID_WAKE_MODES = ("auto", "kqueue", "poll")
NETWORK_FS_TYPES = frozenset({"smbfs", "nfs", "afpfs", "webdav", "cifs", "fuse.sshfs", "nfs4"})


def parse_env_float(name: str, default: float, *, minimum: float | None = None, maximum: float | None = None) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        val = default
    else:
        try:
            val = float(raw.strip())
            if not math.isfinite(val):
                val = default
        except ValueError:
            val = default
    if minimum is not None:
        val = max(minimum, val)
    if maximum is not None:
        val = min(maximum, val)
    return val


def parse_env_int(name: str, default: int, *, minimum: int | None = None, maximum: int | None = None) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        val = default
    else:
        try:
            val = int(raw.strip())
        except ValueError:
            val = default
    if minimum is not None:
        val = max(minimum, val)
    if maximum is not None:
        val = min(maximum, val)
    return val


def parse_env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    cleaned = raw.strip().lower()
    if cleaned in ("1", "true", "yes", "on"):
        return True
    if cleaned in ("0", "false", "no", "off"):
        return False
    return default


def get_bus_dir(bus_dir: str | Path | None = None) -> Path:
    """Resolve the GCmcp bus directory (default: ~/.gcmcp or GCMCP_BUS_DIR)."""
    if bus_dir is not None:
        return Path(os.path.expanduser(str(bus_dir))).resolve()
    raw = os.environ.get("GCMCP_BUS_DIR")
    if raw and raw.strip():
        return Path(os.path.expanduser(raw.strip())).resolve()
    return DEFAULT_BUS_DIR.resolve()


def detect_filesystem_type(path: str | Path) -> str | None:
    """Best-effort detection of the underlying filesystem type (for local FS enforcement)."""
    target = Path(os.path.realpath(str(path)))
    while not target.exists() and target.parent != target:
        target = target.parent
    if sys.platform == "darwin":
        try:
            proc = subprocess.run(
                ["/sbin/mount"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0:
                best_mount = ""
                best_fstype: str | None = None
                target_str = str(target)
                for line in proc.stdout.splitlines():
                    # Format: <dev> on <mountpoint> (<fstype>, ...)
                    if " on " not in line or "(" not in line:
                        continue
                    _, rest = line.split(" on ", 1)
                    mount_part, opts_part = rest.rsplit(" (", 1)
                    fstype = opts_part.split(",", 1)[0].rstrip(")").strip().lower()
                    if target_str == mount_part or (
                        mount_part == "/"
                        or target_str.startswith(mount_part.rstrip("/") + "/")
                    ):
                        if len(mount_part) >= len(best_mount):
                            best_mount = mount_part
                            best_fstype = fstype
                return best_fstype
        except Exception:
            return None
    return None


def is_network_filesystem(path: str | Path) -> tuple[bool, str | None]:
    """Return (is_network_fs, fstype). SQLite WAL must run on a local filesystem."""
    fstype = detect_filesystem_type(path)
    if fstype is None:
        return False, None
    return fstype in NETWORK_FS_TYPES, fstype


_DARWIN_F_GETPATH = 50
_DARWIN_PC_CASE_SENSITIVE = 11
_DARWIN_LIBC: Any = None


def _get_darwin_libc() -> Any:
    global _DARWIN_LIBC
    if _DARWIN_LIBC is None:
        import ctypes

        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        libc.pathconf.argtypes = [ctypes.c_char_p, ctypes.c_int]
        libc.pathconf.restype = ctypes.c_long
        _DARWIN_LIBC = libc
    return _DARWIN_LIBC


def detect_path_case_sensitivity(path: str | Path) -> bool | None:
    """Detect whether the volume containing `path` is case-sensitive (`True`), insensitive (`False`), or unknown (`None`)."""
    if sys.platform == "win32":
        return False
    if sys.platform != "darwin":
        return True
    cur = Path(os.path.realpath(os.path.expanduser(str(path))))
    while not cur.exists() and cur.parent != cur:
        cur = cur.parent
    try:
        libc = _get_darwin_libc()
        val = int(libc.pathconf(os.fsencode(str(cur)), _DARWIN_PC_CASE_SENSITIVE))
        if val == 1:
            return True
        if val == 0:
            return False
    except Exception:
        return None
    return None


def is_path_case_sensitive(path: str | Path) -> bool:
    """Return filesystem case-sensitivity for `path`; fail-closed with RuntimeError if indeterminate."""
    detected = detect_path_case_sensitivity(path)
    if detected is None:
        raise RuntimeError(
            f"Unable to determine filesystem case sensitivity for path {path!r} (fail-closed)"
        )
    return detected


def canonicalize_path(path: str | Path) -> Path:
    """Resolve symlinks AND recover exact kernel on-disk case on macOS without blocking on special files."""
    resolved = Path(os.path.realpath(os.path.expanduser(str(path))))
    if sys.platform != "darwin":
        return resolved
    import fcntl

    cur = resolved
    tail_parts: list[str] = []
    while cur.parent != cur:
        try:
            st = os.lstat(str(cur))
        except OSError:
            tail_parts.append(cur.name)
            cur = cur.parent
            continue
        if stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode):
            break
        # Never open FIFOs, sockets, or device nodes (would block or have side effects).
        tail_parts.append(cur.name)
        cur = cur.parent
    try:
        st = os.lstat(str(cur))
    except OSError:
        st = None
    if st is not None and (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
        fd: int | None = None
        open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(str(cur), open_flags)
            raw = fcntl.fcntl(fd, _DARWIN_F_GETPATH, b"\x00" * 1024)
            kernel_path = raw.split(b"\x00", 1)[0].decode("utf-8", errors="surrogateescape")
            if kernel_path:
                cur = Path(kernel_path)
        except OSError:
            pass
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    for part in reversed(tail_parts):
        cur = cur / part
    return cur


def path_comparison_key(path: str | Path) -> str:
    """Canonical path string normalized strictly according to the target volume's case sensitivity."""
    canon_path = canonicalize_path(path)
    canon = str(canon_path)
    if not is_path_case_sensitive(canon_path):
        return canon.lower()
    return canon


def paths_overlap(a: str | Path, b: str | Path) -> bool:
    """Fail-closed overlap check (equal or ancestor/descendant), resilient to volume case sensitivity."""
    ca = canonicalize_path(a)
    cb = canonicalize_path(b)
    if ca.exists() and cb.exists():
        try:
            if os.path.samefile(ca, cb):
                return True
        except OSError:
            pass
    pa = Path(path_comparison_key(ca))
    pb = Path(path_comparison_key(cb))
    return pa == pb or pa in pb.parents or pb in pa.parents


@dataclass(frozen=True)
class WorkerConfig:
    bus_dir: Path
    wake_mode: str = "auto"
    fallback_scan_seconds: float = 5.0
    heartbeat_interval: float = 20.0
    capabilities_interval: float = 300.0
    prune_interval: float = 3600.0
    prune_keep_days: int = 14
    prune_keep_min: int = 50
    max_agent_workers: int = 3
    max_shell_workers: int = 4
    enable_notifications: bool = False
    allow_network_fs: bool = False

    @classmethod
    def from_env(cls, bus_dir: str | Path | None = None) -> "WorkerConfig":
        resolved_bus = get_bus_dir(bus_dir)
        raw_wake = (os.environ.get("GCMCP_WAKE_MODE") or "auto").strip().lower()
        wake_mode = raw_wake if raw_wake in VALID_WAKE_MODES else "auto"
        return cls(
            bus_dir=resolved_bus,
            wake_mode=wake_mode,
            fallback_scan_seconds=parse_env_float("GCMCP_FALLBACK_SCAN_SECONDS", 5.0, minimum=0.05, maximum=60.0),
            heartbeat_interval=parse_env_float("GCMCP_HEARTBEAT_INTERVAL", 20.0, minimum=1.0, maximum=120.0),
            capabilities_interval=parse_env_float("GCMCP_CAPABILITIES_INTERVAL", 300.0, minimum=5.0, maximum=3600.0),
            prune_interval=parse_env_float("GCMCP_PRUNE_INTERVAL", 3600.0, minimum=60.0, maximum=86400.0),
            prune_keep_days=parse_env_int("GCMCP_PRUNE_KEEP_DAYS", 14, minimum=1, maximum=365),
            prune_keep_min=parse_env_int("GCMCP_PRUNE_KEEP_MIN", 50, minimum=10, maximum=10000),
            max_agent_workers=parse_env_int("GCMCP_MAX_AGENT_WORKERS", 3, minimum=1, maximum=16),
            max_shell_workers=parse_env_int("GCMCP_MAX_SHELL_WORKERS", 4, minimum=1, maximum=16),
            enable_notifications=parse_env_bool("GCMCP_ENABLE_NOTIFICATIONS", False),
            allow_network_fs=parse_env_bool("GCMCP_ALLOW_NETWORK_FS", False),
        )
