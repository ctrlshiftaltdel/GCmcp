"""Centralized configuration, strict path identity, pure-Python git root detection, and lock FD adoption."""

from __future__ import annotations

from dataclasses import dataclass
import errno
import math
import os
from pathlib import Path
import stat
import subprocess
import sys
from typing import Any, Literal

DEFAULT_BUS_DIR = Path.home() / ".gcmcp"
PLIST_LABEL = "com.local.gcmcp.worker"
INSTALL_ID_FILENAME = ".gcmcp-install-id"
MAINT_LOCK_FILENAME = ".gcmcp-maintenance.lock"
MAINT_COORD_LOCK_FILENAME = ".gcmcp-maint-coord.lock"
INSTALL_MANIFEST_FILENAME = ".gcmcp-install-manifest.json"
RELEASE_META_FILENAME = ".gcmcp-release-meta.json"
DEFAULT_PRUNE_KEEP_DAYS = 7
DEFAULT_PRUNE_KEEP_MIN = 50
DEFAULT_PRUNE_MAX_TASKS = 5000

VALID_WAKE_MODES = ("auto", "kqueue", "poll")
NETWORK_FS_TYPES = frozenset({"smbfs", "nfs", "afpfs", "webdav", "cifs", "fuse.sshfs", "nfs4"})

_DARWIN_F_GETPATH = 50
_DARWIN_PC_CASE_SENSITIVE = 11

_ADOPTED_MAINT_LOCK_FD: int | None = None


class SymlinkRejectedError(PermissionError):
    """Raised when a symlink component is encountered during strict O_NOFOLLOW traversal."""


@dataclass(frozen=True)
class InstallLayout:
    """Deterministic self-discovered installation layout (never trusts external env overrides)."""

    install_root: Path
    runtime_root: Path
    install_mode: Literal["release", "editable"]
    release_tag: str | None = None


_CACHED_INSTALL_LAYOUT: tuple[str, str, InstallLayout] | None = None


def _read_trusted_json_marker(path: Path) -> dict[str, Any] | None:
    """Read a small regular JSON marker file owned by the current euid without following symlinks."""
    import json

    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_size > 65536:
            return None
        chunks: list[bytes] = []
        remaining = 65536
        while remaining > 0:
            chunk = os.read(fd, min(8192, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = json.loads(b"".join(chunks).decode("utf-8", errors="strict"))
        return data if isinstance(data, dict) else None
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def clear_install_layout_cache() -> None:
    """Clear the cached InstallLayout (primarily for isolated tests)."""
    global _CACHED_INSTALL_LAYOUT
    _CACHED_INSTALL_LAYOUT = None


def resolve_install_layout(*, force_refresh: bool = False) -> InstallLayout:
    """Deterministically discover (install_root, runtime_root, install_mode, release_tag).

    Never reads GCMCP_INSTALL_ROOT or any external env variable so runtime self-protection
    cannot be redirected by environment injection.
    """
    global _CACHED_INSTALL_LAYOUT
    cache_key_file = str(Path(__file__).resolve())
    cache_key_prefix = str(sys.prefix)
    if (
        not force_refresh
        and _CACHED_INSTALL_LAYOUT is not None
        and _CACHED_INSTALL_LAYOUT[0] == cache_key_file
        and _CACHED_INSTALL_LAYOUT[1] == cache_key_prefix
    ):
        return _CACHED_INSTALL_LAYOUT[2]

    pkg_file = Path(cache_key_file)
    venv_parent: Path | None = (
        Path(sys.prefix).resolve().parent if sys.prefix != sys.base_prefix else None
    )

    layout: InstallLayout | None = None

    # 1. Release mode (versioned immutable subdirectory): <install_root>/releases/<tag>/.venv
    if venv_parent is not None:
        meta = _read_trusted_json_marker(venv_parent / RELEASE_META_FILENAME)
        if (
            meta is not None
            and meta.get("install_mode") == "release"
            and venv_parent.parent.name == "releases"
            and (venv_parent / "scripts" / "launcher.py").is_file()
        ):
            inst_root = venv_parent.parent.parent
            raw_tag = meta.get("tag")
            tag = raw_tag.strip() if isinstance(raw_tag, str) and raw_tag.strip() else None
            layout = InstallLayout(
                install_root=inst_root,
                runtime_root=venv_parent,
                install_mode="release",
                release_tag=tag,
            )

    # 2. Editable / local source mode: <repo>/src/gcmcp/config.py
    if (
        layout is None
        and len(pkg_file.parents) >= 3
        and pkg_file.parents[1].name == "src"
        and (pkg_file.parents[2] / "pyproject.toml").is_file()
        and (pkg_file.parents[2] / "scripts" / "launcher.py").is_file()
    ):
        root = pkg_file.parents[2]
        layout = InstallLayout(install_root=root, runtime_root=root, install_mode="editable")

    # 3. Non-editable install inside a local source checkout (e.g. CI `uv sync --no-editable`)
    if (
        layout is None
        and venv_parent is not None
        and (venv_parent / "pyproject.toml").is_file()
        and (venv_parent / "scripts" / "launcher.py").is_file()
    ):
        layout = InstallLayout(install_root=venv_parent, runtime_root=venv_parent, install_mode="editable")

    # 4. Fallback (e.g. isolated unit-test venv)
    if layout is None:
        fallback = pkg_file.parents[2] if len(pkg_file.parents) >= 3 else pkg_file.parent
        layout = InstallLayout(install_root=fallback, runtime_root=fallback, install_mode="editable")

    _CACHED_INSTALL_LAYOUT = (cache_key_file, cache_key_prefix, layout)
    return layout


def get_install_root() -> Path:
    """Return the canonical GCmcp installation root (stable control-plane anchor)."""
    return resolve_install_layout().install_root


def get_runtime_root() -> Path:
    """Return the active GCmcp runtime root (`releases/<tag>` in release mode, repo root in editable mode)."""
    return resolve_install_layout().runtime_root


def get_install_mode() -> Literal["release", "editable"]:
    """Return the active GCmcp installation mode ('release' or 'editable')."""
    return resolve_install_layout().install_mode


def read_install_manifest(install_root: Path | None = None) -> dict[str, Any] | None:
    """Read `<install_root>/.gcmcp-install-manifest.json` if present as a trusted regular file."""
    root = install_root or get_install_root()
    return _read_trusted_json_marker(root / INSTALL_MANIFEST_FILENAME)


def read_install_instance_id(install_root: Path | None = None) -> str | None:
    """Read `<install_root>/.gcmcp-install-id` if present as a regular non-symlink file."""
    root = install_root or get_install_root()
    id_file = root / INSTALL_ID_FILENAME
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(str(id_file), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 256:
            return None
        raw = os.read(fd, 256).decode("utf-8", errors="strict").strip()
        return raw or None
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def adopt_maintenance_lock_fd() -> int | None:
    """Adopt inherited GCMCP_MAINT_LOCK_FD from launcher.py, clear env, and mark FD_CLOEXEC."""
    global _ADOPTED_MAINT_LOCK_FD
    raw = os.environ.pop("GCMCP_MAINT_LOCK_FD", None)
    if raw is None or not raw.strip():
        return _ADOPTED_MAINT_LOCK_FD
    try:
        fd = int(raw.strip())
    except ValueError:
        return _ADOPTED_MAINT_LOCK_FD
    if fd < 3:
        return _ADOPTED_MAINT_LOCK_FD
    try:
        os.fstat(fd)
        os.set_inheritable(fd, False)
    except OSError:
        return _ADOPTED_MAINT_LOCK_FD
    _ADOPTED_MAINT_LOCK_FD = fd
    return fd


def get_adopted_maintenance_lock_fd() -> int | None:
    """Return the currently adopted maintenance lock FD, if any."""
    return _ADOPTED_MAINT_LOCK_FD


def release_adopted_maintenance_lock_fd() -> None:
    """Close and clear the adopted maintenance lock FD before exec'ing maintenance_gate.py."""
    global _ADOPTED_MAINT_LOCK_FD
    fd = _ADOPTED_MAINT_LOCK_FD
    _ADOPTED_MAINT_LOCK_FD = None
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass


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


def validate_lexical_path(raw: str | Path) -> str:
    """Lexical pre-check for absolute paths before any filesystem traversal.

    Rejects:
    - empty or non-absolute paths
    - NUL bytes or lone UTF-16 surrogates
    - '.' or '..' path segments
    - '/System' (case-insensitive first segment)
    """
    text = str(raw)
    if not text:
        raise ValueError("Path must not be empty")
    if "\x00" in text:
        raise ValueError("Path must not contain NUL byte")
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("Path contains invalid Unicode surrogate characters") from exc
    if not text.startswith("/"):
        raise ValueError(f"Path must be absolute: {text!r}")

    segments = [seg for seg in text.split("/") if seg != ""]
    for seg in segments:
        if seg in (".", ".."):
            raise ValueError(f"Path must not contain relative segment {seg!r}: {text!r}")
    if segments and segments[0].lower() == "system":
        raise ValueError(f"Refusing /System path: {text!r}")
    return "/" + "/".join(segments)


def get_fd_kernel_path(fd: int) -> Path:
    """Recover exact kernel on-disk path for an open FD on macOS via F_GETPATH."""
    if sys.platform != "darwin":
        raise RuntimeError("get_fd_kernel_path requires macOS F_GETPATH")
    import fcntl

    raw = fcntl.fcntl(fd, _DARWIN_F_GETPATH, b"\x00" * 1024)
    kernel_path = raw.split(b"\x00", 1)[0].decode("utf-8", errors="surrogateescape")
    if not kernel_path:
        raise OSError("F_GETPATH returned empty path")
    return Path(kernel_path)


def detect_fd_case_sensitivity(fd: int) -> bool | None:
    """Detect volume case-sensitivity from an open FD using POSIX fpathconf."""
    if sys.platform == "win32":
        return False
    if sys.platform != "darwin":
        return True
    try:
        val = int(os.fpathconf(fd, _DARWIN_PC_CASE_SENSITIVE))
        if val == 1:
            return True
        if val == 0:
            return False
    except Exception:
        return None
    return None


def is_fd_case_sensitive(fd: int) -> bool:
    """Return case-sensitivity for an open FD; fail-closed with RuntimeError if indeterminate."""
    detected = detect_fd_case_sensitivity(fd)
    if detected is None:
        raise RuntimeError("Unable to determine filesystem case sensitivity from FD (fail-closed)")
    return detected


def detect_path_case_sensitivity(path: str | Path) -> bool | None:
    """Detect whether the volume containing `path` is case-sensitive (`True`), insensitive (`False`), or unknown (`None`)."""
    if sys.platform == "win32":
        return False
    if sys.platform != "darwin":
        return True
    cur = Path(os.path.realpath(os.path.expanduser(str(path))))
    while cur.parent != cur:
        try:
            st = os.lstat(str(cur))
        except OSError:
            cur = cur.parent
            continue
        if stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode):
            break
        cur = cur.parent
    fd: int | None = None
    open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(cur), open_flags)
        return detect_fd_case_sensitivity(fd)
    except Exception:
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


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


def normalize_key_for_case_sensitivity(path_str: str, *, case_sensitive: bool) -> str:
    """Normalize a canonical path string preserving Unicode ß (using .lower(), never .casefold())."""
    cleaned = path_str.rstrip("/") or "/"
    return cleaned if case_sensitive else cleaned.lower()


def path_comparison_key(path: str | Path) -> str:
    """Canonical path string normalized strictly according to the target volume's case sensitivity."""
    canon_path = canonicalize_path(path)
    canon = str(canon_path)
    case_sensitive = is_path_case_sensitive(canon_path)
    return normalize_key_for_case_sensitivity(canon, case_sensitive=case_sensitive)


def open_strict_dir_fd(path: str | Path) -> tuple[int, Path, bool]:
    """Traverse every component of `path` with O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC.

    Returns (dir_fd, kernel_path, case_sensitive). Caller owns `dir_fd` and MUST close it.
    Raises ValueError on lexical violation, SymlinkRejectedError on any symlink component,
    FileNotFoundError / NotADirectoryError / OSError otherwise.
    """
    normalized = validate_lexical_path(path)
    segments = [seg for seg in normalized.split("/") if seg]
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

    cur_fd = os.open("/", dir_flags)
    try:
        for seg in segments:
            try:
                nxt_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.EMLINK):
                    raise SymlinkRejectedError(f"Refusing symlink component {seg!r} in {normalized}") from exc
                if exc.errno == errno.ENOTDIR:
                    is_lnk = False
                    try:
                        st = os.lstat(seg, dir_fd=cur_fd)
                        is_lnk = stat.S_ISLNK(st.st_mode)
                    except OSError:
                        pass
                    if is_lnk:
                        raise SymlinkRejectedError(f"Refusing symlink component {seg!r} in {normalized}") from exc
                raise
            os.close(cur_fd)
            cur_fd = nxt_fd

        if sys.platform == "darwin":
            kernel_path = get_fd_kernel_path(cur_fd)
        else:
            kernel_path = Path(normalized)
        case_sensitive = is_fd_case_sensitive(cur_fd)
        return cur_fd, kernel_path, case_sensitive
    except Exception:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


def resolve_strict_path_identity(
    path: str | Path,
    *,
    allow_missing_tail: bool = False,
) -> tuple[Path, str]:
    """Strictly traverse `path` with O_NOFOLLOW + F_GETPATH + fpathconf to produce (canonical_path, comparison_key).

    When `allow_missing_tail=True`, stops at the deepest existing ancestor directory FD and appends
    lexically validated remaining tail segments.
    """
    normalized = validate_lexical_path(path)
    segments = [seg for seg in normalized.split("/") if seg]
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

    cur_fd = os.open("/", dir_flags)
    tail: list[str] = []
    try:
        for idx, seg in enumerate(segments):
            try:
                nxt_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.EMLINK):
                    raise SymlinkRejectedError(f"Refusing symlink component {seg!r} in {normalized}") from exc
                if exc.errno == errno.ENOTDIR:
                    is_lnk = False
                    try:
                        st = os.lstat(seg, dir_fd=cur_fd)
                        is_lnk = stat.S_ISLNK(st.st_mode)
                    except OSError:
                        pass
                    if is_lnk:
                        raise SymlinkRejectedError(f"Refusing symlink component {seg!r} in {normalized}") from exc
                    # Final component may be a regular file; open without O_DIRECTORY to verify no symlink.
                    if idx == len(segments) - 1:
                        file_flags = (
                            os.O_RDONLY
                            | getattr(os, "O_NOFOLLOW", 0)
                            | getattr(os, "O_NONBLOCK", 0)
                            | getattr(os, "O_CLOEXEC", 0)
                        )
                        f_fd = os.open(seg, file_flags, dir_fd=cur_fd)
                        try:
                            f_path = get_fd_kernel_path(f_fd) if sys.platform == "darwin" else Path(normalized)
                            cs = is_fd_case_sensitive(f_fd)
                            return f_path, normalize_key_for_case_sensitivity(str(f_path), case_sensitive=cs)
                        finally:
                            os.close(f_fd)
                    raise
                if exc.errno == errno.ENOENT and allow_missing_tail:
                    tail = segments[idx:]
                    break
                raise
            os.close(cur_fd)
            cur_fd = nxt_fd

        base_path = get_fd_kernel_path(cur_fd) if sys.platform == "darwin" else Path("/" + "/".join(segments[: len(segments) - len(tail)]))
        cs = is_fd_case_sensitive(cur_fd)
        full_path = base_path.joinpath(*tail) if tail else base_path
        return full_path, normalize_key_for_case_sensitivity(str(full_path), case_sensitive=cs)
    finally:
        try:
            os.close(cur_fd)
        except OSError:
            pass


def paths_overlap_keys(key_a: str, key_b: str) -> bool:
    """Pure in-memory overlap check (equal or ancestor/descendant) on precomputed comparison keys."""
    ka = key_a.rstrip("/") or "/"
    kb = key_b.rstrip("/") or "/"
    if ka == kb or ka == "/" or kb == "/":
        return True
    return kb.startswith(ka + "/") or ka.startswith(kb + "/")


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
    ka = path_comparison_key(ca)
    kb = path_comparison_key(cb)
    return paths_overlap_keys(ka, kb)


def _is_git_root_dir(candidate: Path) -> bool:
    """Pure-Python check whether `candidate/.git` is a git repo dir or worktree/submodule gitdir file."""
    git_entry = candidate / ".git"
    try:
        st = os.lstat(str(git_entry))
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return False
    if stat.S_ISDIR(st.st_mode):
        return True
    if stat.S_ISREG(st.st_mode):
        fd: int | None = None
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
            fd = os.open(str(git_entry), flags)
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return False
            head = os.read(fd, 4096)
            first_line = head.splitlines()[0].decode("utf-8", errors="replace").strip() if head else ""
            return first_line.lower().startswith("gitdir:")
        except OSError:
            return False
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    return False


def find_git_project_root(directory: str | Path, *, canonicalized: bool = False) -> Path:
    """Shared pure-Python `.git` upward scanner (supports `.git` dir and worktree/submodule `.git` file).

    Never spawns an external `git` subprocess so enqueue-time and pre-exec verification agree identically.
    """
    start = Path(directory) if canonicalized else canonicalize_path(directory)
    if not start.is_dir():
        return start
    cur = start
    while True:
        if _is_git_root_dir(cur):
            return cur
        if cur.parent == cur:
            break
        cur = cur.parent
    return start


@dataclass(frozen=True)
class WorkerConfig:
    bus_dir: Path
    wake_mode: str = "auto"
    fallback_scan_seconds: float = 5.0
    heartbeat_interval: float = 20.0
    capabilities_interval: float = 300.0
    prune_interval: float = 3600.0
    prune_keep_days: int = DEFAULT_PRUNE_KEEP_DAYS
    prune_keep_min: int = DEFAULT_PRUNE_KEEP_MIN
    prune_max_tasks: int = DEFAULT_PRUNE_MAX_TASKS
    max_agent_workers: int = 3
    max_shell_workers: int = 4
    max_file_workers: int = 4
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
            prune_keep_days=parse_env_int("GCMCP_PRUNE_KEEP_DAYS", DEFAULT_PRUNE_KEEP_DAYS, minimum=1, maximum=365),
            prune_keep_min=parse_env_int("GCMCP_PRUNE_KEEP_MIN", DEFAULT_PRUNE_KEEP_MIN, minimum=10, maximum=10000),
            prune_max_tasks=parse_env_int("GCMCP_PRUNE_MAX_TASKS", DEFAULT_PRUNE_MAX_TASKS, minimum=0, maximum=100000),
            max_agent_workers=parse_env_int("GCMCP_MAX_AGENT_WORKERS", 3, minimum=1, maximum=16),
            max_shell_workers=parse_env_int("GCMCP_MAX_SHELL_WORKERS", 4, minimum=1, maximum=16),
            max_file_workers=parse_env_int("GCMCP_MAX_FILE_WORKERS", 4, minimum=1, maximum=16),
            enable_notifications=parse_env_bool("GCMCP_ENABLE_NOTIFICATIONS", False),
            allow_network_fs=parse_env_bool("GCMCP_ALLOW_NETWORK_FS", False),
        )
