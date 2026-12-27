#!/usr/bin/env python3
"""Offline maintenance coordinator for GCmcp (`install`, `install-release`, `update`, `restart`, `uninstall`).

Stdlib-only, Python 3.9+ compatible, executed via `<base_python> -I -S scripts/maintenance_gate.py`.
Never imports from `.venv` so upgrades/syncs remain strictly isolated from the runtime environment.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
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
import tarfile
import time
import uuid
from typing import Any

PLIST_LABEL = "com.local.gcmcp.worker"
INSTALL_ID_FILENAME = ".gcmcp-install-id"
MAINT_LOCK_FILENAME = ".gcmcp-maintenance.lock"
MAINT_COORD_LOCK_FILENAME = ".gcmcp-maint-coord.lock"
INSTALL_MANIFEST_FILENAME = ".gcmcp-install-manifest.json"
RELEASE_META_FILENAME = ".gcmcp-release-meta.json"
MIN_SQLITE_VERSION = (3, 35, 0)

DEFAULT_RELEASE_REPO = "ctrlshiftaltdel/GCmcp"
SUPPORTED_SCHEMA_VERSION = 1
MAX_TAR_MEMBER_BYTES = 50 * 1024 * 1024  # 50 MiB per-member safety cap

TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?$")
BUNDLE_FILENAME_TAG_RE = re.compile(r"^gcmcp-runtime-(v[0-9]+\.[0-9]+\.[0-9]+(?:[.-][0-9A-Za-z.]+)?)\.tar\.gz$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
WHEEL_REL_RE = re.compile(r"^wheels/gcmcp-[0-9A-Za-z_.+!-]+-py3-none-any\.whl$")
_DARWIN_PC_CASE_SENSITIVE = 11
BUS_MARKERS = ("bus.db", "capabilities.json", "worker.lock", "bin/gcmcp-worker", "bin/gcmcp")

REQUIRED_BUNDLE_SCRIPTS = (
    "launcher.py",
    "maintenance_gate.py",
    "com.local.gcmcp.worker.plist.example",
    "wait_pr_ci.sh",
)
EXECUTABLE_BUNDLE_SCRIPTS = frozenset({"launcher.py", "maintenance_gate.py", "wait_pr_ci.sh"})

NETWORK_FS_TYPES = frozenset({"smbfs", "nfs", "afpfs", "webdav", "cifs", "fuse.sshfs", "nfs4"})

PRESERVE_ENV_KEYS = (
    "GCMCP_ALLOWED_PROJECT_ROOTS",
    "GCMCP_HOST_ALLOWED_ROOTS",
    "GCMCP_ALLOW_HOST_POLICY",
    "GCMCP_ALLOW_AUTO_APPROVAL",
    "GCMCP_DEFAULT_WRITE_POLICY",
    "GCMCP_MAX_WRITE_POLICY",
    "GCMCP_WAKE_MODE",
    "GCMCP_MAX_FILE_WORKERS",
    "GCMCP_PRUNE_KEEP_DAYS",
    "GCMCP_PRUNE_KEEP_MIN",
    "GCMCP_PRUNE_MAX_TASKS",
    "GCMCP_PRUNE_INTERVAL",
)


def _eprint(msg: str) -> None:
    sys.stderr.write(f"[gcmcp-maint] {msg}\n")
    sys.stderr.flush()


def _info(msg: str) -> None:
    sys.stdout.write(f"==> {msg}\n")
    sys.stdout.flush()


def _is_valid_repo_slug(repo: Any) -> bool:
    if not isinstance(repo, str) or not REPO_RE.match(repo):
        return False
    owner, name = repo.split("/", 1)
    return owner not in (".", "..") and name not in (".", "..")


def _read_trusted_json_file(path: Path) -> dict[str, Any] | None:
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(str(path), flags)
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


def _resolve_script_roots() -> tuple[Path, Path, str]:
    """Return (install_root, runtime_root, install_mode) deterministically from __file__."""
    runtime_root = Path(__file__).resolve().parent.parent
    meta = _read_trusted_json_file(runtime_root / RELEASE_META_FILENAME)
    if (
        meta is not None
        and meta.get("install_mode") == "release"
        and runtime_root.parent.name == "releases"
    ):
        return runtime_root.parent.parent, runtime_root, "release"
    return runtime_root, runtime_root, "editable"


def _canonical_path(path: str | Path) -> Path:
    return Path(os.path.realpath(os.path.expanduser(str(path))))


def _is_path_case_sensitive(path: str | Path) -> bool:
    """Detect whether the filesystem volume hosting `path` is case-sensitive (pure stdlib)."""
    if sys.platform != "darwin":
        return True
    probe = _canonical_path(path)
    while probe.parent != probe:
        try:
            st = os.lstat(str(probe))
            if stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode):
                break
        except OSError:
            pass
        probe = probe.parent
    try:
        fd = os.open(
            str(probe),
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0),
        )
    except OSError:
        return False
    try:
        val = os.fpathconf(fd, _DARWIN_PC_CASE_SENSITIVE)
        return val == 1
    except OSError:
        return False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _path_cmp_key(path: str | Path) -> str:
    """Volume-aware comparison key (preserves case on CS volumes; uses .lower() on CI APFS volumes)."""
    canon = str(_canonical_path(path)).rstrip("/") or "/"
    return canon if _is_path_case_sensitive(canon) else canon.lower()


def _keys_overlap(ka: str, kb: str) -> bool:
    ka = ka.rstrip("/") or "/"
    kb = kb.rstrip("/") or "/"
    if ka == kb or ka == "/" or kb == "/":
        return True
    return kb.startswith(ka + "/") or ka.startswith(kb + "/")


def _paths_overlap(a: str | Path, b: str | Path) -> bool:
    return _keys_overlap(_path_cmp_key(a), _path_cmp_key(b))


def _broad_forbidden_root_keys(*, force_lower: bool = False) -> set[str]:
    candidates = [
        "/",
        "/Users",
        "/home",
        "/var",
        "/private",
        "/private/var",
        "/tmp",
        "/private/tmp",
        "/etc",
        "/private/etc",
        "/usr",
        "/System",
        "/Library",
        "/Applications",
        os.path.expanduser("~"),
    ]
    keys: set[str] = set()
    for item in candidates:
        if not item:
            continue
        try:
            k = _path_cmp_key(item)
            keys.add(k.lower() if force_lower else k)
        except OSError:
            continue
    return keys


def _broad_shared_install_root_keys(*, force_lower: bool = False) -> set[str]:
    home = os.path.expanduser("~")
    candidates = [
        "/opt",
        "/opt/homebrew",
        "/opt/homebrew/bin",
        "/usr/local",
        "/usr/local/bin",
        os.path.join(home, "Library"),
        os.path.join(home, ".local"),
        os.path.join(home, ".local", "share"),
        os.path.join(home, ".local", "bin"),
        os.path.join(home, ".config"),
        os.path.join(home, ".cache"),
        os.path.join(home, ".ssh"),
        os.path.join(home, ".codex"),
        os.path.join(home, ".gemini"),
        os.path.join(home, ".gemini", "antigravity-cli"),
        os.path.join(home, "Projects"),
        os.path.join(home, "Documents"),
        os.path.join(home, "Desktop"),
        os.path.join(home, "Downloads"),
    ]
    keys = _broad_forbidden_root_keys(force_lower=force_lower)
    for item in candidates:
        if not item:
            continue
        try:
            k = _path_cmp_key(item)
            keys.add(k.lower() if force_lower else k)
        except OSError:
            continue
    return keys


def _sensitive_overlap_keys(*, force_lower: bool = False) -> list[str]:
    home = os.path.expanduser("~")
    candidates = [
        os.path.join(home, ".ssh"),
        os.path.join(home, ".codex"),
        os.path.join(home, ".gemini"),
        os.path.join(home, ".gemini", "antigravity-cli"),
        os.path.join(home, "Library"),
        "/usr/local/bin",
        "/opt/homebrew/bin",
    ]
    out: list[str] = []
    for item in candidates:
        if not item:
            continue
        try:
            k = _path_cmp_key(item)
            out.append(k.lower() if force_lower else k)
        except OSError:
            continue
    return out


def _is_overly_broad_root(path: str | Path) -> bool:
    try:
        key = _path_cmp_key(path)
        if key in _broad_forbidden_root_keys():
            return True
        if sys.platform == "darwin" and key.lower() in _broad_forbidden_root_keys(force_lower=True):
            return True
        return False
    except OSError:
        return True


def _is_overly_broad_install_root(path: str | Path) -> bool:
    try:
        key = _path_cmp_key(path)
        if key in _broad_shared_install_root_keys():
            return True
        for sens in _sensitive_overlap_keys():
            if _keys_overlap(key, sens):
                return True
        if sys.platform == "darwin":
            low = key.lower()
            if low in _broad_shared_install_root_keys(force_lower=True):
                return True
            for sens in _sensitive_overlap_keys(force_lower=True):
                if _keys_overlap(low, sens):
                    return True
        return False
    except OSError:
        return True


def _looks_like_source_repo(path: Path) -> bool:
    if not path.exists():
        return False
    return (
        (path / ".git").exists()
        or (path / "src" / "gcmcp").exists()
        or (path / "pyproject.toml").exists()
    )


def _is_network_filesystem(path: Path) -> tuple[bool, str | None]:
    target = _canonical_path(path)
    while not target.exists() and target.parent != target:
        target = target.parent
    if sys.platform != "darwin":
        return False, None
    try:
        proc = subprocess.run(["/sbin/mount"], capture_output=True, text=True, timeout=3, check=False)
        if proc.returncode != 0:
            return False, None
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
                mount_part == "/" or target_str.startswith(mount_part.rstrip("/") + "/")
            ):
                if len(mount_part) >= len(best_mount):
                    best_mount = mount_part
                    best_fstype = fstype
        return (best_fstype in NETWORK_FS_TYPES if best_fstype else False), best_fstype
    except Exception:
        return False, None


def _extract_plist_bus_dirs(plist_path: Path) -> tuple[bool, Path | None, Path | None, str]:
    """Parse plist fail-closed and return (parsed_ok, env_bus_dir, prog_bus_dir, error_reason)."""
    if not plist_path.exists() and not plist_path.is_symlink():
        return True, None, None, ""
    if plist_path.is_symlink():
        return False, None, None, f"LaunchAgent plist {plist_path} is a symlink (fail-closed)."
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(plist_path), flags)
    except OSError as exc:
        return False, None, None, f"Unable to open LaunchAgent plist {plist_path} ({exc})."
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1024 * 1024:
            return False, None, None, f"LaunchAgent plist {plist_path} is not a valid regular file (fail-closed)."
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = plistlib.loads(fh.read())
    except Exception as exc:
        return False, None, None, f"Failed parsing LaunchAgent plist {plist_path} ({exc})."
    finally:
        if fd >= 0:
            os.close(fd)

    if not isinstance(data, dict):
        return False, None, None, f"LaunchAgent plist {plist_path} root is not a dictionary."

    env_bus: Path | None = None
    env_vars = data.get("EnvironmentVariables")
    if isinstance(env_vars, dict):
        raw_env = env_vars.get("GCMCP_BUS_DIR")
        if isinstance(raw_env, str) and raw_env.strip():
            env_bus = Path(os.path.expanduser(raw_env.strip())).resolve()

    prog_bus: Path | None = None
    prog_args = data.get("ProgramArguments")
    if isinstance(prog_args, list) and prog_args and isinstance(prog_args[0], str) and prog_args[0].strip():
        p0 = Path(os.path.expanduser(prog_args[0].strip()))
        if p0.name == "gcmcp-worker" and p0.parent.name == "bin":
            cand_bus = p0.parent.parent.resolve()
            if cand_bus.name != ".venv" and not _is_overly_broad_install_root(cand_bus):
                prog_bus = cand_bus

    return True, env_bus, prog_bus, ""


def _verify_plist_bus_match(plist_path: Path, bus_dir: Path) -> tuple[bool, Path | None, str]:
    """Fail-closed check that an existing LaunchAgent plist unambiguously matches `bus_dir`."""
    if not plist_path.exists() and not plist_path.is_symlink():
        return True, None, ""
    ok, env_bus, prog_bus, err = _extract_plist_bus_dirs(plist_path)
    if not ok:
        return False, None, err
    if env_bus is not None and prog_bus is not None and _path_cmp_key(env_bus) != _path_cmp_key(prog_bus):
        return (
            False,
            env_bus,
            f"LaunchAgent plist {plist_path} has conflicting GCMCP_BUS_DIR ({env_bus}) vs ProgramArguments ({prog_bus}).",
        )
    resolved = env_bus or prog_bus
    if resolved is None:
        return (
            False,
            None,
            f"LaunchAgent plist {plist_path} does not identify a GCmcp bus_dir via GCMCP_BUS_DIR or ProgramArguments (fail-closed).",
        )
    if _path_cmp_key(resolved) != _path_cmp_key(bus_dir):
        return (
            False,
            resolved,
            f"GCMCP_BUS_DIR ({bus_dir}) differs from LaunchAgent plist ({resolved}).",
        )
    return True, resolved, ""


def _get_bus_dir(plist_path: Path, explicit_bus_dir: str | Path | None = None) -> Path:
    if explicit_bus_dir is not None and str(explicit_bus_dir).strip():
        return Path(os.path.expanduser(str(explicit_bus_dir).strip())).resolve()
    env_bus = os.environ.get("GCMCP_BUS_DIR", "").strip()
    if env_bus:
        return Path(os.path.expanduser(env_bus)).resolve()
    ok, env_p, prog_p, _ = _extract_plist_bus_dirs(plist_path)
    if ok:
        if env_p is not None:
            return env_p
        if prog_p is not None:
            return prog_p
    return (Path.home() / ".gcmcp").resolve()


def _infer_install_root_from_runtime(rt: Path) -> Path:
    """Resolve `install_root` from a discovered `runtime_root` without misclassifying editable repos under `releases/`."""
    if rt.parent.name == "releases":
        meta = _read_trusted_json_file(rt / RELEASE_META_FILENAME)
        if meta is not None and meta.get("install_mode") == "release":
            return rt.parent.parent
        if not rt.exists():
            parent_manifest = _read_trusted_json_file(rt.parent.parent / INSTALL_MANIFEST_FILENAME)
            if parent_manifest is not None and parent_manifest.get("install_mode") == "release":
                return rt.parent.parent
    return rt


def _detect_active_runtime_root(bus_dir: Path) -> Path | None:
    """Infer the currently active runtime_root from `$BUS_DIR/bin/gcmcp-worker`."""
    worker_bin = bus_dir / "bin" / "gcmcp-worker"
    if not worker_bin.exists() and not worker_bin.is_symlink():
        return None
    if worker_bin.is_symlink():
        try:
            target = Path(os.path.realpath(str(worker_bin)))
            # Phase 2 direct symlink: <root>/.venv/bin/gcmcp-worker
            if len(target.parents) >= 3 and target.parents[1].name == ".venv":
                return target.parents[2]
        except OSError:
            return None
        return None
    try:
        text = worker_bin.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("exec "):
            continue
        try:
            parts = shlex.split(stripped)
        except ValueError:
            continue
        for tok in parts:
            if tok.endswith("/scripts/launcher.py") or tok.endswith("scripts/launcher.py"):
                lp = Path(tok)
                try:
                    lp = lp.resolve()
                except OSError:
                    pass
                return lp.parent.parent
    return None


def _detect_active_install_root(bus_dir: Path) -> Path | None:
    """Infer the currently active install_root from `$BUS_DIR/bin/gcmcp-worker`."""
    rt = _detect_active_runtime_root(bus_dir)
    if rt is None:
        return None
    return _infer_install_root_from_runtime(rt)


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


def _acquire_ordered_locks(lock_paths: list[Path], *, timeout: float) -> list[int] | None:
    """Acquire exclusive flocks in canonical lexicographical path order to prevent AB-BA deadlocks."""
    dedup: dict[str, Path] = {}
    for lp in lock_paths:
        key = _path_cmp_key(lp)
        dedup[key] = lp
    ordered = [dedup[k] for k in sorted(dedup.keys())]
    fds: list[int] = []
    try:
        for lp in ordered:
            fd = _open_flock_ex(lp, timeout=timeout)
            if fd is None:
                for held in reversed(fds):
                    _close_flock(held)
                return None
            fds.append(fd)
        return fds
    except Exception:
        for held in reversed(fds):
            _close_flock(held)
        raise


def _release_locks(fds: list[int] | None) -> None:
    if not fds:
        return
    for fd in reversed(fds):
        _close_flock(fd)
    fds.clear()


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


def _is_outside_dir(candidate: Path, root: Path) -> bool:
    try:
        ck = _path_cmp_key(candidate)
        rk = _path_cmp_key(root)
        return ck != rk and not ck.startswith(rk.rstrip("/") + "/")
    except OSError:
        return False


def _probe_isolated_python(candidate: Path) -> bool:
    """Verify candidate is a real executable Python >= 3.9 that runs cleanly under `-I -S` (rejects CLT stub)."""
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


def _resolve_base_python(install_root: Path, runtime_root: Path | None = None) -> str:
    """Resolve a live base Python outside `<install_root>` (pyvenv.cfg home -> uv python find -> /usr/bin/python3)."""
    eff_rt = runtime_root or install_root
    candidates: list[Path] = []
    pyvenv_cfg = eff_rt / ".venv" / "pyvenv.cfg"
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
    uv_bin = shutil.which("uv")
    if uv_bin:
        proc = subprocess.run([uv_bin, "python", "find", ">=3.11"], capture_output=True, text=True, check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            candidates.append(Path(proc.stdout.strip()))
    if sys.executable:
        candidates.append(Path(sys.executable))
    candidates.append(Path("/usr/bin/python3"))

    seen: set[str] = set()
    for cand in candidates:
        key = str(cand)
        if key in seen:
            continue
        seen.add(key)
        if _is_outside_dir(cand, install_root) and _is_outside_dir(cand, eff_rt):
            if _probe_isolated_python(cand):
                return str(cand)
    raise RuntimeError(
        f"Unable to locate a working external base Python >= 3.9 outside {install_root} (fail-closed)."
    )


def _write_atomic_bytes(dst: Path, content: bytes, mode: int = 0o600) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        os.write(fd, content)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(str(tmp), str(dst))


def _write_atomic_executable(dst: Path, content: str) -> None:
    _write_atomic_bytes(dst, content.encode("utf-8"), mode=0o755)


def _write_json_atomic(dst: Path, data: dict[str, Any], mode: int = 0o600) -> None:
    payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    _write_atomic_bytes(dst, payload, mode=mode)


def _update_current_symlink(install_root: Path, release_dir: Path) -> None:
    """Atomically point `<install_root>/current` -> `releases/<dir_name>`."""
    rel_target = f"releases/{release_dir.name}"
    tmp_link = install_root / f".current.{os.getpid()}.tmp"
    if tmp_link.is_symlink() or tmp_link.exists():
        tmp_link.unlink()
    os.symlink(rel_target, str(tmp_link))
    os.replace(str(tmp_link), str(install_root / "current"))


def _install_launchers(
    runtime_root: Path,
    bus_dir: Path,
    base_python: str,
    *,
    local_bin: Path | None = None,
) -> None:
    """Install 2-line POSIX wrappers at `$BUS_DIR/bin/gcmcp*` and symlink `~/.local/bin/gcmcp*`."""
    launcher_py = str(_canonical_path(runtime_root) / "scripts" / "launcher.py")
    bus_bin = bus_dir / "bin"
    eff_local_bin = local_bin if local_bin is not None else (Path.home() / ".local" / "bin")
    bus_bin.mkdir(parents=True, exist_ok=True)
    eff_local_bin.mkdir(parents=True, exist_ok=True)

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
        link = eff_local_bin / name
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
    del local_bin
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
                _write_atomic_bytes(dst, meta["bytes"], mode=int(meta.get("mode", 0o755)))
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
    _write_atomic_bytes(id_path, (new_id + "\n").encode("ascii"), mode=0o600)
    return new_id


def _write_plist_atomic(runtime_root: Path, bus_dir: Path, plist_path: Path) -> None:
    tpl_path = runtime_root / "scripts" / f"{PLIST_LABEL}.plist.example"
    home_dir = str(Path.home())
    proj_root = str(runtime_root)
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


def _check_venv_sqlite_version(runtime_root: Path) -> None:
    venv_py = runtime_root / ".venv" / "bin" / "python"
    proc = subprocess.run(
        [
            str(venv_py),
            "-I",
            "-c",
            "import sqlite3, sys; print(sqlite3.sqlite_version); sys.exit(0 if sqlite3.sqlite_version_info >= (3, 35, 0) else 1)",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f".venv Python SQLite version check failed (need >= 3.35.0): {proc.stdout.strip()} {proc.stderr.strip()}"
        )


def _smoke_test_release_venv(release_dir: Path) -> str:
    venv_py = release_dir / ".venv" / "bin" / "python"
    proc = subprocess.run(
        [str(venv_py), "-I", "-c", "import gcmcp, gcmcp.config as c; print(gcmcp.__version__); assert c.get_install_mode() == 'release'"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Release venv smoke test failed: {proc.stdout.strip()} {proc.stderr.strip()}")
    return proc.stdout.strip()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _parse_sha256sums(checksums_path: Path, target_filename: str) -> str:
    """Strictly parse SHA256SUMS.txt for `target_filename`; reject missing, duplicate, or invalid digests."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(checksums_path), flags)
    except OSError as exc:
        raise RuntimeError(f"Missing or invalid checksums file: {checksums_path}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1024 * 1024:
            raise RuntimeError(f"Invalid checksums file: {checksums_path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            content = fh.read().decode("utf-8", errors="strict")
    finally:
        if fd >= 0:
            os.close(fd)

    matches: list[str] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
        if not m:
            raise RuntimeError(f"Malformed line in {checksums_path}: {raw_line!r}")
        digest = m.group(1).lower()
        name = m.group(2).strip()
        if name == target_filename or Path(name).name == target_filename:
            matches.append(digest)
    if len(matches) == 0:
        raise RuntimeError(f"No SHA-256 entry found for {target_filename!r} in {checksums_path}")
    if len(matches) > 1:
        raise RuntimeError(f"Ambiguous duplicate SHA-256 entries for {target_filename!r} in {checksums_path}")
    return matches[0]


def _validate_safe_rel_path(rel: str, *, allow_trailing_slash: bool = False) -> tuple[Path, list[str]]:
    """Strictly validate raw POSIX relative path (never relies on Path().parts collapsing `.` or `//`)."""
    if not rel or "\x00" in rel or "\\" in rel or rel.startswith("/"):
        raise RuntimeError(f"Unsafe relative path in archive/manifest: {rel!r}")
    trimmed = rel[:-1] if (allow_trailing_slash and rel.endswith("/")) else rel
    if not trimmed or trimmed.endswith("/"):
        raise RuntimeError(f"Malformed relative path in archive/manifest: {rel!r}")
    parts = trimmed.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise RuntimeError(f"Traversal/dot/empty segment forbidden in archive/manifest: {rel!r}")
    return Path(*parts), parts


def _verify_and_extract_bundle(
    bundle_path: Path,
    checksums_path: Path,
    expected_tag: str,
    dest_dir: Path,
) -> tuple[Path, dict[str, Any]]:
    """3-layer integrity verification (Layers 1 & 2) + safe member-by-member tar extraction on a single FD."""
    if not TAG_RE.match(expected_tag):
        raise RuntimeError(f"Invalid release tag format: {expected_tag!r}")

    expected_tar_sha = _parse_sha256sums(checksums_path, bundle_path.name)

    # Open bundle ONCE with O_NOFOLLOW so Layer 1 SHA-256 and Layer 2 tar extraction share the exact same inode/FD.
    b_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        b_fd = os.open(str(bundle_path), b_flags)
    except OSError as exc:
        raise RuntimeError(f"Missing or invalid bundle file: {bundle_path}") from exc

    top_name: str
    extracted_files: set[str] = set()
    try:
        b_st = os.fstat(b_fd)
        if not stat.S_ISREG(b_st.st_mode):
            raise RuntimeError(f"Bundle is not a regular file: {bundle_path}")
        with os.fdopen(b_fd, "rb") as b_fh:
            b_fd = -1
            h = hashlib.sha256()
            while True:
                chunk = b_fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
            actual_tar_sha = h.hexdigest()
            if actual_tar_sha != expected_tar_sha:
                raise RuntimeError(
                    f"Bundle SHA-256 mismatch for {bundle_path.name}: expected {expected_tar_sha}, got {actual_tar_sha}"
                )
            b_fh.seek(0)

            dest_dir.mkdir(parents=True, exist_ok=True)
            top_dirs: set[str] = set()
            seen_member_keys: set[str] = set()
            validated_members: list[tuple[tarfile.TarInfo, Path, list[str]]] = []

            with tarfile.open(fileobj=b_fh, mode="r:gz") as tf:
                members = tf.getmembers()
                if not members:
                    raise RuntimeError("Empty release bundle archive")

                # Pre-check ALL members before writing anything to disk.
                for m in members:
                    if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo() or m.isdev():
                        raise RuntimeError(f"Forbidden non-regular/link/device tar member: {m.name!r}")
                    if not (m.isfile() or m.isdir()):
                        raise RuntimeError(f"Unsupported tar member type for: {m.name!r}")
                    if m.isfile() and (m.size < 0 or m.size > MAX_TAR_MEMBER_BYTES):
                        raise RuntimeError(f"Tar member exceeds size cap ({m.size} bytes): {m.name!r}")
                    rel_p, parts = _validate_safe_rel_path(m.name, allow_trailing_slash=m.isdir())
                    if m.isfile() and len(parts) < 2:
                        raise RuntimeError(f"Top-level regular file forbidden in archive: {m.name!r}")
                    norm_key = "/".join(parts)
                    cmp_key = norm_key.lower() if sys.platform == "darwin" else norm_key
                    if cmp_key in seen_member_keys:
                        raise RuntimeError(f"Duplicate tar member path: {m.name!r}")
                    seen_member_keys.add(cmp_key)
                    top_dirs.add(parts[0])
                    validated_members.append((m, rel_p, parts))

                if len(top_dirs) != 1:
                    raise RuntimeError(
                        f"Bundle archive must have exactly one top-level directory, found: {sorted(top_dirs)}"
                    )
                top_name = next(iter(top_dirs))

                for m, rel_p, parts in validated_members:
                    target = dest_dir / rel_p
                    if m.isdir():
                        target.mkdir(parents=True, exist_ok=True)
                        os.chmod(str(target), 0o755)
                    elif m.isfile():
                        target.parent.mkdir(parents=True, exist_ok=True)
                        src_fh = tf.extractfile(m)
                        if src_fh is None:
                            raise RuntimeError(f"Unable to read tar member: {m.name!r}")
                        safe_mode = 0o755 if (m.mode & 0o111) else 0o644
                        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                        fd = os.open(str(target), flags, safe_mode)
                        written = 0
                        try:
                            while True:
                                buf = src_fh.read(65536)
                                if not buf:
                                    break
                                written += len(buf)
                                if written > MAX_TAR_MEMBER_BYTES:
                                    raise RuntimeError(f"Extracted tar member exceeded size cap: {m.name!r}")
                                os.write(fd, buf)
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                        extracted_files.add("/".join(parts[1:]))
    finally:
        if b_fd >= 0:
            os.close(b_fd)

    bundle_root = dest_dir / top_name
    manifest_path = bundle_root / "RELEASE_MANIFEST.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise RuntimeError("Bundle missing RELEASE_MANIFEST.json")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8", errors="strict"))
    if not isinstance(manifest, dict):
        raise RuntimeError("RELEASE_MANIFEST.json must be a JSON object")

    schema_ver = manifest.get("schema_version")
    if isinstance(schema_ver, bool) or not isinstance(schema_ver, int) or schema_ver < 1 or schema_ver > SUPPORTED_SCHEMA_VERSION:
        raise RuntimeError(f"Unsupported RELEASE_MANIFEST schema_version: {schema_ver!r}")

    if manifest.get("tag") != expected_tag:
        raise RuntimeError(
            f"RELEASE_MANIFEST tag mismatch: expected {expected_tag!r}, got {manifest.get('tag')!r}"
        )

    version = manifest.get("version")
    if not isinstance(version, str) or not version.strip():
        raise RuntimeError("RELEASE_MANIFEST missing valid 'version'")

    files_map = manifest.get("files")
    if not isinstance(files_map, dict) or not files_map:
        raise RuntimeError("RELEASE_MANIFEST missing non-empty 'files' map")

    # Verify every file in manifest exists, matches size & SHA-256, and no unlisted files exist.
    expected_set = set(files_map.keys()) | {"RELEASE_MANIFEST.json"}
    unexpected = extracted_files - expected_set
    if unexpected:
        raise RuntimeError(f"Bundle contains unexpected unlisted files: {sorted(unexpected)}")

    for rel_str, meta in files_map.items():
        rel_p, _ = _validate_safe_rel_path(rel_str)
        if not isinstance(meta, dict):
            raise RuntimeError(f"Invalid manifest entry for {rel_str!r}")
        exp_sha = meta.get("sha256")
        exp_size = meta.get("size")
        if not isinstance(exp_sha, str) or not SHA256_RE.match(exp_sha):
            raise RuntimeError(f"Invalid sha256 in manifest for {rel_str!r}")
        if isinstance(exp_size, bool) or not isinstance(exp_size, int) or exp_size < 0 or exp_size > MAX_TAR_MEMBER_BYTES:
            raise RuntimeError(f"Invalid size in manifest for {rel_str!r}")
        fpath = bundle_root / rel_p
        if not fpath.is_file() or fpath.is_symlink():
            raise RuntimeError(f"Manifest file missing or symlink: {rel_str!r}")
        actual_size = fpath.stat().st_size
        if actual_size != exp_size:
            raise RuntimeError(f"Size mismatch for {rel_str!r}: expected {exp_size}, got {actual_size}")
        actual_sha = _sha256_file(fpath)
        if actual_sha != exp_sha.lower():
            raise RuntimeError(f"SHA-256 mismatch for {rel_str!r}: expected {exp_sha}, got {actual_sha}")

    # Verify required runtime files are present.
    raw_wheel_rel = manifest.get("wheel")
    if raw_wheel_rel is None:
        wheel_rel = f"wheels/gcmcp-{version}-py3-none-any.whl"
    else:
        if not isinstance(raw_wheel_rel, str) or not WHEEL_REL_RE.match(raw_wheel_rel):
            raise RuntimeError(f"Invalid 'wheel' path in RELEASE_MANIFEST: {raw_wheel_rel!r}")
        wheel_rel = raw_wheel_rel
    required_entries = {"requirements.txt", wheel_rel} | {f"scripts/{s}" for s in REQUIRED_BUNDLE_SCRIPTS}
    missing_req = required_entries - set(files_map.keys())
    if missing_req:
        raise RuntimeError(f"Bundle manifest missing required runtime files: {sorted(missing_req)}")

    return bundle_root, manifest


def _curl_resolve_latest_tag(repo: str) -> str:
    if not _is_valid_repo_slug(repo):
        raise RuntimeError(f"Invalid GitHub repository slug: {repo!r}")
    curl_bin = "/usr/bin/curl" if Path("/usr/bin/curl").is_file() else (shutil.which("curl") or "curl")
    url = f"https://github.com/{repo}/releases/latest"
    expected_prefix = f"https://github.com/{repo}/releases/tag/"
    proc = subprocess.run(
        [curl_bin, "-fsSI", "--proto", "=https", "--tlsv1.2", "--proto-redir", "=https", url],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed resolving latest release tag from {repo}: {proc.stderr.strip()}")
    for line in proc.stdout.splitlines():
        if line.lower().startswith("location:"):
            loc = line.split(":", 1)[1].strip()
            if loc[:len(expected_prefix)].lower() == expected_prefix.lower():
                tag = loc[len(expected_prefix):].split("?", 1)[0].split("#", 1)[0]
                if "/" not in tag and TAG_RE.match(tag):
                    return tag
    raise RuntimeError(f"Unable to extract valid release tag from redirect headers for {repo}")


def _curl_download(url: str, dst: Path) -> None:
    curl_bin = "/usr/bin/curl" if Path("/usr/bin/curl").is_file() else (shutil.which("curl") or "curl")
    dst.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [curl_bin, "-fsSL", "--proto", "=https", "--tlsv1.2", "--proto-redir", "=https", "-o", str(dst), url],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"curl download failed ({url}): {proc.stderr.strip()}")


def _prebuild_release_dir(
    install_root: Path,
    bundle_path: Path,
    checksums_path: Path,
    expected_tag: str,
    *,
    active_runtime_root: Path | None = None,
    active_runtime_roots: list[Path] | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Build `<install_root>/releases/<tag>` with zero disruption to any running Worker.

    On any failure, cleans up both staging and the new release_dir before raising.
    """
    uv_bin = shutil.which("uv")
    if not uv_bin:
        raise RuntimeError("uv is required. Install uv first.")

    install_root.mkdir(parents=True, exist_ok=True)
    staging_parent = install_root / ".staging"
    staging_parent.mkdir(mode=0o700, exist_ok=True)
    try:
        os.chmod(str(staging_parent), 0o700)
    except OSError:
        pass
    stage_dir = staging_parent / f"stage-{os.getpid()}-{int(time.time() * 1000)}"
    stage_dir.mkdir(mode=0o700, exist_ok=False)

    releases_dir = install_root / "releases"
    releases_dir.mkdir(parents=True, exist_ok=True)

    protected_rt_keys: set[str] = set()
    for rt_item in ([active_runtime_root] if active_runtime_root is not None else []) + (active_runtime_roots or []):
        if rt_item is None:
            continue
        try:
            protected_rt_keys.add(_path_cmp_key(rt_item))
        except OSError:
            pass

    target_dir = releases_dir / expected_tag
    try:
        if _path_cmp_key(target_dir) in protected_rt_keys:
            target_dir = releases_dir / f"{expected_tag}-{uuid.uuid4().hex[:8]}"
    except OSError:
        pass

    if target_dir.is_symlink():
        target_dir.unlink()
    elif target_dir.exists():
        # Clean leftover stale/unreferenced directory with same tag (guaranteed != active_runtime_root).
        shutil.rmtree(target_dir)

    created_target = False
    try:
        bundle_root, manifest = _verify_and_extract_bundle(bundle_path, checksums_path, expected_tag, stage_dir)
        version = str(manifest["version"])

        target_dir.mkdir(parents=True, exist_ok=False)
        created_target = True

        # Copy ONLY the 4 whitelisted scripts.
        scripts_dst = target_dir / "scripts"
        scripts_dst.mkdir(mode=0o755, exist_ok=True)
        for sname in REQUIRED_BUNDLE_SCRIPTS:
            src_s = bundle_root / "scripts" / sname
            dst_s = scripts_dst / sname
            shutil.copy2(str(src_s), str(dst_s))
            os.chmod(str(dst_s), 0o755 if sname in EXECUTABLE_BUNDLE_SCRIPTS else 0o644)

        # Write release meta anchor BEFORE smoke test so runtime self-discovery activates cleanly.
        release_meta = {
            "schema_version": 1,
            "install_mode": "release",
            "tag": expected_tag,
            "version": version,
            "git_sha": manifest.get("git_sha"),
            "installed_at": datetime.now(timezone.utc).isoformat(),
        }
        _write_json_atomic(target_dir / RELEASE_META_FILENAME, release_meta, mode=0o600)

        # Layer 3: Hash-locked dependency installation (--require-hashes --no-deps --only-binary :all:)
        venv_dir = target_dir / ".venv"
        _info(f"Building isolated runtime venv at {venv_dir}...")
        r_venv = subprocess.run(
            [uv_bin, "venv", "--python", ">=3.11,<3.15", str(venv_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if r_venv.returncode != 0:
            raise RuntimeError(f"uv venv failed: {r_venv.stderr.strip() or r_venv.stdout.strip()}")

        venv_py = str(venv_dir / "bin" / "python")
        req_file = bundle_root / "requirements.txt"
        wheel_rel = manifest.get("wheel") or f"wheels/gcmcp-{version}-py3-none-any.whl"
        wheel_file = bundle_root / wheel_rel

        # Install third-party locked requirements (allow empty requirements.txt gracefully if ever empty).
        req_has_entries = any(
            ln.strip() and not ln.strip().startswith("#")
            for ln in req_file.read_text(encoding="utf-8").splitlines()
        )
        if req_has_entries:
            r_deps = subprocess.run(
                [
                    uv_bin,
                    "pip",
                    "install",
                    "--python",
                    venv_py,
                    "--require-hashes",
                    "--no-deps",
                    "--only-binary",
                    ":all:",
                    "-r",
                    str(req_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if r_deps.returncode != 0:
                raise RuntimeError(f"uv pip install (requirements) failed: {r_deps.stderr.strip() or r_deps.stdout.strip()}")

        r_whl = subprocess.run(
            [uv_bin, "pip", "install", "--python", venv_py, "--no-deps", str(wheel_file)],
            capture_output=True,
            text=True,
            check=False,
        )
        if r_whl.returncode != 0:
            raise RuntimeError(f"uv pip install (wheel) failed: {r_whl.stderr.strip() or r_whl.stdout.strip()}")

        r_chk = subprocess.run(
            [uv_bin, "pip", "check", "--python", venv_py],
            capture_output=True,
            text=True,
            check=False,
        )
        if r_chk.returncode != 0:
            raise RuntimeError(f"uv pip check failed: {r_chk.stderr.strip() or r_chk.stdout.strip()}")

        _check_venv_sqlite_version(target_dir)
        _smoke_test_release_venv(target_dir)
        return target_dir, manifest
    except Exception:
        if created_target and target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)
        try:
            if releases_dir.is_dir() and not any(releases_dir.iterdir()):
                releases_dir.rmdir()
        except OSError:
            pass
        raise
    finally:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)
        try:
            if staging_parent.is_dir() and not any(staging_parent.iterdir()):
                staging_parent.rmdir()
        except OSError:
            pass


def _cleanup_empty_orphan_install_root(target_install_root: Path) -> None:
    """Remove an empty orphan install_root ONLY while the caller holds its coordinator lock."""
    if not target_install_root.is_dir() or target_install_root.is_symlink():
        return
    cur_exists = (target_install_root / "current").exists() or (target_install_root / "current").is_symlink()
    rel_dir = target_install_root / "releases"
    has_releases = rel_dir.is_dir() and any(rel_dir.iterdir())
    stg_dir = target_install_root / ".staging"
    has_staging = stg_dir.is_dir() and any(stg_dir.iterdir())
    if not cur_exists and not has_releases and not has_staging:
        shutil.rmtree(target_install_root, ignore_errors=True)


def _cleanup_old_releases(install_root: Path, keep_release_dir: Path) -> None:
    releases_dir = install_root / "releases"
    if not releases_dir.is_dir():
        return
    keep_name = keep_release_dir.name
    for child in list(releases_dir.iterdir()):
        if child.name == keep_name:
            continue
        try:
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink()
        except OSError as exc:
            _eprint(f"Warning: failed removing old release {child}: {exc}")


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

    wlock = _open_flock_ex(bus_dir / "worker.lock", timeout=0.0)
    if wlock is not None:
        _close_flock(wlock)
        return "skip", None
    return "abort", "LaunchAgent reports no active PID, yet worker.lock is still held by a running process."


def _check_active_root_matches(install_root: Path, bus_dir: Path, action_name: str) -> bool:
    """Fail-closed if `$BUS_DIR` is actively managed by a different `install_root`."""
    active_root = _detect_active_install_root(bus_dir)
    if active_root is not None and _path_cmp_key(active_root) != _path_cmp_key(install_root):
        _eprint(
            f"Refusing {action_name}: active GCmcp in {bus_dir} belongs to {active_root}, "
            f"not {install_root}. Run `{action_name}` from the active installation or pass --switch-install-root during install."
        )
        return False
    return True


def _run_restart(install_root: Path, bus_dir: Path, plist_path: Path) -> int:
    if not plist_path.exists() and not plist_path.is_symlink():
        _eprint(f"LaunchAgent plist not found: {plist_path}")
        return 1
    ok_plist, _, plist_err = _verify_plist_bus_match(plist_path, bus_dir)
    if not ok_plist:
        _eprint(f"Refusing restart: {plist_err}")
        return 1
    if not _check_active_root_matches(install_root, bus_dir, "restart"):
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
    no_launchagent: bool = False,
    switch_install_root: bool = False,
    prev_install_root: Path | None = None,
) -> int:
    if _is_overly_broad_install_root(bus_dir):
        _eprint(f"Refusing maintenance on overly broad/sensitive GCMCP_BUS_DIR: {bus_dir}")
        return 1
    if _looks_like_source_repo(bus_dir):
        _eprint(f"Refusing maintenance: GCMCP_BUS_DIR ({bus_dir}) contains a GCmcp source repo.")
        return 1
    if _paths_overlap(install_root, bus_dir):
        _eprint(f"Refusing maintenance: overlapping install_root ({install_root}) and GCMCP_BUS_DIR ({bus_dir}).")
        return 1

    # Check bus_dir consistency with existing plist (unless --no-launchagent).
    if not no_launchagent:
        ok_plist, _, plist_err = _verify_plist_bus_match(plist_path, bus_dir)
        if not ok_plist:
            _eprint(f"Refusing maintenance: {plist_err}")
            return 1

    if is_update and not _check_active_root_matches(install_root, bus_dir, "update"):
        return 1

    switching = (
        prev_install_root is not None
        and _path_cmp_key(prev_install_root) != _path_cmp_key(install_root)
    )
    if switching and not switch_install_root:
        _eprint(
            f"Refusing installation: active GCmcp in {bus_dir} belongs to another install_root "
            f"({prev_install_root}). Re-run with --switch-install-root or run `gcmcp uninstall` first."
        )
        return 1

    state, launchd_pid = ("not_installed", None) if no_launchagent else _launchagent_state(plist_path)
    was_loaded = state == "loaded"
    caps = _read_capabilities(bus_dir)
    old_started_at = (caps or {}).get("worker_started_at")
    worker_pid = launchd_pid or (caps.get("worker_pid") if isinstance(caps, dict) else None)

    active_check_root = prev_install_root if switching and prev_install_root is not None else install_root
    first_switch = _is_phase2_first_switch(active_check_root, bus_dir)

    if first_switch and is_update:
        _eprint(
            "Detected Phase 2 -> Phase 3 first-time upgrade. "
            "Run `./install.sh` directly from an external terminal instead of `gcmcp update`."
        )
        return 1

    # Step 1: Pre-check resident non-Worker lock holders BEFORE unloading LaunchAgent (fail-closed)!
    lock_check_roots = [install_root]
    if switching and prev_install_root is not None:
        lock_check_roots.append(prev_install_root)

    if not first_switch:
        for lroot in lock_check_roots:
            maint_lock_path = lroot / MAINT_LOCK_FILENAME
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
    exclusive_fds: list[int] | None = None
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

        # Step 3: Unload LaunchAgent (if loaded), install blockers (on first_switch), and acquire exclusive locks.
        if was_loaded:
            subprocess.run(["launchctl", "unload", "-w", str(plist_path)], capture_output=True, text=True, check=False)
            unloaded = True

        if first_switch:
            launcher_snapshot = _install_maintenance_blockers(bus_dir)

        excl_targets = [lroot / MAINT_LOCK_FILENAME for lroot in lock_check_roots]
        excl_targets.append(bus_dir / "worker.lock")
        exclusive_fds = _acquire_ordered_locks(excl_targets, timeout=6.0)
        if exclusive_fds is None:
            _eprint(
                "Failed acquiring exclusive maintenance & worker locks within 6s "
                "(a resident MCP client or Worker may still be active)."
            )
            if drain_set:
                _clear_maintenance_drain(bus_dir)
                drain_set = False
            _restore_launcher_snapshot(bus_dir, launcher_snapshot)
            if was_loaded:
                subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
            return 1

        if first_switch:
            legacy_status, legacy_procs = _detect_legacy_venv_processes(active_check_root, {os.getpid()})
            if legacy_status == "probe_failed":
                _eprint(
                    f"Refusing Phase 2->3 upgrade: failed probing lingering {active_check_root}/.venv processes via /bin/ps (fail-closed)."
                )
                _release_locks(exclusive_fds)
                _restore_launcher_snapshot(bus_dir, launcher_snapshot)
                if was_loaded:
                    subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
                return 1
            if legacy_status == "procs_found":
                _eprint(f"Detected lingering processes using {active_check_root}/.venv: {legacy_procs}")
                _eprint("Close/disconnect all MCP clients and retry `./install.sh`.")
                _release_locks(exclusive_fds)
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
            _release_locks(exclusive_fds)
            if drain_set:
                _clear_maintenance_drain(bus_dir)
                drain_set = False
            _restore_launcher_snapshot(bus_dir, launcher_snapshot)
            if was_loaded:
                subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
            return 1

        # Step 4: Perform mutations under exclusive locks.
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
            raise RuntimeError("uv is required. Install uv first.")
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

        _write_json_atomic(
            install_root / INSTALL_MANIFEST_FILENAME,
            {
                "schema_version": 1,
                "install_mode": "editable",
                "install_root": str(_canonical_path(install_root)),
                "bus_dir": str(_canonical_path(bus_dir)),
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
            mode=0o600,
        )

        if sys.platform == "darwin" and not no_launchagent:
            _write_plist_atomic(install_root, bus_dir, plist_path)

        # Step 5: Clear drain, release exclusive locks, reload LaunchAgent, verify fresh heartbeat.
        if drain_set:
            _clear_maintenance_drain(bus_dir)
            drain_set = False
        _release_locks(exclusive_fds)

        if no_restart or no_launchagent or sys.platform != "darwin":
            _info("Maintenance completed (--no-restart / --no-launchagent).")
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
                f"Note: If your MCP client config previously pointed directly to `{active_check_root}/.venv/bin/gcmcp-mcp`, "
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
            _release_locks(exclusive_fds)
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
        _release_locks(exclusive_fds)


def _run_release_install_or_update(
    *,
    install_root: Path,
    bus_dir: Path,
    plist_path: Path,
    bundle_path: Path,
    checksums_path: Path,
    expected_tag: str,
    repo: str,
    switch_install_root: bool,
    no_restart: bool,
    no_launchagent: bool,
    prev_install_root: Path | None,
    active_runtime_root: Path | None = None,
    active_runtime_roots: list[Path] | None = None,
) -> int:
    """Prebuild immutable release dir (zero downtime), then atomically switch under offline maintenance locks."""
    if _is_overly_broad_install_root(bus_dir):
        _eprint(f"Refusing release maintenance on overly broad/sensitive GCMCP_BUS_DIR: {bus_dir}")
        return 1
    if _looks_like_source_repo(bus_dir):
        _eprint(f"Refusing release maintenance: GCMCP_BUS_DIR ({bus_dir}) contains a GCmcp source repo.")
        return 1
    if _paths_overlap(install_root, bus_dir):
        _eprint(f"Refusing release maintenance: overlapping install_root ({install_root}) and GCMCP_BUS_DIR ({bus_dir}).")
        return 1
    is_net, fs_type = _is_network_filesystem(bus_dir)
    if is_net:
        _eprint(f"Refusing release maintenance: GCMCP_BUS_DIR ({bus_dir}) is on a network filesystem ({fs_type}).")
        return 1
    if not no_launchagent:
        ok_plist, _, plist_err = _verify_plist_bus_match(plist_path, bus_dir)
        if not ok_plist:
            _eprint(f"Refusing release install: {plist_err}")
            return 1

    switching = (
        prev_install_root is not None
        and _path_cmp_key(prev_install_root) != _path_cmp_key(install_root)
    )
    if switching and not switch_install_root:
        _eprint(
            f"Refusing release install: active GCmcp in {bus_dir} belongs to another install_root "
            f"({prev_install_root}). Pass --switch-install-root or run `gcmcp uninstall` first."
        )
        return 1

    # Phase A: Prebuild & verify release_dir BEFORE touching any running Worker!
    try:
        release_dir, manifest = _prebuild_release_dir(
            install_root,
            bundle_path,
            checksums_path,
            expected_tag,
            active_runtime_root=active_runtime_root,
            active_runtime_roots=active_runtime_roots,
        )
        base_python = _resolve_base_python(install_root, runtime_root=release_dir)
    except Exception as exc:
        if "release_dir" in locals() and release_dir.exists():
            shutil.rmtree(release_dir, ignore_errors=True)
        _eprint(f"Prebuild failed (existing Worker untouched): {exc}")
        return 1

    # Phase B: Offline maintenance switch
    state, launchd_pid = ("not_installed", None) if no_launchagent else _launchagent_state(plist_path)
    was_loaded = state == "loaded"
    caps = _read_capabilities(bus_dir)
    old_started_at = (caps or {}).get("worker_started_at")
    worker_pid = launchd_pid or (caps.get("worker_pid") if isinstance(caps, dict) else None)

    active_check_root = prev_install_root if switching and prev_install_root is not None else install_root
    first_switch = (
        _is_phase2_first_switch(active_check_root, bus_dir)
        if ((bus_dir / "bin" / "gcmcp-worker").exists() or (bus_dir / "bin" / "gcmcp-worker").is_symlink())
        else False
    )

    lock_check_roots = [install_root]
    if switching and prev_install_root is not None:
        lock_check_roots.append(prev_install_root)

    if not first_switch:
        for lroot in lock_check_roots:
            maint_lock_path = lroot / MAINT_LOCK_FILENAME
            probe_status, holders = _detect_non_worker_lock_holders(
                maint_lock_path,
                worker_pid if isinstance(worker_pid, int) else None,
            )
            if probe_status == "probe_failed":
                shutil.rmtree(release_dir, ignore_errors=True)
                _eprint(
                    f"Refusing release switch: failed probing resident lock holders on {maint_lock_path} via lsof (fail-closed)."
                )
                return 1
            if probe_status == "holders_found":
                shutil.rmtree(release_dir, ignore_errors=True)
                _eprint(
                    f"Refusing release switch: resident non-Worker process(es) hold {maint_lock_path} (PIDs: {holders}). "
                    "Close/disconnect all MCP clients (e.g. Gemini Desktop) and retry."
                )
                return 1

    drain_set = False
    unloaded = False
    exclusive_fds: list[int] | None = None
    launcher_snapshot: dict[str, dict[str, Any]] | None = None
    mutation_started = False

    try:
        if first_switch:
            running_ids, _, _ = _db_query_status(bus_dir)
            if running_ids:
                shutil.rmtree(release_dir, ignore_errors=True)
                _eprint(f"Refusing switch while {len(running_ids)} task(s) are running: {', '.join(running_ids)}")
                return 1
        else:
            drain_action, drain_target = _resolve_live_drain_target(bus_dir, state, launchd_pid)
            if drain_action == "abort":
                shutil.rmtree(release_dir, ignore_errors=True)
                _eprint(f"Refusing release switch without confirmed drain alignment (fail-closed): {drain_target}")
                return 1
            if drain_action == "drain" and drain_target:
                old_started_at = drain_target
                drain_set = _set_maintenance_drain(bus_dir, drain_target)
                if not drain_set:
                    shutil.rmtree(release_dir, ignore_errors=True)
                    _eprint("Failed setting maintenance_drain flag; aborting fail-closed.")
                    return 1
                _signal_wake(bus_dir)
                if not _wait_for_drain(bus_dir, drain_target, timeout=15.0):
                    shutil.rmtree(release_dir, ignore_errors=True)
                    _eprint("Timed out waiting for Worker to drain active tasks; aborting without killing tasks.")
                    return 1
            _, committing_ids, pending_cleanup_ids = _db_query_status(bus_dir)
            if committing_ids or pending_cleanup_ids:
                shutil.rmtree(release_dir, ignore_errors=True)
                _eprint(
                    f"Refusing release switch with unrecovered file tasks (committing={committing_ids}, "
                    f"cleanup_pending={pending_cleanup_ids}). Run `gcmcp restart` first."
                )
                return 1

        if was_loaded:
            subprocess.run(["launchctl", "unload", "-w", str(plist_path)], capture_output=True, text=True, check=False)
            unloaded = True

        if first_switch:
            launcher_snapshot = _install_maintenance_blockers(bus_dir)

        excl_targets = [lroot / MAINT_LOCK_FILENAME for lroot in lock_check_roots]
        excl_targets.append(bus_dir / "worker.lock")
        exclusive_fds = _acquire_ordered_locks(excl_targets, timeout=6.0)
        if exclusive_fds is None:
            _eprint("Failed acquiring exclusive maintenance & worker locks within 6s.")
            if drain_set:
                _clear_maintenance_drain(bus_dir)
                drain_set = False
            _restore_launcher_snapshot(bus_dir, launcher_snapshot)
            shutil.rmtree(release_dir, ignore_errors=True)
            if was_loaded:
                subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
            return 1

        if first_switch:
            legacy_status, legacy_procs = _detect_legacy_venv_processes(active_check_root, {os.getpid()})
            if legacy_status != "confirmed_none":
                _eprint(f"Refusing Phase 2->3 switch: legacy .venv check status={legacy_status}, procs={legacy_procs}")
                _release_locks(exclusive_fds)
                _restore_launcher_snapshot(bus_dir, launcher_snapshot)
                shutil.rmtree(release_dir, ignore_errors=True)
                if was_loaded:
                    subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
                return 1

        running_ids, committing_ids, pending_cleanup_ids = _db_query_status(bus_dir)
        if running_ids or committing_ids or pending_cleanup_ids:
            _eprint(
                f"Refusing switch: DB still has active/unrecovered tasks "
                f"(running={running_ids}, committing={committing_ids}, cleanup_pending={pending_cleanup_ids})."
            )
            _release_locks(exclusive_fds)
            if drain_set:
                _clear_maintenance_drain(bus_dir)
                drain_set = False
            _restore_launcher_snapshot(bus_dir, launcher_snapshot)
            shutil.rmtree(release_dir, ignore_errors=True)
            if was_loaded:
                subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
            return 1

        # Atomic switch under exclusive locks.
        mutation_started = True
        bus_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(bus_dir), 0o700)
        except OSError:
            pass
        (bus_dir / "logs").mkdir(parents=True, exist_ok=True)
        (bus_dir / "scripts").mkdir(parents=True, exist_ok=True)

        install_id = _ensure_install_instance_id(install_root)
        _update_current_symlink(install_root, release_dir)
        _install_launchers(release_dir, bus_dir, base_python)

        wait_ci_src = release_dir / "scripts" / "wait_pr_ci.sh"
        if wait_ci_src.is_file():
            dst_ci = bus_dir / "scripts" / "wait_pr_ci.sh"
            shutil.copy2(str(wait_ci_src), str(dst_ci))
            os.chmod(str(dst_ci), 0o755)

        _write_json_atomic(
            install_root / INSTALL_MANIFEST_FILENAME,
            {
                "schema_version": 1,
                "install_mode": "release",
                "install_root": str(_canonical_path(install_root)),
                "runtime_root": str(_canonical_path(release_dir)),
                "bus_dir": str(_canonical_path(bus_dir)),
                "repo": repo,
                "tag": expected_tag,
                "version": manifest.get("version"),
                "git_sha": manifest.get("git_sha"),
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
            mode=0o600,
        )

        if sys.platform == "darwin" and not no_launchagent:
            _write_plist_atomic(release_dir, bus_dir, plist_path)

        if drain_set:
            _clear_maintenance_drain(bus_dir)
            drain_set = False
        _release_locks(exclusive_fds)

        if no_restart or no_launchagent or sys.platform != "darwin":
            _cleanup_old_releases(install_root, release_dir)
            _info(f"Release {expected_tag} installed at {release_dir} (--no-restart / --no-launchagent).")
            return 0

        load = subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
        if load.returncode != 0:
            _eprint(f"Failed loading LaunchAgent {PLIST_LABEL} (exit={load.returncode}). Old release preserved.")
            return load.returncode

        ok, detail = _verify_fresh_worker_heartbeat(
            bus_dir,
            plist_path,
            old_started_at=old_started_at,
            expected_install_id=install_id,
            timeout=5.0,
        )
        if not ok:
            _eprint(
                f"New Worker heartbeat verification failed: {detail}. "
                "Old release directory preserved (no automatic downgrade to prevent DB schema rollback)."
            )
            return 1

        _cleanup_old_releases(install_root, release_dir)
        _info(f"Installed & verified release {expected_tag} ({detail})")
        return 0
    except Exception as exc:
        _eprint(f"Release switch failed: {exc}")
        if not mutation_started:
            _release_locks(exclusive_fds)
            if drain_set:
                _clear_maintenance_drain(bus_dir)
                drain_set = False
            _restore_launcher_snapshot(bus_dir, launcher_snapshot)
            shutil.rmtree(release_dir, ignore_errors=True)
            if unloaded:
                subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
        return 1
    finally:
        if drain_set:
            _clear_maintenance_drain(bus_dir)
        _release_locks(exclusive_fds)


def _run_release_update(
    install_root: Path,
    runtime_root: Path,
    bus_dir: Path,
    plist_path: Path,
    *,
    version: str | None,
    check_only: bool,
    force: bool,
    no_restart: bool,
    no_launchagent: bool,
    repo_override: str | None,
    bundle_file: str | None,
    checksums_file: str | None,
) -> int:
    if bool(bundle_file) != bool(checksums_file):
        _eprint("Error: --bundle-file and --checksums-file must be provided together (fail-closed).")
        return 2

    if not check_only and not _check_active_root_matches(install_root, bus_dir, "update"):
        return 1

    manifest = _read_trusted_json_file(install_root / INSTALL_MANIFEST_FILENAME) or {}
    release_meta = _read_trusted_json_file(runtime_root / RELEASE_META_FILENAME) or {}
    repo = repo_override or manifest.get("repo") or DEFAULT_RELEASE_REPO
    if not _is_valid_repo_slug(repo):
        _eprint(f"Invalid release repository slug: {repo!r}")
        return 1
    current_tag = release_meta.get("tag") or manifest.get("tag")

    if version and version != "latest":
        if not TAG_RE.match(version):
            _eprint(f"Invalid --version tag {version!r}; expected format like v1.1.0")
            return 1
        target_tag = version
    elif bundle_file and checksums_file:
        m_b = BUNDLE_FILENAME_TAG_RE.match(Path(os.path.expanduser(bundle_file)).name)
        if not m_b:
            _eprint(
                f"Error: cannot infer release tag from --bundle-file name ({Path(bundle_file).name}); "
                "pass --version vX.Y.Z."
            )
            return 2
        target_tag = m_b.group(1)
    else:
        try:
            target_tag = _curl_resolve_latest_tag(repo)
        except Exception as exc:
            _eprint(str(exc))
            return 1

    if check_only:
        status = "up-to-date" if (current_tag == target_tag) else "update-available"
        print(f"install_mode=release current={current_tag or 'unknown'} target={target_tag} status={status} repo={repo}")
        return 0

    if current_tag == target_tag and not force:
        _info(f"GCmcp is already at {target_tag}; pass --force to reinstall.")
        return 0

    dl_parent = install_root / ".staging"
    dl_dir: Path | None = None
    try:
        if bundle_file and checksums_file:
            bpath = Path(os.path.expanduser(bundle_file)).resolve()
            cpath = Path(os.path.expanduser(checksums_file)).resolve()
        else:
            dl_parent.mkdir(mode=0o700, exist_ok=True)
            dl_dir = dl_parent / f"dl-{os.getpid()}-{int(time.time() * 1000)}"
            dl_dir.mkdir(mode=0o700, exist_ok=False)
            tar_name = f"gcmcp-runtime-{target_tag}.tar.gz"
            base_url = f"https://github.com/{repo}/releases/download/{target_tag}"
            bpath = dl_dir / tar_name
            cpath = dl_dir / "SHA256SUMS.txt"
            _info(f"Downloading {tar_name} and SHA256SUMS.txt from {repo} ({target_tag})...")
            _curl_download(f"{base_url}/{tar_name}", bpath)
            _curl_download(f"{base_url}/SHA256SUMS.txt", cpath)

        active_rts: list[Path] = [runtime_root]
        cur_link = install_root / "current"
        if cur_link.exists():
            active_rts.append(_canonical_path(cur_link))
        worker_rt = _detect_active_runtime_root(bus_dir)
        if worker_rt is not None:
            active_rts.append(worker_rt)
        return _run_release_install_or_update(
            install_root=install_root,
            bus_dir=bus_dir,
            plist_path=plist_path,
            bundle_path=bpath,
            checksums_path=cpath,
            expected_tag=target_tag,
            repo=repo,
            switch_install_root=False,
            no_restart=no_restart,
            no_launchagent=no_launchagent,
            prev_install_root=install_root,
            active_runtime_root=runtime_root,
            active_runtime_roots=active_rts,
        )
    except Exception as exc:
        _eprint(f"Release update failed: {exc}")
        return 1
    finally:
        if dl_dir is not None and dl_dir.exists():
            shutil.rmtree(dl_dir, ignore_errors=True)
        try:
            if dl_parent.is_dir() and not any(dl_parent.iterdir()):
                dl_parent.rmdir()
        except OSError:
            pass


def _run_uninstall(
    install_root: Path,
    install_mode: str,
    bus_dir: Path,
    plist_path: Path,
    *,
    purge_bus: bool,
    purge_cache: bool,
    remove_venv: bool,
    yes: bool,
    force: bool,
    no_launchagent: bool,
) -> int:
    # Front-load ALL static path, manifest, active-root, and plist checks BEFORE any unload or deletion!
    if not no_launchagent:
        ok_plist, _, plist_err = _verify_plist_bus_match(plist_path, bus_dir)
        if not ok_plist:
            _eprint(f"Refusing uninstall: {plist_err}")
            return 1

    if not _check_active_root_matches(install_root, bus_dir, "uninstall"):
        return 1

    trusted_manifest = _read_trusted_json_file(install_root / INSTALL_MANIFEST_FILENAME)
    if install_mode == "release":
        if _is_overly_broad_install_root(install_root):
            _eprint(f"Refusing to delete overly broad/sensitive install_root: {install_root}")
            return 1
        if _looks_like_source_repo(install_root):
            _eprint(f"Refusing to delete install_root that contains source repo files: {install_root}")
            return 1
        if trusted_manifest is None or trusted_manifest.get("install_mode") != "release":
            _eprint(
                f"Refusing to delete install_root without a trusted release manifest: {install_root}"
            )
            return 1

    if _is_overly_broad_install_root(bus_dir):
        _eprint(f"Refusing uninstall on overly broad/sensitive GCMCP_BUS_DIR: {bus_dir}")
        return 1
    if _looks_like_source_repo(bus_dir):
        _eprint(f"Refusing uninstall: GCMCP_BUS_DIR ({bus_dir}) contains a GCmcp source repo.")
        return 1
    if _paths_overlap(bus_dir, install_root):
        _eprint(f"Refusing uninstall: GCMCP_BUS_DIR ({bus_dir}) overlaps install_root ({install_root}).")
        return 1
    manifest_bus = (
        trusted_manifest.get("bus_dir")
        if isinstance(trusted_manifest, dict) and isinstance(trusted_manifest.get("bus_dir"), str)
        else None
    )
    if manifest_bus and manifest_bus.strip():
        if _path_cmp_key(manifest_bus) != _path_cmp_key(bus_dir):
            _eprint(
                f"Refusing uninstall: requested bus_dir ({bus_dir}) does not match "
                f"trusted install manifest bus_dir ({manifest_bus})."
            )
            return 1

    if purge_bus:
        if not (manifest_bus and manifest_bus.strip()) and bus_dir.exists():
            if not any((bus_dir / marker).exists() or (bus_dir / marker).is_symlink() for marker in BUS_MARKERS):
                _eprint(
                    f"Refusing --purge-bus: {bus_dir} contains no GCmcp bus markers ({', '.join(BUS_MARKERS)})."
                )
                return 1
        if not yes:
            if not sys.stdin.isatty():
                _eprint("Refusing --purge-bus in non-interactive mode without --yes.")
                return 1
            sys.stdout.write(f"Confirm deleting ALL GCmcp bus data in {bus_dir}? [y/N]: ")
            sys.stdout.flush()
            ans = sys.stdin.readline().strip().lower()
            if ans not in ("y", "yes"):
                _eprint("Uninstall cancelled by user.")
                return 1

    state, launchd_pid = ("not_installed", None) if no_launchagent else _launchagent_state(plist_path)
    was_loaded = state == "loaded"
    caps = _read_capabilities(bus_dir)
    worker_pid = launchd_pid or (caps.get("worker_pid") if isinstance(caps, dict) else None)

    maint_lock_path = install_root / MAINT_LOCK_FILENAME
    probe_status, holders = _detect_non_worker_lock_holders(
        maint_lock_path,
        worker_pid if isinstance(worker_pid, int) else None,
    )
    if probe_status == "probe_failed":
        _eprint(f"Refusing uninstall: failed probing resident lock holders on {maint_lock_path} via lsof (fail-closed).")
        return 1
    if probe_status == "holders_found":
        _eprint(
            f"Refusing uninstall: resident non-Worker process(es) hold {maint_lock_path} (PIDs: {holders}). "
            "Close/disconnect all MCP clients (e.g. Gemini Desktop) and retry."
        )
        return 1

    drain_set = False
    unloaded = False
    exclusive_fds: list[int] | None = None
    try:
        if was_loaded:
            drain_action, drain_target = _resolve_live_drain_target(bus_dir, state, launchd_pid)
            if drain_action == "abort" and not force:
                _eprint(f"Refusing uninstall without confirmed drain alignment (fail-closed): {drain_target}")
                return 1
            if drain_action == "drain" and drain_target:
                drain_set = _set_maintenance_drain(bus_dir, drain_target)
                if not drain_set and not force:
                    _eprint("Failed setting maintenance_drain flag before uninstall; aborting fail-closed.")
                    return 1
                if drain_set:
                    _signal_wake(bus_dir)
                    if not _wait_for_drain(bus_dir, drain_target, timeout=15.0) and not force:
                        _eprint("Timed out waiting for Worker to drain active tasks before uninstall.")
                        return 1

        _, committing_ids, pending_cleanup_ids = _db_query_status(bus_dir)
        if committing_ids or pending_cleanup_ids:
            _eprint(
                f"Refusing uninstall with unrecovered file tasks (committing={committing_ids}, "
                f"cleanup_pending={pending_cleanup_ids}). Run `gcmcp restart` first to recover."
            )
            return 1

        if not no_launchagent and was_loaded:
            subprocess.run(["launchctl", "unload", "-w", str(plist_path)], capture_output=True, text=True, check=False)
            unloaded = True

        excl_targets = [maint_lock_path, bus_dir / "worker.lock"]
        exclusive_fds = _acquire_ordered_locks(excl_targets, timeout=6.0)
        if exclusive_fds is None:
            _eprint("Failed acquiring exclusive maintenance & worker locks within 6s; refusing uninstall.")
            if drain_set:
                _clear_maintenance_drain(bus_dir)
                drain_set = False
            if unloaded:
                subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
            return 1

        running_ids, committing_ids, pending_cleanup_ids = _db_query_status(bus_dir)
        if running_ids or committing_ids or pending_cleanup_ids:
            _eprint(
                f"Refusing uninstall: DB still has active/unrecovered tasks "
                f"(running={running_ids}, committing={committing_ids}, cleanup_pending={pending_cleanup_ids})."
            )
            _release_locks(exclusive_fds)
            if drain_set:
                _clear_maintenance_drain(bus_dir)
                drain_set = False
            if unloaded:
                subprocess.run(["launchctl", "load", "-w", str(plist_path)], check=False)
            return 1

        if drain_set:
            _clear_maintenance_drain(bus_dir)
            drain_set = False

        # Safe to delete LaunchAgent plist only AFTER exclusive locks & final DB check pass.
        if not no_launchagent and (plist_path.is_file() or plist_path.is_symlink()):
            plist_path.unlink()

        # Remove ~/.local/bin/gcmcp* ONLY if symlink points to $BUS_DIR/bin/gcmcp*.
        local_bin = Path.home() / ".local" / "bin"
        canon_bus_bin_key = _path_cmp_key(bus_dir / "bin")
        for name in ("gcmcp", "gcmcp-worker", "gcmcp-mcp"):
            link = local_bin / name
            if link.is_symlink():
                try:
                    raw_target = Path(os.readlink(str(link)))
                    resolved_target = raw_target if raw_target.is_absolute() else (link.parent / raw_target)
                    expected_target = Path(canon_bus_bin_key) / name
                    if _path_cmp_key(resolved_target) == str(expected_target):
                        link.unlink()
                except OSError:
                    pass

        # Remove whitelisted files in $BUS_DIR/bin and $BUS_DIR/scripts.
        for name in ("gcmcp", "gcmcp-worker", "gcmcp-mcp"):
            p = bus_dir / "bin" / name
            if p.is_symlink() or p.is_file():
                p.unlink()
        wait_ci = bus_dir / "scripts" / "wait_pr_ci.sh"
        if wait_ci.is_symlink() or wait_ci.is_file():
            wait_ci.unlink()
        for sub_d in (bus_dir / "bin", bus_dir / "scripts"):
            try:
                if sub_d.is_dir() and not any(sub_d.iterdir()):
                    sub_d.rmdir()
            except OSError:
                pass

        # Release exclusive locks before removing install_root / bus_dir.
        _release_locks(exclusive_fds)

        if install_mode == "release":
            try:
                os.chdir(str(Path.home()))
            except OSError:
                pass
            shutil.rmtree(install_root)
            _info(f"Removed release install_root: {install_root}")
        else:
            # Editable mode: ONLY remove GCmcp anchor files (never source code or .git).
            for fname in (
                INSTALL_ID_FILENAME,
                MAINT_LOCK_FILENAME,
                MAINT_COORD_LOCK_FILENAME,
                INSTALL_MANIFEST_FILENAME,
            ):
                p = install_root / fname
                if p.is_file() and not p.is_symlink():
                    try:
                        p.unlink()
                    except OSError:
                        pass
            if remove_venv:
                venv_d = install_root / ".venv"
                if venv_d.is_dir() and not venv_d.is_symlink():
                    shutil.rmtree(venv_d)
                    _info(f"Removed editable venv: {venv_d}")
            _info(f"Uninstalled GCmcp control-plane hooks for editable repo: {install_root}")

        if purge_bus:
            if bus_dir.is_dir() and not bus_dir.is_symlink():
                shutil.rmtree(bus_dir)
                _info(f"Purged bus directory: {bus_dir}")

        if purge_cache:
            cache_dir = Path.home() / ".cache" / "gcmcp"
            if cache_dir.is_dir() and not cache_dir.is_symlink():
                shutil.rmtree(cache_dir)
                _info(f"Purged cache directory: {cache_dir}")

        _info("GCmcp uninstall completed.")
        return 0
    finally:
        if drain_set:
            _clear_maintenance_drain(bus_dir)
        _release_locks(exclusive_fds)


def main(argv: list[str] | None = None) -> None:
    if os.environ.get("GCMCP_WORKER_CHILD") == "1":
        _eprint(
            "Refusing maintenance inside a Worker child process (GCMCP_WORKER_CHILD=1). "
            "Run maintenance from an external terminal."
        )
        sys.exit(2)

    parser = argparse.ArgumentParser(prog="maintenance_gate.py", description="GCmcp offline maintenance coordinator.")
    sub = parser.add_subparsers(dest="action", required=True)

    p_inst = sub.add_parser("install", help="Install or upgrade editable GCmcp offline.")
    p_inst.add_argument("--switch-install-root", action="store_true")
    p_inst.add_argument("--no-restart", action="store_true")
    p_inst.add_argument("--no-launchagent", action="store_true")

    p_rel = sub.add_parser("install-release", help="Install or upgrade GCmcp pure-runtime release bundle offline.")
    p_rel.add_argument("--install-root", required=True)
    p_rel.add_argument("--bus-dir", required=True)
    p_rel.add_argument("--bundle-file", required=True)
    p_rel.add_argument("--checksums-file", required=True)
    p_rel.add_argument("--tag", required=True)
    p_rel.add_argument("--repo", default=DEFAULT_RELEASE_REPO)
    p_rel.add_argument("--switch-install-root", action="store_true")
    p_rel.add_argument("--no-restart", action="store_true")
    p_rel.add_argument("--no-launchagent", action="store_true")
    p_rel.add_argument("--force", action="store_true")
    p_rel.add_argument("--dry-run", action="store_true")

    p_upd = sub.add_parser("update", help="Update GCmcp (release bundle or editable repo) and restart Worker offline.")
    p_upd.add_argument("--version", default=None)
    p_upd.add_argument("--check", action="store_true")
    p_upd.add_argument("--force", action="store_true")
    p_upd.add_argument("--no-restart", action="store_true")
    p_upd.add_argument("--no-launchagent", action="store_true")
    p_upd.add_argument("--repo", default=None)
    p_upd.add_argument("--bundle-file", default=None)
    p_upd.add_argument("--checksums-file", default=None)

    sub.add_parser("restart", help="Drain and restart LaunchAgent Worker.")

    p_un = sub.add_parser("uninstall", help="Safely uninstall GCmcp.")
    p_un.add_argument("--purge-bus", action="store_true")
    p_un.add_argument("--purge-cache", action="store_true")
    p_un.add_argument("--remove-venv", action="store_true")
    p_un.add_argument("--yes", "-y", action="store_true")
    p_un.add_argument("--force", action="store_true")
    p_un.add_argument("--no-launchagent", action="store_true")
    p_un.add_argument("--bus-dir", default=None)

    args = parser.parse_args(argv)
    plist_path = Path.home() / "Library" / "LaunchAgents" / f"{PLIST_LABEL}.plist"

    if args.action == "install-release":
        target_install_root = Path(os.path.expanduser(args.install_root)).resolve()
        bus_dir = _get_bus_dir(plist_path, explicit_bus_dir=args.bus_dir)
        if not TAG_RE.match(args.tag):
            _eprint(f"Invalid --tag {args.tag!r}")
            sys.exit(1)
        if not _is_valid_repo_slug(args.repo):
            _eprint(f"Invalid --repo {args.repo!r}")
            sys.exit(1)
        if _is_overly_broad_install_root(target_install_root):
            _eprint(f"Refusing overly broad/sensitive --install-root: {target_install_root}")
            sys.exit(1)
        if _is_overly_broad_install_root(bus_dir):
            _eprint(f"Refusing overly broad/sensitive --bus-dir: {bus_dir}")
            sys.exit(1)
        if _looks_like_source_repo(bus_dir):
            _eprint(f"Refusing --bus-dir {bus_dir}: directory contains a GCmcp source repo.")
            sys.exit(1)
        if _paths_overlap(target_install_root, bus_dir):
            _eprint(f"Refusing overlapping --install-root ({target_install_root}) and --bus-dir ({bus_dir})")
            sys.exit(1)
        if _looks_like_source_repo(target_install_root):
            _eprint(
                f"Refusing --install-root {target_install_root}: directory contains a GCmcp source repo "
                "(.git / src/gcmcp / pyproject.toml). Use `./install.sh` for editable installs or choose another --install-root."
            )
            sys.exit(1)
        is_net, fs_type = _is_network_filesystem(bus_dir)
        if is_net:
            _eprint(f"Refusing --bus-dir on network filesystem ({fs_type}): {bus_dir}")
            sys.exit(1)

        prev_root = _detect_active_install_root(bus_dir)
        switching = prev_root is not None and _path_cmp_key(prev_root) != _path_cmp_key(target_install_root)
        if switching and not args.switch_install_root:
            _eprint(
                f"Active GCmcp in {bus_dir} is managed by {prev_root}. "
                "Re-run with --switch-install-root to migrate, or run `gcmcp uninstall` first."
            )
            sys.exit(1)

        if args.dry_run:
            plist_conflict = False
            p_bus: Path | None = None
            plist_error = ""
            if not args.no_launchagent:
                ok_plist, p_bus, plist_error = _verify_plist_bus_match(plist_path, bus_dir)
                if not ok_plist:
                    plist_conflict = True
            caps = _read_capabilities(bus_dir)
            _, launchd_pid = ("not_installed", None) if args.no_launchagent else _launchagent_state(plist_path)
            worker_pid = launchd_pid or (caps.get("worker_pid") if isinstance(caps, dict) else None)
            lock_probes: dict[str, dict[str, Any]] = {}
            probe_roots = [target_install_root]
            if switching and prev_root is not None:
                probe_roots.append(prev_root)
            for lroot in probe_roots:
                lpath = lroot / MAINT_LOCK_FILENAME
                pstat, holders = _detect_non_worker_lock_holders(
                    lpath,
                    worker_pid if isinstance(worker_pid, int) else None,
                )
                lock_probes[str(lroot)] = {"status": pstat, "holders": holders}
            print(
                json.dumps(
                    {
                        "dry_run": True,
                        "action": "install-release",
                        "tag": args.tag,
                        "repo": args.repo,
                        "install_root": str(target_install_root),
                        "bus_dir": str(bus_dir),
                        "prev_install_root": str(prev_root) if prev_root else None,
                        "switching": switching,
                        "no_restart": bool(args.no_restart),
                        "no_launchagent": bool(args.no_launchagent),
                        "plist_bus_dir": str(p_bus) if p_bus else None,
                        "plist_conflict": plist_conflict,
                        "plist_error": plist_error or None,
                        "lock_probes": lock_probes,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            has_lock_blocker = any(v["status"] != "confirmed_none" for v in lock_probes.values())
            sys.exit(1 if (plist_conflict or has_lock_blocker) else 0)

        existed_before = target_install_root.exists()
        coord_roots = [target_install_root]
        if switching and prev_root is not None:
            coord_roots.append(prev_root)
        coord_fds = _acquire_ordered_locks([r / MAINT_COORD_LOCK_FILENAME for r in coord_roots], timeout=2.0)
        if coord_fds is None:
            if not existed_before and target_install_root.is_dir() and not target_install_root.is_symlink():
                orphan_fd = _open_flock_ex(target_install_root / MAINT_COORD_LOCK_FILENAME, timeout=0.0)
                if orphan_fd is not None:
                    try:
                        _cleanup_empty_orphan_install_root(target_install_root)
                    finally:
                        _close_flock(orphan_fd)
            _eprint("Another GCmcp maintenance operation already holds the coordinator lock.")
            sys.exit(75)
        rc = 1
        try:
            cur_prev = _detect_active_install_root(bus_dir)
            if (cur_prev is None) != (prev_root is None) or (
                cur_prev is not None and prev_root is not None and _path_cmp_key(cur_prev) != _path_cmp_key(prev_root)
            ):
                _eprint(
                    f"Active install_root for {bus_dir} changed concurrently "
                    f"({prev_root} -> {cur_prev}); retry installation."
                )
                rc = 75
                sys.exit(75)
            active_rt = None
            cur_link = target_install_root / "current"
            if cur_link.exists():
                active_rt = _canonical_path(cur_link)
            active_rts: list[Path] = []
            if active_rt is not None:
                active_rts.append(active_rt)
            worker_rt = _detect_active_runtime_root(bus_dir)
            if worker_rt is not None:
                active_rts.append(worker_rt)
            existing_manifest = _read_trusted_json_file(target_install_root / INSTALL_MANIFEST_FILENAME)
            if (
                not switching
                and not args.force
                and prev_root is not None
                and _path_cmp_key(prev_root) == _path_cmp_key(target_install_root)
                and existing_manifest is not None
                and existing_manifest.get("install_mode") == "release"
                and existing_manifest.get("tag") == args.tag
                and active_rt is not None
            ):
                _info(f"GCmcp is already installed at {args.tag} ({target_install_root}); pass --force to reinstall.")
                rc = 0
                sys.exit(0)
            rc = _run_release_install_or_update(
                install_root=target_install_root,
                bus_dir=bus_dir,
                plist_path=plist_path,
                bundle_path=Path(os.path.expanduser(args.bundle_file)).resolve(),
                checksums_path=Path(os.path.expanduser(args.checksums_file)).resolve(),
                expected_tag=args.tag,
                repo=args.repo,
                switch_install_root=bool(args.switch_install_root),
                no_restart=bool(args.no_restart),
                no_launchagent=bool(args.no_launchagent),
                prev_install_root=prev_root,
                active_runtime_root=active_rt,
                active_runtime_roots=active_rts,
            )
            sys.exit(rc)
        finally:
            try:
                if rc != 0 and not existed_before:
                    _cleanup_empty_orphan_install_root(target_install_root)
            finally:
                _release_locks(coord_fds)

    install_root, runtime_root, install_mode = _resolve_script_roots()
    bus_dir = _get_bus_dir(plist_path, explicit_bus_dir=getattr(args, "bus_dir", None))

    if args.action == "update" and install_mode == "editable":
        if args.version or args.bundle_file or args.checksums_file or args.repo:
            _eprint(
                "Error: `gcmcp update` options --version, --bundle-file, --checksums-file, and --repo "
                "are only supported in release mode. "
                "In a local git clone, run `git checkout <tag> && ./install.sh`."
            )
            sys.exit(1)
        if args.check:
            git_bin = shutil.which("git")
            branch = "unknown"
            commit = "unknown"
            if git_bin and (install_root / ".git").exists():
                b = subprocess.run([git_bin, "-C", str(install_root), "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True, check=False)
                c = subprocess.run([git_bin, "-C", str(install_root), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=False)
                if b.returncode == 0:
                    branch = b.stdout.strip()
                if c.returncode == 0:
                    commit = c.stdout.strip()
            print(f"install_mode=editable install_root={install_root} branch={branch} commit={commit}")
            sys.exit(0)

    if args.action == "update" and install_mode == "release" and args.check:
        rc = _run_release_update(
            install_root,
            runtime_root,
            bus_dir,
            plist_path,
            version=args.version,
            check_only=True,
            force=bool(args.force),
            no_restart=bool(args.no_restart),
            no_launchagent=bool(args.no_launchagent),
            repo_override=args.repo,
            bundle_file=args.bundle_file,
            checksums_file=args.checksums_file,
        )
        sys.exit(rc)

    coord_roots = [install_root]
    prev_root: Path | None = None
    if args.action == "install":
        prev_root = _detect_active_install_root(bus_dir)
        if prev_root is not None and _path_cmp_key(prev_root) != _path_cmp_key(install_root):
            if not args.switch_install_root:
                _eprint(
                    f"Active GCmcp in {bus_dir} is managed by {prev_root}. "
                    "Re-run `./install.sh --switch-install-root` to migrate, or run `gcmcp uninstall` first."
                )
                sys.exit(1)
            coord_roots.append(prev_root)

    coord_fds = _acquire_ordered_locks([r / MAINT_COORD_LOCK_FILENAME for r in coord_roots], timeout=2.0)
    if coord_fds is None:
        _eprint(f"Another GCmcp maintenance operation already holds {MAINT_COORD_LOCK_FILENAME}.")
        sys.exit(75)

    try:
        if args.action == "install":
            cur_prev = _detect_active_install_root(bus_dir)
            if (cur_prev is None) != (prev_root is None) or (
                cur_prev is not None and prev_root is not None and _path_cmp_key(cur_prev) != _path_cmp_key(prev_root)
            ):
                _eprint(
                    f"Active install_root for {bus_dir} changed concurrently "
                    f"({prev_root} -> {cur_prev}); retry `./install.sh`."
                )
                sys.exit(75)
        if args.action == "restart":
            rc = _run_restart(install_root, bus_dir, plist_path)
        elif args.action == "update":
            if install_mode == "release":
                rc = _run_release_update(
                    install_root,
                    runtime_root,
                    bus_dir,
                    plist_path,
                    version=args.version,
                    check_only=False,
                    force=bool(args.force),
                    no_restart=bool(args.no_restart),
                    no_launchagent=bool(args.no_launchagent),
                    repo_override=args.repo,
                    bundle_file=args.bundle_file,
                    checksums_file=args.checksums_file,
                )
            else:
                rc = _run_version_change(
                    install_root,
                    bus_dir,
                    plist_path,
                    is_update=True,
                    no_restart=bool(args.no_restart),
                    no_launchagent=bool(args.no_launchagent),
                )
        elif args.action == "uninstall":
            rc = _run_uninstall(
                install_root,
                install_mode,
                bus_dir,
                plist_path,
                purge_bus=bool(args.purge_bus),
                purge_cache=bool(args.purge_cache),
                remove_venv=bool(args.remove_venv),
                yes=bool(args.yes),
                force=bool(args.force),
                no_launchagent=bool(args.no_launchagent),
            )
        else:
            rc = _run_version_change(
                install_root,
                bus_dir,
                plist_path,
                is_update=False,
                no_restart=bool(args.no_restart),
                no_launchagent=bool(args.no_launchagent),
                switch_install_root=bool(args.switch_install_root),
                prev_install_root=prev_root,
            )
        sys.exit(rc)
    finally:
        _release_locks(coord_fds)


if __name__ == "__main__":
    main()
