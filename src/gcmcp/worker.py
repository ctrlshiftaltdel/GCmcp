"""Event-driven concurrent host Worker for GCmcp (Phase 3: controlled file engine, supervised launch, bounded shutdown)."""

from __future__ import annotations

from collections import deque
import concurrent.futures
from concurrent.futures import Future, ThreadPoolExecutor
import ctypes
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import errno
import fcntl
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import platform
import select
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from typing import Any, IO, Iterator

from gcmcp import config as cfg_mod, db, file_ops, isolation, quota, routing, wake
from gcmcp.runners import RunnerRegistry, build_default_registry
from gcmcp.runners.base import (
    FailureClassification,
    ParsedRunResult,
    ResolvedExecutionPolicy,
    StreamEventParser,
    TaskSpec,
)

WORKER_LOG_MAX_BYTES = 5 * 1024 * 1024
WORKER_LOG_BACKUP_COUNT = 3
DEFAULT_TASK_TIMEOUT = 1800
DEFAULT_IDLE_TIMEOUT = 600
DEFAULT_ROOT_IDLE_TIMEOUT = 75
DEFAULT_STARTUP_RETRY_MAX = 2
DEFAULT_STARTUP_RETRY_DELAY = 3.0
DEFAULT_TASK_LOG_MAX_BYTES = 2 * 1024 * 1024
MAX_STREAM_LINE_BYTES = 2 * 1024 * 1024
MAX_STREAM_LINE_CHARS = MAX_STREAM_LINE_BYTES
MAX_STDERR_TAIL_BYTES = 64 * 1024
MAX_GIT_DIFF_CHARS = 600
LIVE_ACTIVITY_THROTTLE_SECONDS = 0.4
MAX_PRESOLVE_BATCH = 8
PRESOLVE_SOFT_BUDGET_SECONDS = 0.05
FILE_SWEEP_INTERVAL_SECONDS = 15.0
MAIN_LOOP_BUSY_TIMEOUT_MS = 1000
QUOTA_PROBE_MIN_INTERVAL_SECONDS = 15.0
QUOTA_RESET_LEAD_BUFFER_SECONDS = 3.0
QUOTA_PROBE_BACKOFF_SCHEDULE = (5.0, 15.0, 45.0, 60.0)
DEFAULT_RATE_LIMIT_COOLDOWN_SECONDS = 60.0
MAX_RATE_LIMIT_COOLDOWN_SECONDS = 900.0
DEFAULT_QUOTA_EXHAUSTED_COOLDOWN_SECONDS = 300.0
WAL_CHECKPOINT_THRESHOLD_BYTES = 2 * 1024 * 1024
_SUMMARY_TRUNC_MARKER = "...[truncated; showing tail; see log_path for full output]\n"

# Supervised launch wrapper: blocks on 1-byte gate_r BEFORE execvp (zero task side-effects on EOF/abort).
_GATE_EXEC_SCRIPT = (
    "import os, sys\n"
    "fd = int(sys.argv[1])\n"
    "try:\n"
    "    b = os.read(fd, 1)\n"
    "except OSError:\n"
    "    os._exit(97)\n"
    "if b != b'G':\n"
    "    os._exit(98)\n"
    "try:\n"
    "    os.close(fd)\n"
    "except OSError:\n"
    "    pass\n"
    "try:\n"
    "    os.execvp(sys.argv[2], sys.argv[2:])\n"
    "except OSError:\n"
    "    os._exit(127)\n"
)


def _apply_sandbox_cache_env(
    task_env: dict[str, str],
    *,
    effective_write_policy: str,
    task_tmp_dir: Path,
    task_tmp_identity: tuple[int, int] | None = None,
) -> None:
    """Inject writable per-task cache dirs for restricted sandbox tasks when unset or blank.

    Verifies `task_tmp_dir` via O_DIRECTORY | O_NOFOLLOW (and optional `(st_dev, st_ino)`
    identity), creates cache subdirs via `dir_fd` with mode 0o700 (rejecting symlinks and
    never reconstructing missing parents), preserves explicit non-empty values, leaves `host`
    policy untouched, and never alters HOME, XDG_CONFIG_HOME, GH_CONFIG_DIR, or CODEX_HOME.
    """
    if effective_write_policy not in ("readonly", "workspace"):
        return
    needed = [
        (env_key, subdir)
        for env_key, subdir in (("UV_CACHE_DIR", "uv-cache"), ("XDG_CACHE_HOME", "xdg-cache"))
        if not str(task_env.get(env_key) or "").strip()
    ]
    if not needed:
        return

    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        parent_fd = os.open(str(task_tmp_dir), dir_flags)
    except OSError as exc:
        raise isolation.IsolationError(f"Unable to open private task_tmp_dir securely: {exc}") from exc
    try:
        st = os.fstat(parent_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            raise isolation.IsolationError(f"Untrusted task_tmp_dir owner/type: {task_tmp_dir}")
        if task_tmp_identity is not None and (st.st_dev, st.st_ino) != task_tmp_identity:
            raise isolation.IsolationError(
                f"task_tmp_dir identity mismatch (possible replacement): {task_tmp_dir}"
            )
        for env_key, subdir in needed:
            try:
                os.mkdir(subdir, 0o700, dir_fd=parent_fd)
            except FileExistsError:
                try:
                    sub_fd = os.open(subdir, dir_flags, dir_fd=parent_fd)
                except OSError as exc:
                    raise isolation.IsolationError(
                        f"Refusing untrusted/symlink cache subdir {subdir!r} in {task_tmp_dir}: {exc}"
                    ) from exc
                try:
                    sub_st = os.fstat(sub_fd)
                    if not stat.S_ISDIR(sub_st.st_mode) or sub_st.st_uid != os.geteuid():
                        raise isolation.IsolationError(
                            f"Untrusted cache subdir owner/type: {task_tmp_dir / subdir}"
                        )
                finally:
                    os.close(sub_fd)
            except OSError as exc:
                raise isolation.IsolationError(
                    f"Failed creating cache subdir {subdir!r} in {task_tmp_dir}: {exc}"
                ) from exc
            task_env[env_key] = str(task_tmp_dir / subdir)
    finally:
        os.close(parent_fd)


def _format_bounded_summary(prefix: str, body: str, max_chars: int = 4000) -> str:
    """Combine `prefix` + `body` within `max_chars` while preserving any trailing `[hint] ...` line."""
    combined = f"{prefix}{body}"
    if len(combined) <= max_chars:
        return combined

    hint_suffix = ""
    head = body
    nl_idx = body.rfind("\n")
    if nl_idx != -1 and body[nl_idx + 1 :].startswith("[hint] "):
        candidate_hint = body[nl_idx:]
        if len(prefix) + len(candidate_hint) <= max_chars:
            hint_suffix = candidate_hint
            head = body[:nl_idx]

    if hint_suffix:
        was_truncated = head.startswith(_SUMMARY_TRUNC_MARKER)
        if was_truncated:
            head = head[len(_SUMMARY_TRUNC_MARKER) :]
        avail = max_chars - len(prefix) - len(hint_suffix)
        if avail <= 0:
            return (prefix + hint_suffix)[:max_chars]
        if not was_truncated and len(head) <= avail:
            return f"{prefix}{head}{hint_suffix}"
        if avail > len(_SUMMARY_TRUNC_MARKER):
            tail = head[-(avail - len(_SUMMARY_TRUNC_MARKER)) :].lstrip()
            return f"{prefix}{_SUMMARY_TRUNC_MARKER}{tail}{hint_suffix}"
        return f"{prefix}{head[-avail:]}{hint_suffix}"

    return combined[:max_chars]


logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr,
    format="%(asctime)s [gcmcp-worker] %(levelname)s: %(message)s",
)
logger = logging.getLogger("gcmcp.worker")


def configure_worker_logging(bus_dir: Path | None = None, *, attach_file: bool = True) -> None:
    fmt = logging.Formatter("%(asctime)s [gcmcp-worker] %(levelname)s: %(message)s")
    root = logging.getLogger()
    root.setLevel(logging.INFO)

    for h in list(root.handlers):
        if getattr(h, "_gcmcp_worker_handler", False):
            root.removeHandler(h)
            try:
                h.close()
            except OSError:
                pass

    if not attach_file:
        return

    try:
        log_target = db.verify_trusted_service_log_target("worker.log", bus_dir=bus_dir, create_dir=True)
        fh = RotatingFileHandler(
            log_target,
            maxBytes=WORKER_LOG_MAX_BYTES,
            backupCount=WORKER_LOG_BACKUP_COUNT,
            encoding="utf-8",
        )
        fh.setLevel(logging.INFO)
        fh.setFormatter(fmt)
        setattr(fh, "_gcmcp_worker_handler", True)
        root.addHandler(fh)
        if not sys.stderr.isatty():
            for h in root.handlers:
                if isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler):
                    h.setLevel(logging.ERROR)
    except (OSError, PermissionError) as exc:
        logger.warning("Refusing untrusted worker.log target: %s", exc)


class WorkerLockError(RuntimeError):
    """Raised when another GCmcp Worker already holds `<bus_dir>/worker.lock`."""


class WorkerInstanceLock:
    def __init__(self, bus_dir: Path) -> None:
        self.bus_dir = Path(bus_dir).resolve()
        self.lock_path = self.bus_dir / "worker.lock"
        self._fd: int | None = None

    def acquire(self) -> None:
        self.bus_dir.mkdir(parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(str(self.lock_path), flags, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            raise WorkerLockError(f"Another GCmcp worker already holds lock {self.lock_path}") from exc
        try:
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, f"{os.getpid()}\n".encode("ascii"))
        except OSError:
            pass
        self._fd = fd

    def release(self) -> None:
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass


class LockLease:
    """Single-release guard for in-memory project RW lock and session lock."""

    def __init__(
        self,
        worker: "GCmcpWorker",
        *,
        mutex_key: str | None,
        is_read_only: bool,
        session_key: tuple[str, str] | None,
    ) -> None:
        self._worker = worker
        self.mutex_key = mutex_key
        self.is_read_only = is_read_only
        self.session_key = session_key
        self._released = False

    def release_once(self) -> None:
        with self._worker._lock:
            if self._released:
                return
            self._released = True
            if self.mutex_key is not None:
                if self.is_read_only:
                    remaining = self._worker._busy_read_counts.get(self.mutex_key, 0) - 1
                    if remaining <= 0:
                        self._worker._busy_read_counts.pop(self.mutex_key, None)
                    else:
                        self._worker._busy_read_counts[self.mutex_key] = remaining
                else:
                    self._worker._busy_write_cwds.discard(self.mutex_key)
            if self.session_key is not None:
                self._worker._busy_sessions.discard(self.session_key)


def _make_nonblocking_pipe() -> tuple[int, int]:
    r_fd, w_fd = os.pipe()
    for fd in (r_fd, w_fd):
        try:
            os.set_inheritable(fd, False)
        except OSError:
            pass
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
    return r_fd, w_fd


def _is_maint_coord_lock_held(install_root: Path | None = None) -> bool:
    """Return True if another process currently holds `<install_root>/.gcmcp-maint-coord.lock`."""
    root = install_root or cfg_mod.get_install_root()
    lock_path = root / cfg_mod.MAINT_COORD_LOCK_FILENAME
    if not lock_path.exists():
        return False
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(lock_path), flags)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return False
    except OSError:
        return True
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _pgid_is_alive(pgid: int) -> bool:
    if pgid <= 1:
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _terminate_process_group(proc: subprocess.Popen[Any], *, grace_seconds: float = 3.0) -> None:
    if proc.poll() is not None:
        return
    try:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except OSError:
            proc.terminate()

        deadline = time.monotonic() + max(0.0, grace_seconds)
        while proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)

        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                return
            except OSError:
                proc.kill()
    except Exception as exc:
        logger.debug("Process termination error pid=%s: %s", proc.pid, exc)


def _cleanup_process_group(pgid: int, *, grace_seconds: float = 0.25) -> None:
    """Ensure NO grandchild processes survive in `pgid` (SIGTERM -> brief grace -> SIGKILL)."""
    if pgid <= 1 or pgid == os.getpgrp():
        return
    if not _pgid_is_alive(pgid):
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        return
    deadline = time.monotonic() + max(0.0, grace_seconds)
    while _pgid_is_alive(pgid) and time.monotonic() < deadline:
        time.sleep(0.03)
    if _pgid_is_alive(pgid):
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def _parse_ps_etime_seconds(etime: str) -> float | None:
    """Parse POSIX/macOS `ps -o etime=` values (`MM:SS`, `HH:MM:SS`, or `D-HH:MM:SS`) into seconds."""
    s = etime.strip()
    if not s:
        return None
    days = 0
    if "-" in s:
        day_part, s = s.split("-", 1)
        try:
            days = int(day_part)
        except ValueError:
            return None
    parts = s.split(":")
    try:
        if len(parts) == 2:
            mins, secs = int(parts[0]), int(parts[1])
            hours = 0
        elif len(parts) == 3:
            hours, mins, secs = int(parts[0]), int(parts[1]), int(parts[2])
        else:
            return None
    except ValueError:
        return None
    return float(days * 86400 + hours * 3600 + mins * 60 + secs)


class _MacProcBsdInfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


def _probe_pgid_processes_macos(pgid: int) -> list[tuple[int, float]] | None:
    if sys.platform != "darwin":
        return None
    try:
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib")
        pids_buf = (ctypes.c_int32 * 256)()
        count = int(libproc.proc_listpgrppids(ctypes.c_int32(pgid), pids_buf, ctypes.sizeof(pids_buf)))
        candidate_pids = [int(pids_buf[i]) for i in range(max(0, min(count, 256))) if int(pids_buf[i]) > 0]
        if pgid not in candidate_pids:
            candidate_pids.append(pgid)
        entries: list[tuple[int, float]] = []
        proc_pidtbsdinfo = 3
        for pid in candidate_pids:
            info = _MacProcBsdInfo()
            ret = int(libproc.proc_pidinfo(ctypes.c_int32(pid), proc_pidtbsdinfo, 0, ctypes.byref(info), ctypes.sizeof(info)))
            if ret == ctypes.sizeof(info) and int(info.pbi_pgid) == pgid:
                start_epoch = float(info.pbi_start_tvsec) + float(info.pbi_start_tvusec) / 1_000_000.0
                entries.append((int(info.pbi_uid), start_epoch))
        return entries
    except Exception:
        return None


def _probe_pgid_processes_ps(pgid: int) -> list[tuple[int, float]] | None:
    try:
        proc = subprocess.run(
            ["/bin/ps", "-axo", "pgid=,uid=,etime="],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    now_epoch = time.time()
    entries: list[tuple[int, float]] = []
    for line in proc.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) < 3:
            continue
        try:
            p_pgid = int(parts[0])
            p_uid = int(parts[1])
        except ValueError:
            continue
        if p_pgid != pgid:
            continue
        etime_s = _parse_ps_etime_seconds(parts[2])
        if etime_s is not None:
            entries.append((p_uid, now_epoch - etime_s))
    return entries


def _probe_pgid_processes(pgid: int) -> list[tuple[int, float]] | None:
    entries = _probe_pgid_processes_macos(pgid)
    if entries is not None:
        return entries
    return _probe_pgid_processes_ps(pgid)


def _terminate_orphan_pgid(
    pgid: int,
    *,
    started_at: str | None = None,
    grace_seconds: float = 0.5,
    start_time_tolerance_seconds: float = 60.0,
) -> bool:
    """Safely terminate an orphaned child process group recorded before a Worker crash (fail-safe anti-PID-reuse)."""
    if pgid <= 1 or pgid == os.getpid() or pgid == os.getpgrp():
        return False
    if not _pgid_is_alive(pgid):
        return False

    task_started_epoch: float | None = None
    if started_at:
        try:
            task_started_epoch = datetime.fromisoformat(started_at).timestamp()
        except ValueError:
            task_started_epoch = None

    entries = _probe_pgid_processes(pgid)
    if entries is None:
        logger.warning("Skipping orphan pgid=%d cleanup because process verification failed (fail-safe)", pgid)
        return False

    my_uid = os.geteuid()
    matched = False
    for p_uid, proc_start_epoch in entries:
        if p_uid != my_uid:
            continue
        if task_started_epoch is not None and abs(proc_start_epoch - task_started_epoch) > start_time_tolerance_seconds:
            continue
        matched = True
        break

    if not matched:
        logger.warning(
            "Skipping orphan pgid=%d cleanup: no process matched uid=%d and start-time window (started_at=%s)",
            pgid,
            my_uid,
            started_at,
        )
        return False

    _cleanup_process_group(pgid, grace_seconds=grace_seconds)
    return True


def _run_git_probe(
    args: list[str],
    *,
    cwd: str,
    policy: ResolvedExecutionPolicy,
    task_tmp_dir: Path | None,
    bus_dir: Path,
    iso_config: isolation.IsolationConfig,
    protected: isolation.ProtectedPaths | None = None,
) -> subprocess.CompletedProcess[str] | None:
    git_bin = shutil.which("git")
    if not git_bin or not Path(cwd).is_dir():
        return None
    cmd = [git_bin, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args]
    git_env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GCMCP_WORKER_CHILD": "1"}
    git_env.pop("GCMCP_MAINT_LOCK_FD", None)
    if policy.effective_write_policy in ("readonly", "workspace"):
        if task_tmp_dir is None:
            return None
        git_env["TMPDIR"] = str(task_tmp_dir)
        try:
            cmd, _ = isolation.wrap_command_with_isolation(
                cmd,
                policy="readonly",
                project_root=policy.project_root,
                task_tmp_dir=task_tmp_dir,
                bus_dir=bus_dir,
                config=iso_config,
                protected=protected,
            )
        except isolation.IsolationError:
            return None
    try:
        return subprocess.run(cmd, cwd=cwd, env=git_env, capture_output=True, text=True, timeout=3, check=False)
    except Exception:
        return None


def _collect_git_diff_stat(
    cwd: str,
    start_head: str | None,
    *,
    policy: ResolvedExecutionPolicy,
    task_tmp_dir: Path | None,
    bus_dir: Path,
    iso_config: isolation.IsolationConfig,
    protected: isolation.ProtectedPaths | None = None,
) -> str | None:
    kwargs = dict(
        cwd=cwd,
        policy=policy,
        task_tmp_dir=task_tmp_dir,
        bus_dir=bus_dir,
        iso_config=iso_config,
        protected=protected,
    )
    st_proc = _run_git_probe(["status", "--short"], **kwargs)
    if st_proc is None or st_proc.returncode != 0:
        return None
    diff_proc = _run_git_probe(["diff", "--stat"], **kwargs)
    parts: list[str] = []
    if st_proc.stdout.strip():
        parts.append(st_proc.stdout.strip())
    if diff_proc is not None and diff_proc.returncode == 0 and diff_proc.stdout.strip():
        parts.append(diff_proc.stdout.strip())
    if not parts and start_head:
        head_proc = _run_git_probe(["rev-parse", "HEAD"], **kwargs)
        cur_head = head_proc.stdout.strip() if (head_proc and head_proc.returncode == 0) else None
        if cur_head and cur_head != start_head:
            cdiff = _run_git_probe(["diff", "--stat", f"{start_head}..{cur_head}"], **kwargs)
            if cdiff and cdiff.returncode == 0 and cdiff.stdout.strip():
                parts.append(f"commits {start_head[:7]}..{cur_head[:7]}:\n{cdiff.stdout.strip()}")
    if not parts:
        return None
    text = "\n\n".join(parts)
    return text if len(text) <= MAX_GIT_DIFF_CHARS else text[: MAX_GIT_DIFF_CHARS - 20].rstrip() + "\n...[truncated]"


def _iter_bounded_lines_bytes_flagged(pipe: IO[bytes], max_bytes: int = MAX_STREAM_LINE_BYTES) -> Iterator[tuple[str, bool]]:
    """Yield `(line, truncated_json_like)` capped strictly at `max_bytes` raw bytes without EOF boundary false positives."""
    while True:
        raw = pipe.readline(max_bytes + 1)
        if not raw:
            break
        if len(raw) <= max_bytes:
            yield raw.decode("utf-8", errors="replace"), False
            continue
        stripped = raw.lstrip()
        first_non_ws: int | None = stripped[0] if stripped else None
        prefix = raw[:4096].decode("utf-8", errors="replace")
        truncated = prefix + "...[line truncated: exceeded stream line limit]...\n"
        if not raw.endswith(b"\n"):
            while True:
                discard = pipe.readline(65536)
                if not discard:
                    break
                if first_non_ws is None:
                    d_stripped = discard.lstrip()
                    if d_stripped:
                        first_non_ws = d_stripped[0]
                if discard.endswith(b"\n"):
                    break
        yield truncated, (first_non_ws == ord("{"))


def _iter_bounded_lines_bytes(pipe: IO[bytes], max_bytes: int = MAX_STREAM_LINE_BYTES) -> Iterator[str]:
    for line, _was_truncated in _iter_bounded_lines_bytes_flagged(pipe, max_bytes=max_bytes):
        yield line


_DEFAULT_ITER_BOUNDED_LINES_BYTES = _iter_bounded_lines_bytes


def _iter_bounded_lines(pipe: IO[str], max_chars: int = MAX_STREAM_LINE_CHARS) -> Iterator[str]:
    while True:
        chunk = pipe.readline(max_chars)
        if not chunk:
            break
        if len(chunk) < max_chars or chunk.endswith("\n"):
            yield chunk
            continue
        truncated = chunk[:4096] + "...[line truncated: exceeded stream line limit]...\n"
        while True:
            discard = pipe.readline(65536)
            if not discard or discard.endswith("\n"):
                break
        yield truncated


@dataclass
class _AttemptContext:
    """Isolated per-attempt mutable state so lingering pump threads cannot pollute a later attempt."""

    parser: StreamEventParser
    parser_lock: threading.Lock = field(default_factory=threading.Lock)
    state_lock: threading.Lock = field(default_factory=threading.Lock)
    stderr_tail_chunks: deque[str] = field(default_factory=deque)
    stderr_tail_bytes: int = 0
    last_out_mono: float = field(default_factory=time.monotonic)
    last_activity_write_mono: float = 0.0
    root_idle_since: float | None = None
    io_error: str | None = None
    stdin_error: str | None = None
    observed_session_mismatch: bool = False


def _feed_stdin_all(pipe: IO[bytes] | None, payload: bytes, ctx: _AttemptContext) -> None:
    if pipe is None:
        return
    try:
        view = memoryview(payload)
        total = 0
        while total < len(payload):
            written = pipe.write(view[total:])
            if written is None or written <= 0:
                with ctx.state_lock:
                    ctx.stdin_error = ctx.stdin_error or "stdin short write (0 bytes)"
                break
            total += written
        pipe.flush()
    except (BrokenPipeError, OSError) as exc:
        with ctx.state_lock:
            ctx.stdin_error = ctx.stdin_error or f"stdin write error: {exc}"
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def send_notification(title: str, message: str) -> None:
    if sys.platform != "darwin":
        return
    try:
        safe_title = title.replace("\\", "\\\\").replace('"', '\\"')
        safe_msg = message.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")[:180]
        script = f'display notification "{safe_msg}" with title "{safe_title}"'
        subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True, text=True, timeout=5, check=False)
    except Exception:
        pass


class GCmcpWorker:
    """Event-driven concurrent Worker with agent/shell/file pools, 5-stage SBPL, supervised launch & bounded shutdown."""

    def __init__(
        self,
        worker_config: cfg_mod.WorkerConfig | None = None,
        *,
        isolation_config: isolation.IsolationConfig | None = None,
        registry: RunnerRegistry | None = None,
        register_signals: bool = False,
        task_timeout: int = DEFAULT_TASK_TIMEOUT,
        idle_timeout: int = DEFAULT_IDLE_TIMEOUT,
        root_idle_timeout: int = DEFAULT_ROOT_IDLE_TIMEOUT,
        startup_retry_max: int = DEFAULT_STARTUP_RETRY_MAX,
        startup_retry_delay: float = DEFAULT_STARTUP_RETRY_DELAY,
        shutdown_grace_seconds: float = 3.0,
        shutdown_total_budget_seconds: float = 5.0,
        allow_force_os_exit: bool = False,
    ) -> None:
        self.config = worker_config or cfg_mod.WorkerConfig.from_env()
        self.iso_config = isolation_config or isolation.IsolationConfig.from_env()
        self.registry = registry or build_default_registry(
            allow_host_commands=cfg_mod.parse_env_bool("GCMCP_ALLOW_HOST_COMMANDS", True),
            bus_dir=self.config.bus_dir,
        )
        self.protected = isolation.build_protected_paths(
            bus_dir=self.config.bus_dir,
            runners=self.registry.all(),
            allowed_project_roots=self.iso_config.allowed_project_roots,
        )
        self._file_tools_status = isolation.validate_file_roots(self.iso_config, self.protected)
        self._install_instance_id = cfg_mod.read_install_instance_id()

        self.register_signals = register_signals
        self.task_timeout = task_timeout
        self.idle_timeout = idle_timeout
        self.root_idle_timeout = root_idle_timeout
        self.startup_retry_max = startup_retry_max
        self.startup_retry_delay = startup_retry_delay
        self.shutdown_grace_seconds = shutdown_grace_seconds
        self.shutdown_total_budget_seconds = shutdown_total_budget_seconds
        self._allow_force_os_exit = allow_force_os_exit

        self._lock = threading.Lock()
        self._busy_read_counts: dict[str, int] = {}
        self._busy_write_cwds: set[str] = set()
        self._busy_sessions: set[tuple[str, str]] = set()
        self._active_agent_futures: set[Future[None]] = set()
        self._active_shell_futures: set[Future[None]] = set()
        self._active_file_futures: set[Future[None]] = set()
        self._active_cancel_events: dict[str, threading.Event] = {}
        self._active_procs: dict[str, subprocess.Popen[Any]] = {}
        self._entering_committing: set[str] = set()
        self._terminal_retry_queue: list[dict[str, Any]] = []
        self._file_terminal_retry_queue: list[dict[str, Any]] = []
        self._retry_inflight_ids: set[str] = set()

        self._presolve_future: Future[int] | None = None
        self._presolve_dirty: bool = False
        self._presolve_backoff: float = 0.0
        self._draining: bool = False

        self._shutdown = threading.Event()
        self._shutdown_deadline: float | None = None
        self._probe_wakeup = threading.Event()
        self._started_at = db.utc_now_iso()
        self._watcher: wake.WakeWatcher | None = None

        self._caps_lock = threading.Lock()
        self._cached_runners_caps: dict[str, Any] = {}
        self._capabilities_refreshed_at: str | None = None
        self._last_prune_mono = 0.0
        self._last_file_sweep_mono = 0.0

        self._probe_lock = threading.Lock()
        self._probe_cond = threading.Condition(self._probe_lock)
        self._probe_req_gen: int = 0
        self._probe_handled_gen: int = 0
        self._probe_pending_providers: set[str] = set()
        self._probe_inflight_providers: set[str] = set()
        self._provider_last_probe_mono: dict[str, float] = {}
        self._provider_error_count: dict[str, int] = {}
        self._provider_next_retry_mono: dict[str, float] = {}
        self._provider_reset_due_mono: dict[str, float] = {}
        self._last_mcp_refresh_gen: int = 0
        self._routing_config: routing.RoutingConfig = routing.load_routing_config()

    def _shutdown_remaining_ms(self) -> int | None:
        if not self._shutdown.is_set() or self._shutdown_deadline is None:
            return None
        return int((self._shutdown_deadline - time.monotonic()) * 1000.0)

    def _current_busy_timeout_ms(self) -> int:
        rem_ms = self._shutdown_remaining_ms()
        if rem_ms is None:
            return MAIN_LOOP_BUSY_TIMEOUT_MS
        return max(1, min(500, rem_ms))

    def _active_pool_counts(self) -> tuple[int, int, int]:
        with self._lock:
            return (
                len(self._active_agent_futures),
                len(self._active_shell_futures),
                len(self._active_file_futures),
            )

    def _active_task_count(self) -> int:
        active_agent, active_shell, active_file = self._active_pool_counts()
        return active_agent + active_shell + active_file

    def stop(self) -> None:
        """Signal graceful shutdown and wake main loop + background threads immediately."""
        if self._shutdown_deadline is None:
            self._shutdown_deadline = time.monotonic() + self.shutdown_total_budget_seconds
        self._shutdown.set()
        self._probe_wakeup.set()
        with self._probe_lock:
            self._probe_cond.notify_all()
        watcher = self._watcher
        if watcher is not None:
            watcher.notify_internal()

    def invalidate_capabilities(
        self,
        providers: list[str] | set[str] | None = None,
        *,
        force: bool = False,
    ) -> None:
        target = (
            {str(p).strip().lower() for p in providers if str(p).strip()}
            if providers is not None
            else {r.name for r in self.registry.all() if r.name != "shell"}
        )
        with self._probe_lock:
            self._probe_req_gen += 1
            self._probe_pending_providers.update(target)
            if force:
                for p in target:
                    self._provider_last_probe_mono.pop(p, None)
                    self._provider_next_retry_mono.pop(p, None)
            self._probe_cond.notify_all()
        self._probe_wakeup.set()

    def _build_capabilities_payload(self) -> dict[str, Any]:
        with self._caps_lock:
            runners_snapshot = dict(self._cached_runners_caps)
            refreshed_at = self._capabilities_refreshed_at
        watcher = self._watcher
        active_agent, active_shell, active_file = self._active_pool_counts()
        return {
            "worker_pid": os.getpid(),
            "worker_started_at": self._started_at,
            "install_instance_id": self._install_instance_id,
            "heartbeat_at": db.utc_now_iso(),
            "capabilities_refreshed_at": refreshed_at,
            "platform": platform.system(),
            "wake_mode": watcher.effective_mode if watcher else self.config.wake_mode,
            "wake_degraded_reason": watcher.degraded_reason if watcher else None,
            "draining": self._draining,
            "active_tasks": active_agent + active_shell + active_file,
            "active_agent_workers": active_agent,
            "active_shell_workers": active_shell,
            "active_file_workers": active_file,
            "max_agent_workers": self.config.max_agent_workers,
            "max_shell_workers": self.config.max_shell_workers,
            "max_file_workers": self.config.max_file_workers,
            "isolation": isolation.probe_isolation_backend(self.iso_config),
            "file_tools": dict(self._file_tools_status),
            "routing_config": self._routing_config.to_dict(),
            "runners": runners_snapshot,
        }

    def _write_capabilities_atomic(self, *, force: bool = False) -> None:
        if not force and self._shutdown.is_set():
            return
        try:
            db.write_capabilities(self._build_capabilities_payload(), bus_dir=self.config.bus_dir)
        except Exception as exc:
            logger.debug("Failed writing capabilities.json: %s", exc)

    def _heartbeat_loop(self) -> None:
        while not self._shutdown.is_set():
            self._write_capabilities_atomic()
            self._shutdown.wait(timeout=self.config.heartbeat_interval)

    def _consume_mcp_refresh_requests(self) -> None:
        try:
            req_gen, providers = db.read_quota_refresh_request(
                bus_dir=self.config.bus_dir,
                busy_timeout_ms=min(500, self._current_busy_timeout_ms()),
            )
        except Exception as exc:
            logger.debug("Failed reading quota refresh request: %s", exc)
            return
        if req_gen > self._last_mcp_refresh_gen:
            self._last_mcp_refresh_gen = req_gen
            self.invalidate_capabilities(providers=providers or None)

    def _collect_and_persist_provider_quota(
        self,
        runner: Any,
        rc_dict: dict[str, Any],
        *,
        now_iso: str,
        probe_started_at: str | None = None,
    ) -> bool:
        name = getattr(runner, "name", "")
        eff_probe_started = probe_started_at or now_iso
        if name == "agy":
            if rc_dict.get("available"):
                usage_rows = rc_dict.get("usage")
                if isinstance(usage_rows, list) and usage_rows:
                    snaps = quota.parse_agy_usage_to_windows(usage_rows, observed_at=eff_probe_started)
                    if snaps:
                        # Clear auth_error atomically in the same TX only for buckets with
                        # authoritative known/disabled windows observed AFTER cooldown.updated_at.
                        db.upsert_quota_snapshots(
                            snaps,
                            bus_dir=self.config.bus_dir,
                            now_iso=eff_probe_started,
                            clear_auth_error_buckets=set(snaps.keys()),
                            probe_started_at=eff_probe_started,
                        )
                    else:
                        db.mark_provider_snapshots_unknown(
                            "agy",
                            observed_at=eff_probe_started,
                            source="agy_usage_unparseable",
                            bus_dir=self.config.bus_dir,
                        )
                        return False
                else:
                    db.mark_provider_snapshots_unknown(
                        "agy",
                        observed_at=eff_probe_started,
                        source="agy_usage_missing",
                        bus_dir=self.config.bus_dir,
                    )
                    return False
            else:
                db.mark_provider_snapshots_unknown(
                    "agy",
                    observed_at=eff_probe_started,
                    source="agy_probe_failed",
                    bus_dir=self.config.bus_dir,
                )
                return False
        elif name == "codex":
            try:
                roots_fn = getattr(runner, "telemetry_sessions_roots", None)
                if callable(roots_fn):
                    roots = roots_fn()
                else:
                    roots = quota.discover_codex_sessions_roots(
                        codex_source_dir=getattr(runner, "codex_source_dir", None),
                    )
                snaps = quota.collect_codex_quota_snapshots(roots)
                if snaps:
                    db.upsert_quota_snapshots(snaps, bus_dir=self.config.bus_dir, now_iso=eff_probe_started)
            except Exception as exc:
                logger.debug("Codex passive quota collection error: %s", exc)
                return False
            if cfg_mod.parse_env_bool("GCMCP_CODEX_BUCKET_TELEMETRY", False):
                try:
                    bucket_roots = self._discover_validated_codex_bucket_sessions_roots(runner)
                    if bucket_roots:
                        bucket_snaps = quota.collect_codex_quota_snapshots(
                            bucket_roots,
                            source="codex_bucket_jsonl",
                        )
                        if bucket_snaps:
                            db.upsert_quota_snapshots(
                                bucket_snaps,
                                bus_dir=self.config.bus_dir,
                                now_iso=eff_probe_started,
                            )
                except Exception as exc:
                    logger.debug("Codex bucket quota collection error: %s", exc)
            # Do NOT clear codex auth_error on version-only probe_capabilities();
            # codex auth_error is cleared only upon a real successful task execution.
        return True

    def _discover_validated_codex_bucket_sessions_roots(self, runner: Any) -> list[Path]:
        """Return symlink/owner/overlap-validated `<codex_home_root>/<domain>/<proj_hash>/sessions` dirs."""
        home_root_fn = getattr(runner, "_home_root", None)
        if callable(home_root_fn):
            codex_home_root = Path(home_root_fn(os.environ))
        else:
            explicit = getattr(runner, "_explicit_home_root", None)
            if explicit is not None:
                codex_home_root = Path(explicit)
            else:
                env_root = os.environ.get("GCMCP_CODEX_HOME")
                codex_home_root = (
                    Path(os.path.expanduser(env_root.strip()))
                    if (env_root and env_root.strip())
                    else (Path.home() / ".cache" / "gcmcp" / "codex-home")
                )

        my_uid = os.geteuid()
        try:
            root_st = os.lstat(str(codex_home_root))
        except OSError:
            return []
        if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode) or root_st.st_uid != my_uid:
            return []
        try:
            isolation.assert_no_symlink_components(codex_home_root)
            resolved = cfg_mod.canonicalize_path(codex_home_root)
            resolved_st = os.lstat(str(resolved))
            if stat.S_ISLNK(resolved_st.st_mode) or not stat.S_ISDIR(resolved_st.st_mode) or resolved_st.st_uid != my_uid:
                return []
            home_real = cfg_mod.canonicalize_path(Path.home())
            broad_forbidden = {
                cfg_mod.path_comparison_key("/"),
                cfg_mod.path_comparison_key(home_real),
                cfg_mod.path_comparison_key(home_real / ".cache"),
                cfg_mod.path_comparison_key("/tmp"),
                cfg_mod.path_comparison_key("/var"),
                cfg_mod.path_comparison_key("/Users") if Path("/Users").exists() else cfg_mod.path_comparison_key("/"),
            }
            if cfg_mod.path_comparison_key(resolved) in broad_forbidden:
                return []
            forbidden_overlaps: list[Path] = [self.config.bus_dir, Path.home() / ".gemini"]
            codex_src = getattr(runner, "codex_source_dir", None)
            if codex_src is not None:
                forbidden_overlaps.append(Path(codex_src))
            else:
                forbidden_overlaps.append(Path.home() / ".codex")
            for proj_root in self.iso_config.allowed_project_roots:
                forbidden_overlaps.append(Path(proj_root))
            for forb in forbidden_overlaps:
                try:
                    if cfg_mod.paths_overlap(resolved, forb):
                        return []
                except (OSError, RuntimeError):
                    return []
        except (isolation.IsolationError, OSError, RuntimeError):
            return []

        roots: list[Path] = []
        try:
            with os.scandir(resolved) as domains:
                for domain_entry in domains:
                    try:
                        if domain_entry.is_symlink() or not domain_entry.is_dir(follow_symlinks=False):
                            continue
                        if domain_entry.stat(follow_symlinks=False).st_uid != my_uid:
                            continue
                        with os.scandir(domain_entry.path) as projs:
                            for proj_entry in projs:
                                try:
                                    if proj_entry.is_symlink() or not proj_entry.is_dir(follow_symlinks=False):
                                        continue
                                    if proj_entry.stat(follow_symlinks=False).st_uid != my_uid:
                                        continue
                                    sess_dir = Path(proj_entry.path) / "sessions"
                                    try:
                                        sess_st = os.lstat(str(sess_dir))
                                    except OSError:
                                        continue
                                    if (
                                        not stat.S_ISLNK(sess_st.st_mode)
                                        and stat.S_ISDIR(sess_st.st_mode)
                                        and sess_st.st_uid == my_uid
                                    ):
                                        roots.append(sess_dir)
                                except OSError:
                                    continue
                    except OSError:
                        continue
        except OSError:
            return []
        return roots

    def _probe_single_runner(self, runner: Any) -> bool:
        name = runner.name
        with self._probe_lock:
            if name in self._probe_inflight_providers:
                return True
            self._probe_inflight_providers.add(name)
            self._probe_pending_providers.discard(name)
        ok = True
        probe_start_mono = time.monotonic()
        probe_started_iso = db.utc_now_iso()
        try:
            try:
                rc = runner.probe_capabilities(timeout=10.0)
                rc_dict = rc.to_dict()
                if not rc.available and name != "shell":
                    ok = False
            except Exception as exc:
                ok = False
                rc_dict = {"name": name, "available": False, "error": str(exc)}

            finished_iso = db.utc_now_iso()
            with self._caps_lock:
                self._cached_runners_caps[name] = rc_dict
                self._capabilities_refreshed_at = finished_iso

            try:
                persist_ok = self._collect_and_persist_provider_quota(
                    runner,
                    rc_dict,
                    now_iso=probe_started_iso,
                    probe_started_at=probe_started_iso,
                )
                if not persist_ok and name != "shell":
                    ok = False
            except Exception as exc:
                if name != "shell":
                    ok = False
                logger.debug("Quota snapshot persistence error for %s: %s", name, exc)

            now_mono = time.monotonic()
            with self._probe_lock:
                self._provider_last_probe_mono[name] = now_mono
                if ok:
                    self._provider_error_count[name] = 0
                    self._provider_next_retry_mono.pop(name, None)
                    # Clear reset deadline ONLY after a successful probe that started at/after the deadline (R3-P1-05).
                    due_mono = self._provider_reset_due_mono.get(name)
                    if due_mono is not None and due_mono <= probe_start_mono:
                        self._provider_reset_due_mono.pop(name, None)
                else:
                    err_count = self._provider_error_count.get(name, 0) + 1
                    self._provider_error_count[name] = err_count
                    idx = min(err_count - 1, len(QUOTA_PROBE_BACKOFF_SCHEDULE) - 1)
                    self._provider_next_retry_mono[name] = now_mono + QUOTA_PROBE_BACKOFF_SCHEDULE[idx]
            return ok
        finally:
            with self._probe_lock:
                self._probe_inflight_providers.discard(name)

    def _compute_next_probe_wait_seconds(self) -> float:
        now_mono = time.monotonic()
        cap_interval = float(self.config.capabilities_interval)
        candidates: list[float] = [cap_interval]

        provider_events: dict[str, datetime] = {}
        try:
            now_utc = datetime.now(timezone.utc)
            provider_events = db.earliest_next_quota_events_by_provider(
                now=now_utc,
                bus_dir=self.config.bus_dir,
                busy_timeout_ms=500,
            )
        except Exception as exc:
            logger.debug("Failed computing earliest quota reset events: %s", exc)
            now_utc = datetime.now(timezone.utc)

        with self._probe_lock:
            # Preserve pending reset deadlines across the 3s lead buffer and transient DB errors;
            # `_probe_single_runner` clears `_provider_reset_due_mono[name]` only after a successful probe at/after due.
            for prov, event_dt in provider_events.items():
                delta_s = (event_dt - now_utc).total_seconds() + QUOTA_RESET_LEAD_BUFFER_SECONDS
                due_mono = now_mono + max(0.0, delta_s)
                existing_due = self._provider_reset_due_mono.get(prov)
                if existing_due is None or due_mono < existing_due:
                    self._provider_reset_due_mono[prov] = due_mono

            for runner in self.registry.all():
                name = runner.name
                last = self._provider_last_probe_mono.get(name)
                if last is None:
                    return 0.0
                next_retry = self._provider_next_retry_mono.get(name)
                if next_retry is not None:
                    eff_retry = max(next_retry, last + QUOTA_PROBE_MIN_INTERVAL_SECONDS)
                    candidates.append(max(0.1, eff_retry - now_mono))
                else:
                    if name in self._probe_pending_providers:
                        rem_min = (last + QUOTA_PROBE_MIN_INTERVAL_SECONDS) - now_mono
                        candidates.append(max(0.1, rem_min))
                    reset_due = self._provider_reset_due_mono.get(name)
                    if reset_due is not None:
                        eff_reset_due = max(reset_due, last + QUOTA_PROBE_MIN_INTERVAL_SECONDS)
                        candidates.append(max(0.1, eff_reset_due - now_mono))
                rem_regular = (last + cap_interval) - now_mono
                candidates.append(max(0.1, rem_regular))

        return max(0.1, min(candidates))

    def _probe_and_prune_loop(self) -> None:
        initial_pass = True
        while not self._shutdown.is_set():
            self._consume_mcp_refresh_requests()
            with self._probe_lock:
                handled_gen = self._probe_req_gen
                pending_snapshot = set(self._probe_pending_providers)

            now_mono = time.monotonic()
            cap_interval = float(self.config.capabilities_interval)
            probed_any = False

            for runner in self.registry.all():
                if self._shutdown.is_set():
                    return
                name = runner.name
                with self._probe_lock:
                    last = self._provider_last_probe_mono.get(name)
                    next_retry = self._provider_next_retry_mono.get(name)
                    reset_due = self._provider_reset_due_mono.get(name)
                    is_pending = name in pending_snapshot

                due = False
                if initial_pass or last is None:
                    due = True
                elif next_retry is not None:
                    if now_mono >= max(next_retry, last + QUOTA_PROBE_MIN_INTERVAL_SECONDS):
                        due = True
                elif now_mono - last >= cap_interval:
                    due = True
                elif (
                    reset_due is not None
                    and now_mono >= reset_due
                    and (now_mono - last >= QUOTA_PROBE_MIN_INTERVAL_SECONDS)
                ):
                    due = True
                elif is_pending and (now_mono - last >= QUOTA_PROBE_MIN_INTERVAL_SECONDS):
                    due = True

                if due:
                    self._probe_single_runner(runner)
                    probed_any = True

            initial_pass = False
            if self._shutdown.is_set():
                return
            if probed_any:
                self._write_capabilities_atomic()

            now_mono = time.monotonic()
            if not self._shutdown.is_set() and (now_mono - self._last_prune_mono >= self.config.prune_interval):
                self._last_prune_mono = now_mono
                try:
                    prune_res = db.prune_tasks(
                        keep_days=self.config.prune_keep_days,
                        keep_min=self.config.prune_keep_min,
                        max_tasks=self.config.prune_max_tasks,
                        bus_dir=self.config.bus_dir,
                    )
                    deleted_tasks = int(prune_res.get("deleted_tasks", 0)) if isinstance(prune_res, dict) else 0
                    deleted_logs = int(prune_res.get("deleted_logs", 0)) if isinstance(prune_res, dict) else 0
                    deleted_orphan_logs = (
                        int(prune_res.get("deleted_orphan_logs", 0)) if isinstance(prune_res, dict) else 0
                    )
                    freed_bytes = int(prune_res.get("freed_bytes", 0)) if isinstance(prune_res, dict) else 0
                    if deleted_tasks > 0 or deleted_logs > 0:
                        logger.info(
                            "Background prune completed: deleted_tasks=%d deleted_logs=%d deleted_orphan_logs=%d freed_bytes=%d",
                            deleted_tasks,
                            deleted_logs,
                            deleted_orphan_logs,
                            freed_bytes,
                        )
                    if not self._shutdown.is_set() and self._active_task_count() == 0:
                        wal_path = Path(self.config.bus_dir) / "bus.db-wal"
                        try:
                            wal_size = wal_path.stat().st_size
                        except OSError:
                            wal_size = 0
                        if wal_size > WAL_CHECKPOINT_THRESHOLD_BYTES or deleted_tasks > 0:
                            cp = db.checkpoint_wal(bus_dir=self.config.bus_dir, mode="TRUNCATE")
                            logger.info(
                                "Idle WAL checkpoint completed: busy=%s log=%s checkpointed=%s wal_size_before=%d deleted_tasks=%d",
                                cp.get("busy"),
                                cp.get("log"),
                                cp.get("checkpointed"),
                                wal_size,
                                deleted_tasks,
                            )
                except Exception as exc:
                    logger.warning("Background prune error: %s", exc)

            # Advance handled_gen; if a new refresh arrived during probing, loop immediately
            # so `_compute_next_probe_wait_seconds()` schedules the exact throttle/reset wakeup.
            with self._probe_lock:
                self._probe_handled_gen = max(self._probe_handled_gen, handled_gen)
                if self._probe_req_gen > self._probe_handled_gen:
                    continue
                self._probe_wakeup.clear()

            wait_s = self._compute_next_probe_wait_seconds()
            deadline = time.monotonic() + wait_s
            while not self._shutdown.is_set():
                with self._probe_lock:
                    if self._probe_req_gen > self._probe_handled_gen:
                        break
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    self._probe_cond.wait(timeout=min(1.0, rem))
                self._consume_mcp_refresh_requests()

    def _check_maintenance_drain(self) -> bool:
        """Check structured `schema_meta['maintenance_drain']` and auto-clean expired/stale flags."""
        raw = db.get_schema_meta(
            "maintenance_drain",
            bus_dir=self.config.bus_dir,
            busy_timeout_ms=self._current_busy_timeout_ms(),
        )
        if not raw:
            self._draining = False
            return False
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            db.delete_schema_meta("maintenance_drain", bus_dir=self.config.bus_dir, busy_timeout_ms=self._current_busy_timeout_ms())
            self._draining = False
            return False

        target_started = data.get("target_worker_started_at")
        expires_at_ms = data.get("expires_at_ms")
        now_m = db.now_ms()
        stale = (
            target_started != self._started_at
            or not isinstance(expires_at_ms, int)
            or now_m >= expires_at_ms
            or not _is_maint_coord_lock_held()
        )
        if stale:
            logger.info("Clearing stale/expired maintenance_drain flag (target=%s, current=%s)", target_started, self._started_at)
            try:
                db.delete_schema_meta("maintenance_drain", bus_dir=self.config.bus_dir, busy_timeout_ms=self._current_busy_timeout_ms())
            except Exception:
                pass
            self._draining = False
            return False

        if not self._draining:
            self._draining = True
            # Immediately flush heartbeat so maintenance_gate sees draining=True without waiting 20s!
            self._write_capabilities_atomic(force=True)
        return True

    def _build_session_binding_fallback_payload(
        self, payload: dict[str, Any], exc: Exception
    ) -> dict[str, Any]:
        fallback = dict(payload)
        fallback["status"] = "failed"
        is_conflict = isinstance(exc, db.SessionBindingConflictError)
        fallback["exit_code"] = -4 if is_conflict else -1
        fallback["failure_class"] = "protocol_error" if is_conflict else "runtime_error"
        fallback["session_id"] = None
        fallback["clear_session_id"] = True
        fallback["record_session_binding"] = False
        prefix = "Session binding conflict" if is_conflict else "Session binding verification failed"
        fallback["summary"] = f"{prefix}: {exc}"[:4000]
        return fallback

    def _commit_terminal_with_retry(self, payload: dict[str, Any]) -> bool:
        delays = (0.05, 0.1, 0.2, 0.4, 0.8)
        active_payload = payload
        tid = str(active_payload["task_id"])
        for attempt in range(len(delays) + 1):
            rem_ms = self._shutdown_remaining_ms()
            if rem_ms is not None and rem_ms <= 0:
                with self._lock:
                    if tid not in self._retry_inflight_ids:
                        self._retry_inflight_ids.add(tid)
                        self._terminal_retry_queue.append(active_payload)
                return False
            try:
                return db.complete_task(
                    bus_dir=self.config.bus_dir,
                    busy_timeout_ms=self._current_busy_timeout_ms(),
                    **active_payload,
                )
            except (db.SessionBindingConflictError, db.SessionBindingVerificationError) as exc:
                logger.error(
                    "Session binding error committing terminal state for %s; recording failed terminal state without session_id: %s",
                    tid,
                    exc,
                )
                active_payload = self._build_session_binding_fallback_payload(active_payload, exc)
                fb_rem = self._shutdown_remaining_ms()
                if fb_rem is not None and fb_rem <= 0:
                    with self._lock:
                        if tid not in self._retry_inflight_ids:
                            self._retry_inflight_ids.add(tid)
                            self._terminal_retry_queue.append(active_payload)
                    return False
                try:
                    return db.complete_task(
                        bus_dir=self.config.bus_dir,
                        busy_timeout_ms=self._current_busy_timeout_ms(),
                        **active_payload,
                    )
                except Exception as fb_exc:
                    logger.error("Failed immediate fallback commit for %s; queueing retry: %s", tid, fb_exc)
                    with self._lock:
                        if tid not in self._retry_inflight_ids:
                            self._retry_inflight_ids.add(tid)
                            self._terminal_retry_queue.append(active_payload)
                    return False
            except Exception as exc:
                rem_ms = self._shutdown_remaining_ms()
                if attempt < len(delays) and (rem_ms is None or rem_ms > 0):
                    sleep_s = delays[attempt] if rem_ms is None else min(delays[attempt], rem_ms / 1000.0)
                    if sleep_s > 0:
                        time.sleep(sleep_s)
                else:
                    logger.error("Exhausted retries committing terminal state for %s; queueing retry: %s", tid, exc)
                    with self._lock:
                        if tid not in self._retry_inflight_ids:
                            self._retry_inflight_ids.add(tid)
                            self._terminal_retry_queue.append(active_payload)
                    return False
        return False

    def _commit_file_terminal_with_retry(self, payload: dict[str, Any]) -> bool:
        delays = (0.05, 0.1, 0.2, 0.4)
        tid = str(payload["task_id"])
        for attempt in range(len(delays) + 1):
            rem_ms = self._shutdown_remaining_ms()
            if rem_ms is not None and rem_ms <= 0:
                with self._lock:
                    if tid not in self._retry_inflight_ids:
                        self._retry_inflight_ids.add(tid)
                        self._file_terminal_retry_queue.append(payload)
                return False
            try:
                return db.complete_file_task(
                    bus_dir=self.config.bus_dir,
                    busy_timeout_ms=self._current_busy_timeout_ms(),
                    **payload,
                )
            except Exception as exc:
                rem_ms = self._shutdown_remaining_ms()
                if attempt < len(delays) and (rem_ms is None or rem_ms > 0):
                    sleep_s = delays[attempt] if rem_ms is None else min(delays[attempt], rem_ms / 1000.0)
                    if sleep_s > 0:
                        time.sleep(sleep_s)
                else:
                    logger.error("Exhausted retries committing file terminal state for %s; queueing retry: %s", tid, exc)
                    with self._lock:
                        if tid not in self._retry_inflight_ids:
                            self._retry_inflight_ids.add(tid)
                            self._file_terminal_retry_queue.append(payload)
                    return False
        return False

    def _flush_terminal_retry_queue(self) -> None:
        with self._lock:
            pending_std = list(self._terminal_retry_queue)
            self._terminal_retry_queue.clear()
            pending_file = list(self._file_terminal_retry_queue)
            self._file_terminal_retry_queue.clear()

        still_std: list[dict[str, Any]] = []
        done_ids: set[str] = set()
        for item in pending_std:
            rem_ms = self._shutdown_remaining_ms()
            if rem_ms is not None and rem_ms <= 0:
                still_std.append(item)
                continue
            tid = str(item["task_id"])
            try:
                db.complete_task(
                    bus_dir=self.config.bus_dir,
                    busy_timeout_ms=self._current_busy_timeout_ms(),
                    **item,
                )
                done_ids.add(tid)
            except (db.SessionBindingConflictError, db.SessionBindingVerificationError) as exc:
                fallback = self._build_session_binding_fallback_payload(item, exc)
                fb_rem = self._shutdown_remaining_ms()
                if fb_rem is not None and fb_rem <= 0:
                    still_std.append(fallback)
                    continue
                try:
                    db.complete_task(
                        bus_dir=self.config.bus_dir,
                        busy_timeout_ms=self._current_busy_timeout_ms(),
                        **fallback,
                    )
                    done_ids.add(tid)
                except Exception:
                    still_std.append(fallback)
            except Exception:
                still_std.append(item)

        still_file: list[dict[str, Any]] = []
        for item in pending_file:
            rem_ms = self._shutdown_remaining_ms()
            if rem_ms is not None and rem_ms <= 0:
                still_file.append(item)
                continue
            tid = str(item["task_id"])
            try:
                db.complete_file_task(
                    bus_dir=self.config.bus_dir,
                    busy_timeout_ms=self._current_busy_timeout_ms(),
                    **item,
                )
                done_ids.add(tid)
            except Exception:
                still_file.append(item)

        with self._lock:
            for tid in done_ids:
                self._retry_inflight_ids.discard(tid)
            self._terminal_retry_queue.extend(still_std)
            self._file_terminal_retry_queue.extend(still_file)

    def _propagate_fast_cancellations(self) -> None:
        with self._lock:
            if not self._active_cancel_events:
                return
            active_map = dict(self._active_cancel_events)
        try:
            cancel_ids = db.list_cancel_requested_running_ids(
                bus_dir=self.config.bus_dir,
                busy_timeout_ms=self._current_busy_timeout_ms(),
            )
        except Exception:
            return
        for tid in cancel_ids:
            ev = active_map.get(tid)
            if ev is not None:
                ev.set()

    def _signal_all_active_tasks_for_shutdown(self) -> None:
        """Wake all non-committing task threads & SIGTERM active process groups."""
        with self._lock:
            committing_ids = set(self._entering_committing)
            events = [ev for tid, ev in self._active_cancel_events.items() if tid not in committing_ids]
            procs = list(self._active_procs.values())
        for ev in events:
            ev.set()
        for proc in procs:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except (ProcessLookupError, OSError):
                    try:
                        proc.terminate()
                    except OSError:
                        pass

    def _kill_all_active_procs(self) -> None:
        with self._lock:
            procs = list(self._active_procs.values())
        for proc in procs:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, OSError):
                    try:
                        proc.kill()
                    except OSError:
                        pass

    def _open_log(self, task: TaskSpec, argv: list[str]) -> IO[str] | None:
        try:
            fh, _ = db.open_trusted_log_for_write(task.task_id, bus_dir=self.config.bus_dir)
            fh.write(
                "\n".join(
                    [
                        f"=== gcmcp task: {task.task_id} ===",
                        f"started_at: {db.utc_now_iso()}",
                        f"runner: {task.runner} | mode: {task.mode} | approval: {task.approval_mode}",
                        f"cwd: {task.cwd}",
                        f"command: {argv!r}",
                        "",
                        "--- STREAM OUTPUT ---",
                        "",
                    ]
                )
            )
            fh.flush()
            return fh
        except (OSError, PermissionError) as exc:
            logger.error("Failed opening trusted log for %s: %s", task.task_id, exc)
            return None

    def _reverify_runner_cwd_identity(
        self,
        task: TaskSpec,
        claimed_mutex_key: str,
        policy: ResolvedExecutionPolicy,
    ) -> None:
        """Strict O_NOFOLLOW + F_GETPATH pre-exec re-verification for Shell/Agy/Codex (§3.2)."""
        try:
            cwd_fd, cwd_real, cwd_cs = cfg_mod.open_strict_dir_fd(task.cwd)
        except cfg_mod.SymlinkRejectedError as exc:
            raise PermissionError(f"symlink_rejected: {exc}") from exc
        except OSError as exc:
            raise PermissionError(f"path_rebound: unable to open cwd strictly: {exc}") from exc
        os.close(cwd_fd)

        live_project_root = cfg_mod.find_git_project_root(cwd_real, canonicalized=True)
        try:
            pr_fd, pr_real, pr_cs = cfg_mod.open_strict_dir_fd(live_project_root)
        except (cfg_mod.SymlinkRejectedError, OSError) as exc:
            raise PermissionError(f"path_rebound: unable to verify project_root strictly: {exc}") from exc
        os.close(pr_fd)

        cwd_key = cfg_mod.normalize_key_for_case_sensitivity(str(cwd_real), case_sensitive=pr_cs)
        pr_key = cfg_mod.normalize_key_for_case_sensitivity(str(pr_real), case_sensitive=pr_cs)
        if not (cwd_key == pr_key or cwd_key.startswith(pr_key.rstrip("/") + "/")):
            raise PermissionError(f"path_rebound: cwd {cwd_real} is no longer inside project_root {pr_real}")
        if pr_key != claimed_mutex_key:
            raise PermissionError(
                f"path_rebound: project_root mutex_key changed while queued ({claimed_mutex_key} != {pr_key})"
            )

        if policy.effective_write_policy in ("readonly", "workspace") and self.iso_config.allowed_project_roots:
            in_allowed = False
            for raw_root in self.iso_config.allowed_project_roots:
                try:
                    r_real = cfg_mod.canonicalize_path(raw_root)
                    r_cs = cfg_mod.is_path_case_sensitive(r_real)
                    r_key = cfg_mod.normalize_key_for_case_sensitivity(str(r_real), case_sensitive=r_cs)
                    cand_key = cfg_mod.normalize_key_for_case_sensitivity(str(pr_real), case_sensitive=r_cs)
                    if cand_key == r_key or cand_key.startswith(r_key.rstrip("/") + "/"):
                        in_allowed = True
                        break
                except OSError:
                    continue
            if not in_allowed:
                raise isolation.IsolationError(f"project_root {pr_real} is no longer within allowed_project_roots")

    def _execute_file_task(self, row: dict[str, Any], lease: LockLease) -> None:
        task_id = str(row["id"])
        expected_mutex_key = str(row.get("_mutex_key") or row.get("mutex_key") or "")
        cancel_evt = threading.Event()
        with self._lock:
            self._active_cancel_events[task_id] = cancel_evt

        already_finalized = False
        status = "failed"
        fstate = "failed"
        exit_code = 1
        failure_class = "runtime_error"
        res_dict: dict[str, Any] = {}
        eff_wp: str | None = None
        pending_cleanup_status: str | None = None
        override_summary: str | None = None

        try:
            ft_row = db.get_file_task_row(
                task_id,
                bus_dir=self.config.bus_dir,
                busy_timeout_ms=self._current_busy_timeout_ms(),
            )
            if ft_row is None:
                res_dict = db.build_default_file_result(
                    op="read",
                    path="",
                    dry_run=False,
                    file_state="failed",
                    error_detail="Missing file_tasks row.",
                    ok=False,
                    applied=False,
                )
                return

            op = str(ft_row["op"])
            dry_run = bool(ft_row["dry_run"])
            target_path = str(ft_row["target_path"])
            eff_wp = "readonly" if (op == "read" or dry_run) else "workspace"
            try:
                req_payload = json.loads(str(ft_row["request_json"]))
            except json.JSONDecodeError as exc:
                res_dict = db.build_default_file_result(
                    op=op,
                    path=target_path,
                    dry_run=dry_run,
                    file_state="failed",
                    error_detail=f"Corrupt request_json: {exc}",
                    ok=False,
                    applied=False,
                )
                return

            def _cancel_check() -> bool:
                return cancel_evt.is_set() or self._shutdown.is_set() or db.is_cancel_requested(
                    task_id,
                    bus_dir=self.config.bus_dir,
                    busy_timeout_ms=self._current_busy_timeout_ms(),
                )

            def _timeout_check() -> bool:
                return db.is_file_timeout_requested(
                    task_id,
                    bus_dir=self.config.bus_dir,
                    busy_timeout_ms=self._current_busy_timeout_ms(),
                )

            if op == "read":
                status, fstate, exit_code, failure_class, res_dict = file_ops.execute_read_file_slice(
                    task_id=task_id,
                    target_path=target_path,
                    request_payload=req_payload,
                    expected_mutex_key=expected_mutex_key,
                    iso_config=self.iso_config,
                    protected=self.protected,
                    cancel_check=_cancel_check,
                    timeout_check=_timeout_check,
                )
            else:
                def _enter_committing_cb(
                    target_dev: int,
                    target_ino: int,
                    old_sha256: str,
                    new_sha256: str,
                    prepared_result_json: str,
                ) -> tuple[str, str]:
                    # §4.3.4 Unique arbitration table for `_entering_committing`.
                    with self._lock:
                        if self._shutdown.is_set():
                            return "cancelled", "Worker shutting down before commit."
                        self._entering_committing.add(task_id)
                    try:
                        ok, reason = db.transition_file_to_committing(
                            task_id,
                            target_dev=target_dev,
                            target_ino=target_ino,
                            old_sha256=old_sha256,
                            new_sha256=new_sha256,
                            prepared_result_json=prepared_result_json,
                            bus_dir=self.config.bus_dir,
                            busy_timeout_ms=self._current_busy_timeout_ms(),
                        )
                        if ok:
                            return "committed", "ok"
                        if reason == "cancelled":
                            return "cancelled", "Task cancelled before commit."
                        if reason == "timeout":
                            return "timeout", "Task timed out before commit."
                        return "io_error", f"Failed entering committing state: {reason}"
                    except Exception as exc:
                        try:
                            check_row = db.get_file_task_row(
                                task_id,
                                bus_dir=self.config.bus_dir,
                                busy_timeout_ms=self._current_busy_timeout_ms(),
                            )
                        except Exception as re_exc:
                            # Re-read DB failed: NEVER unlink tmp, leave for crash recovery!
                            return "ambiguous_keep_tmp", f"Commit CAS and re-read failed: {exc}; {re_exc}"
                        if check_row is not None and str(check_row.get("file_state")) == "committing":
                            return "committed", "ok"
                        if self._shutdown.is_set():
                            return "cancelled", f"Worker shutting down after CAS error: {exc}"
                        return "io_error", f"Commit CAS error while still preparing: {exc}"
                    finally:
                        with self._lock:
                            self._entering_committing.discard(task_id)

                status, fstate, exit_code, failure_class, res_dict, already_finalized = (
                    file_ops.execute_patch_file_atomic(
                        task_id=task_id,
                        target_path=target_path,
                        request_payload=req_payload,
                        expected_mutex_key=expected_mutex_key,
                        iso_config=self.iso_config,
                        protected=self.protected,
                        bus_dir=self.config.bus_dir,
                        cancel_check=_cancel_check,
                        timeout_check=_timeout_check,
                        enter_committing=_enter_committing_cb,
                        busy_timeout_ms=self._current_busy_timeout_ms(),
                    )
                )
        except file_ops.TwoStepAbortPersistError as exc:
            status = exc.task_status
            fstate = exc.file_state
            exit_code = exc.exit_code
            failure_class = exc.failure_class
            res_dict = exc.result_dict
            override_summary = exc.summary
            pending_cleanup_status = exc.cleanup_status
            already_finalized = False
        except Exception as exc:
            failure_class = "runtime_error"
            res_dict = db.build_default_file_result(
                op="read",
                path=str(row.get("prompt") or ""),
                dry_run=False,
                file_state="failed",
                error_detail=f"Unhandled file worker error: {exc}",
                ok=False,
                applied=False,
            )
        finally:
            if not already_finalized:
                summary_text = override_summary or res_dict.get("error_detail") or f"{res_dict.get('op', 'file')}:{fstate}"
                retry_payload: dict[str, Any] = {
                    "task_id": task_id,
                    "status": status,
                    "file_state": fstate,
                    "exit_code": exit_code,
                    "failure_class": failure_class,
                    "timeout_reason": "execution_budget" if failure_class == "timeout" else None,
                    "summary": str(summary_text)[:4000],
                    "result_dict": res_dict,
                    "effective_write_policy": eff_wp,
                }
                if pending_cleanup_status is not None:
                    retry_payload["cleanup_status"] = pending_cleanup_status
                self._commit_file_terminal_with_retry(retry_payload)
            lease.release_once()
            with self._lock:
                self._active_cancel_events.pop(task_id, None)
                self._entering_committing.discard(task_id)
            watcher = self._watcher
            if watcher is not None:
                watcher.notify_internal()

    def _extract_routing_bucket_key(
        self,
        row: dict[str, Any],
        task_id: str,
        runner: str,
        model: str | None,
    ) -> tuple[str, str, str] | None:
        rd = row.get("routing_decision") if isinstance(row.get("routing_decision"), dict) else None
        if rd is not None:
            raw_bk = rd.get("bucket_key")
            if isinstance(raw_bk, (list, tuple)) and len(raw_bk) == 3 and all(raw_bk):
                return (str(raw_bk[0]), str(raw_bk[1]), str(raw_bk[2]))
            for field_name in ("bucket_info", "bucket"):
                raw_b = rd.get(field_name)
                if isinstance(raw_b, dict) and raw_b.get("provider") and raw_b.get("limit_id"):
                    return (
                        str(raw_b["provider"]),
                        str(raw_b.get("account_scope") or quota.DEFAULT_ACCOUNT_SCOPE),
                        str(raw_b["limit_id"]),
                    )
        try:
            res_bk = db.get_reservation_bucket_key(
                task_id,
                bus_dir=self.config.bus_dir,
                busy_timeout_ms=self._current_busy_timeout_ms(),
            )
            if res_bk is not None:
                return res_bk
        except Exception:
            pass
        b = quota.resolve_model_quota_bucket(runner, model)
        return b.key if b is not None else None

    def execute_task(self, row: dict[str, Any], lease: LockLease | None = None) -> None:
        if str(row.get("runner")) == "file":
            assert lease is not None
            self._execute_file_task(row, lease)
            return

        task = TaskSpec.from_row(row, default_timeout=self.task_timeout)
        mutex_key: str | None = row.get("_mutex_key") if isinstance(row.get("_mutex_key"), str) else None
        is_read_only = db.is_read_only_task(row)
        locked_session_key = (task.runner, task.session_id) if task.session_id else None
        active_lease = lease or LockLease(
            self,
            mutex_key=mutex_key,
            is_read_only=is_read_only,
            session_key=locked_session_key,
        )

        cancel_evt = threading.Event()
        with self._lock:
            self._active_cancel_events[task.task_id] = cancel_evt

        status = "failed"
        exit_code: int | None = None
        summary = ""
        session_id: str | None = task.session_id
        clear_session_id = False
        new_session_confirmed = False
        git_diff_stat: str | None = None
        token_usage: dict[str, int] | None = None
        denied_actions: list[str] = []
        failure_class: str | None = None
        timeout_reason: str | None = None
        effective_wp: str | None = None
        policy_domain: str | None = None
        note: str | None = None
        is_auto_routed = row.get("routing_decision") is not None
        prestart_blocked = False
        launch_gate_ever_released = False
        should_invalidate_caps = False
        last_retry_after: float | None = None
        task_tmp_dir: Path | None = None
        task_tmp_identity: tuple[int, int] | None = None
        log_fh: IO[str] | None = None
        log_lock = threading.Lock()
        log_bytes = 0
        log_truncated = False

        def _append_log(text: str, *, force: bool = False) -> None:
            nonlocal log_bytes, log_truncated
            if log_fh is None or not text:
                return
            with log_lock:
                if not force and DEFAULT_TASK_LOG_MAX_BYTES > 0:
                    if log_truncated:
                        return
                    b = len(text.encode("utf-8", errors="replace"))
                    if log_bytes + b > DEFAULT_TASK_LOG_MAX_BYTES:
                        log_truncated = True
                        try:
                            log_fh.write("\n...[log truncated at max bytes]...\n")
                            log_fh.flush()
                        except OSError:
                            pass
                        return
                    log_bytes += b
                try:
                    log_fh.write(text)
                    log_fh.flush()
                except OSError:
                    pass

        try:
            if mutex_key is None:
                mutex_key = db.resolve_mutex_key(task.cwd, task.project_root)
                active_lease.mutex_key = mutex_key
            runner = self.registry.get(task.runner)
            if runner is None:
                raise ValueError(f"Unknown runner: {task.runner!r}")

            policy = isolation.resolve_execution_policy(task, self.iso_config, protected=self.protected)
            effective_wp = policy.effective_write_policy
            policy_domain = policy.policy_domain

            # Pre-exec identity re-verification for ALL restricted runners (§3.2).
            if policy.effective_write_policy in ("readonly", "workspace"):
                self._reverify_runner_cwd_identity(task, mutex_key, policy)

            if task.session_id:
                db.validate_session_binding(
                    task.session_id,
                    task.runner,
                    task.project_root,
                    policy_domain=policy.policy_domain,
                    bus_dir=self.config.bus_dir,
                )
            runner.validate_task(task, policy)

            def _recheck_prestart_gate() -> tuple[bool, str | None, bool]:
                rd = row.get("routing_decision") if isinstance(row.get("routing_decision"), dict) else {}
                rt_profile_name = str(rd.get("profile") or "code_review")
                rt_bucket_key = self._extract_routing_bucket_key(row, task.task_id, task.runner, task.model)
                try:
                    (
                        res_bucket_key,
                        res_status,
                        db_cancel_req,
                        rt_snapshots,
                        _rt_res,
                        rt_cooldowns,
                        _rt_inf,
                    ) = db.get_prestart_gate_snapshot(
                        task.task_id,
                        bus_dir=self.config.bus_dir,
                        busy_timeout_ms=self._current_busy_timeout_ms(),
                    )
                except Exception as exc:
                    return False, f"routing_state_read_error:{exc}", False
                if db_cancel_req:
                    return False, "cancelled", True
                if res_bucket_key is None:
                    return False, "missing_active_reservation", False
                if res_status != "active":
                    return False, f"inactive_reservation:{res_status}", False
                if rt_bucket_key is not None and res_bucket_key != rt_bucket_key:
                    return False, "routing_bucket_mismatch", False
                rt_bucket_key = res_bucket_key
                gate_ok, gate_reason = routing.check_prestart_hard_gate(
                    now=datetime.now(timezone.utc),
                    runner=task.runner,
                    model=task.model,
                    profile_config=self._routing_config.profiles.get(rt_profile_name),
                    snapshots=rt_snapshots,
                    cooldowns=rt_cooldowns,
                    draining=self._draining,
                    routing_config=self._routing_config,
                    profile_name=rt_profile_name,
                    bucket_key=rt_bucket_key,
                    effort=task.effort,
                )
                return gate_ok, gate_reason, False

            initial_db_cancelled = False
            if is_auto_routed:
                gate_ok, gate_reason, initial_db_cancelled = _recheck_prestart_gate()
                if not initial_db_cancelled and not gate_ok:
                    prestart_blocked = True
                    status = "failed"
                    exit_code = 1
                    failure_class = "prestart_gate_blocked"
                    summary = (
                        f"Pre-start hard gate blocked auto-routed task "
                        f"({task.runner}/{task.model or 'default'}): {gate_reason or 'gate_failed'}"
                    )

            if prestart_blocked:
                pass
            elif (
                initial_db_cancelled
                or self._shutdown.is_set()
                or cancel_evt.is_set()
                or db.is_cancel_requested(
                    task.task_id,
                    bus_dir=self.config.bus_dir,
                    busy_timeout_ms=self._current_busy_timeout_ms(),
                )
            ):
                status = "cancelled"
                exit_code = -15
                failure_class = "cancelled"
                summary = "Task cancelled before process launch."
            else:
                if policy.effective_write_policy in ("readonly", "workspace"):
                    isolation.check_isolation_backend_ready(policy.effective_write_policy, self.iso_config)

                task_tmp_dir, task_tmp_identity = isolation.create_private_task_tmp(
                    self.config.bus_dir,
                    task.task_id,
                )
                base_env = dict(os.environ)
                plan = runner.plan_preparation(task, policy, task_tmp_dir, base_env)
                runner.prepare_runtime_state(plan)
                built = runner.build_command(task, policy, task_tmp_dir, plan)

                task_env = {
                    **dict(plan.child_env),
                    **built.env_overrides,
                    "TMPDIR": str(task_tmp_dir),
                    "GOTMPDIR": str(task_tmp_dir),
                    "GCMCP_WORKER_CHILD": "1",
                }
                _apply_sandbox_cache_env(
                    task_env,
                    effective_write_policy=policy.effective_write_policy,
                    task_tmp_dir=task_tmp_dir,
                    task_tmp_identity=task_tmp_identity,
                )
                if policy.effective_write_policy == "readonly":
                    task_env["GIT_OPTIONAL_LOCKS"] = "0"

                launch_argv = list(built.argv)
                if policy.effective_write_policy in ("readonly", "workspace"):
                    launch_argv, _sbpl = isolation.wrap_command_with_isolation(
                        built.argv,
                        policy=policy.effective_write_policy,
                        project_root=policy.project_root,
                        task_tmp_dir=task_tmp_dir,
                        bus_dir=self.config.bus_dir,
                        config=self.iso_config,
                        runner_write_spec=plan.sandbox_write_spec,
                        protected=self.protected,
                    )

                log_fh = self._open_log(task, built.redacted_argv or built.argv)
                _append_log(
                    f"[isolation] policy={policy.effective_write_policy} project_root={policy.project_root}\n",
                    force=True,
                )

                start_head: str | None = None
                if runner.pool_type == "agent" and policy.mode != "read_only" and not self._shutdown.is_set():
                    hp = _run_git_probe(
                        ["rev-parse", "HEAD"],
                        cwd=str(policy.cwd),
                        policy=policy,
                        task_tmp_dir=task_tmp_dir,
                        bus_dir=self.config.bus_dir,
                        iso_config=self.iso_config,
                        protected=self.protected,
                    )
                    if hp and hp.returncode == 0:
                        start_head = hp.stdout.strip() or None

                max_attempts = 1 if runner.pool_type == "shell" else 1 + max(0, self.startup_retry_max)
                parsed = ParsedRunResult(summary="(no output)")
                classification = FailureClassification(failure_class="runtime_error")
                cancelled = False
                timed_out = False
                idle_timed_out = False
                root_idle_timed_out = False
                io_incomplete = False
                stream_io_incomplete = False
                io_error_detail: str | None = None
                stdin_error_detail: str | None = None
                observed_session_mismatch = False
                clear_session_id = False
                proc_rc: int | None = None

                _feed_stdin = _feed_stdin_all

                def _pump(pipe: IO[bytes] | None, stream_name: str, ctx: _AttemptContext) -> None:
                    if pipe is None:
                        return
                    try:
                        if _iter_bounded_lines_bytes is _DEFAULT_ITER_BOUNDED_LINES_BYTES:
                            line_iter: Iterator[tuple[str, bool]] = _iter_bounded_lines_bytes_flagged(pipe)
                        else:
                            line_iter = ((ln, False) for ln in _iter_bounded_lines_bytes(pipe))
                        for line, was_truncated in line_iter:
                            try:
                                with ctx.parser_lock:
                                    if was_truncated:
                                        on_trunc = getattr(ctx.parser, "on_line_truncated", None)
                                        if callable(on_trunc):
                                            on_trunc(stream=stream_name)
                                    upd = ctx.parser.feed_line(line, stream=stream_name)  # type: ignore[arg-type]
                            except Exception as exc:
                                logger.debug("Stream parser error on %s (%s): %s", task.task_id, stream_name, exc)
                                _append_log(f"[stderr] {line}" if stream_name == "stderr" else line)
                                with ctx.state_lock:
                                    ctx.last_out_mono = time.monotonic()
                                    ctx.io_error = ctx.io_error or f"{stream_name} parser error: {exc}"
                                continue

                            now_p = time.monotonic()
                            safe_sid: str | None = None
                            sid_mismatch = False
                            if upd.session_id:
                                if task.session_id is None or upd.session_id == task.session_id:
                                    safe_sid = upd.session_id
                                else:
                                    sid_mismatch = True
                            should_write_meta = False
                            with ctx.state_lock:
                                if sid_mismatch:
                                    ctx.observed_session_mismatch = True
                                ctx.last_out_mono = now_p
                                if upd.root_idle_detected:
                                    if ctx.root_idle_since is None:
                                        ctx.root_idle_since = now_p
                                elif upd.is_progress:
                                    ctx.root_idle_since = None
                                if safe_sid:
                                    should_write_meta = True
                                    ctx.last_activity_write_mono = now_p
                                elif upd.live_activity and (now_p - ctx.last_activity_write_mono >= LIVE_ACTIVITY_THROTTLE_SECONDS):
                                    should_write_meta = True
                                    ctx.last_activity_write_mono = now_p

                            if stream_name == "stderr":
                                clipped = line if len(line) <= 4096 else line[:4096] + "...[stderr line clipped]\n"
                                clipped_b = len(clipped.encode("utf-8", errors="replace"))
                                with ctx.state_lock:
                                    ctx.stderr_tail_chunks.append(clipped)
                                    ctx.stderr_tail_bytes += clipped_b
                                    while len(ctx.stderr_tail_chunks) > 40 or ctx.stderr_tail_bytes > MAX_STDERR_TAIL_BYTES:
                                        old = ctx.stderr_tail_chunks.popleft()
                                        ctx.stderr_tail_bytes -= len(old.encode("utf-8", errors="replace"))
                            if upd.log_text:
                                _append_log(upd.log_text)
                            if should_write_meta:
                                try:
                                    db.set_task_runtime_meta(
                                        task.task_id,
                                        live_activity=upd.live_activity,
                                        session_id=safe_sid,
                                        runner=task.runner,
                                        project_root=str(policy.project_root),
                                        policy_domain=policy_domain,
                                        bus_dir=self.config.bus_dir,
                                        busy_timeout_ms=self._current_busy_timeout_ms(),
                                    )
                                except Exception:
                                    pass
                    except Exception as exc:
                        with ctx.state_lock:
                            ctx.io_error = ctx.io_error or f"{stream_name} pump error: {exc}"
                    finally:
                        try:
                            pipe.close()
                        except OSError:
                            pass

                for attempt in range(max_attempts):
                    ctx = _AttemptContext(parser=runner.create_stream_parser())
                    cancelled = False
                    timed_out = False
                    idle_timed_out = False
                    root_idle_timed_out = False
                    io_incomplete = False
                    stream_io_incomplete = False
                    io_error_detail = None
                    stdin_error_detail = None
                    use_stdin = built.stdin_data is not None

                    # Supervised launch gate (gate_r/gate_w) for ALL tasks (readonly, workspace, host).
                    gate_r, gate_w = os.pipe()
                    try:
                        os.set_inheritable(gate_r, True)
                        os.set_inheritable(gate_w, False)
                    except OSError:
                        pass

                    gated_argv = [sys.executable, "-I", "-S", "-c", _GATE_EXEC_SCRIPT, str(gate_r), *launch_argv]

                    proc: subprocess.Popen[Any] | None = None
                    try:
                        with self._lock:
                            if self._shutdown.is_set() or cancel_evt.is_set():
                                cancelled = True
                                break
                            proc = subprocess.Popen(
                                gated_argv,
                                cwd=str(policy.cwd),
                                env=task_env,
                                stdin=subprocess.PIPE if use_stdin else subprocess.DEVNULL,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                text=False,
                                bufsize=-1,
                                start_new_session=True,
                                pass_fds=(gate_r,),
                            )
                            self._active_procs[task.task_id] = proc
                    finally:
                        try:
                            os.close(gate_r)
                        except OSError:
                            pass
                        if proc is None:
                            try:
                                os.close(gate_w)
                            except OSError:
                                pass
                    assert proc is not None

                    # Register child_pgid in SQLite BEFORE releasing gate_w!
                    gate_released = False
                    try:
                        db.set_task_runtime_meta(
                            task.task_id,
                            child_pgid=proc.pid,
                            effective_write_policy=effective_wp,
                            policy_domain=policy_domain,
                            bus_dir=self.config.bus_dir,
                            busy_timeout_ms=self._current_busy_timeout_ms(),
                        )
                        if self._shutdown.is_set() or cancel_evt.is_set():
                            cancelled = True
                        else:
                            db_cancel_requested = False
                            if is_auto_routed:
                                gate_ok, gate_reason, db_cancel_requested = _recheck_prestart_gate()
                                if not db_cancel_requested and not gate_ok:
                                    prestart_blocked = True
                                    status = "failed"
                                    exit_code = 1
                                    failure_class = "prestart_gate_blocked"
                                    summary = (
                                        f"Pre-start hard gate blocked auto-routed task "
                                        f"({task.runner}/{task.model or 'default'}): {gate_reason or 'gate_failed'}"
                                    )
                            if self._shutdown.is_set() or cancel_evt.is_set() or db_cancel_requested:
                                cancelled = True
                                prestart_blocked = False
                            else:
                                # Perform the blocking DB check FIRST, then re-check local shutdown/cancel events
                                # immediately adjacent to launch gate release (R6-P1-02).
                                fresh_cancel_requested = db.is_cancel_requested(
                                    task.task_id,
                                    bus_dir=self.config.bus_dir,
                                    busy_timeout_ms=self._current_busy_timeout_ms(),
                                )
                                if fresh_cancel_requested or self._shutdown.is_set() or cancel_evt.is_set():
                                    cancelled = True
                                    prestart_blocked = False
                                elif not prestart_blocked:
                                    os.write(gate_w, b"G")
                                    gate_released = True
                                    launch_gate_ever_released = True
                    except Exception as exc:
                        logger.error("Failed persisting child_pgid before releasing launch gate for %s: %s", task.task_id, exc)
                        raise
                    finally:
                        try:
                            os.close(gate_w)
                        except OSError:
                            pass
                        if not gate_released:
                            try:
                                os.killpg(proc.pid, signal.SIGKILL)
                            except (ProcessLookupError, OSError):
                                pass

                    t_in: threading.Thread | None = None
                    t_out: threading.Thread | None = None
                    t_err: threading.Thread | None = None
                    t_in_started = False
                    t_out_started = False
                    t_err_started = False
                    normal_exit = False
                    try:
                        if not gate_released:
                            try:
                                proc.wait(timeout=0.5)
                            except subprocess.TimeoutExpired:
                                pass
                            normal_exit = True
                            break

                        if use_stdin and built.stdin_data is not None:
                            t_in = threading.Thread(
                                target=_feed_stdin,
                                args=(proc.stdin, built.stdin_data.encode("utf-8"), ctx),
                                daemon=True,
                            )
                            t_in.start()
                            t_in_started = True
                        t_out = threading.Thread(target=_pump, args=(proc.stdout, "stdout", ctx), daemon=True)
                        t_err = threading.Thread(target=_pump, args=(proc.stderr, "stderr", ctx), daemon=True)
                        t_out.start()
                        t_out_started = True
                        t_err.start()
                        t_err_started = True

                        start_mono = time.monotonic()
                        while proc.poll() is None:
                            if cancel_evt.is_set() or self._shutdown.is_set():
                                cancelled = True
                                _terminate_process_group(proc, grace_seconds=self.shutdown_grace_seconds)
                                break
                            now_m = time.monotonic()
                            with ctx.state_lock:
                                cur_last = ctx.last_out_mono
                                cur_root_idle = ctx.root_idle_since
                            if now_m - start_mono >= task.timeout_seconds:
                                timed_out = True
                                _terminate_process_group(proc, grace_seconds=self.shutdown_grace_seconds)
                                break
                            if (
                                runner.pool_type == "agent"
                                and self.root_idle_timeout > 0
                                and cur_root_idle is not None
                                and (now_m - cur_root_idle) >= self.root_idle_timeout
                            ):
                                root_idle_timed_out = True
                                _terminate_process_group(proc, grace_seconds=self.shutdown_grace_seconds)
                                break
                            if self.idle_timeout > 0 and (now_m - cur_last) >= self.idle_timeout:
                                idle_timed_out = True
                                _terminate_process_group(proc, grace_seconds=self.shutdown_grace_seconds)
                                break
                            cancel_evt.wait(timeout=0.1)

                        try:
                            proc.wait(timeout=max(0.5, self.shutdown_grace_seconds))
                        except subprocess.TimeoutExpired:
                            _terminate_process_group(proc, grace_seconds=0.3)
                            try:
                                proc.wait(timeout=0.5)
                            except subprocess.TimeoutExpired:
                                pass
                        normal_exit = True
                    finally:
                        if proc.poll() is None:
                            _terminate_process_group(proc, grace_seconds=min(0.5, self.shutdown_grace_seconds))
                            try:
                                proc.wait(timeout=0.5)
                            except subprocess.TimeoutExpired:
                                pass
                        _cleanup_process_group(proc.pid, grace_seconds=0.25)
                        for started, pipe in (
                            (t_in_started, proc.stdin),
                            (t_out_started, proc.stdout),
                            (t_err_started, proc.stderr),
                        ):
                            if not started and pipe is not None:
                                try:
                                    pipe.close()
                                except OSError:
                                    pass
                        if not normal_exit:
                            for started, th in ((t_in_started, t_in), (t_out_started, t_out), (t_err_started, t_err)):
                                if started and th is not None:
                                    th.join(timeout=0.5)
                        with self._lock:
                            self._active_procs.pop(task.task_id, None)

                    join_timeout = 0.5 if (cancelled or self._shutdown.is_set()) else 2.0
                    if t_in is not None:
                        t_in.join(timeout=join_timeout)
                    if t_out is not None:
                        t_out.join(timeout=join_timeout)
                    if t_err is not None:
                        t_err.join(timeout=join_timeout)
                    with ctx.state_lock:
                        io_error_detail = ctx.io_error
                        stdin_error_detail = ctx.stdin_error
                        stderr_tail_text = "".join(ctx.stderr_tail_chunks)
                        observed_session_mismatch = ctx.observed_session_mismatch
                    stream_io_incomplete = (
                        (t_out is not None and t_out.is_alive())
                        or (t_err is not None and t_err.is_alive())
                        or (io_error_detail is not None)
                    )
                    stdin_io_incomplete = (
                        (t_in is not None and t_in.is_alive())
                        or (stdin_error_detail is not None)
                    )
                    io_incomplete = stream_io_incomplete or stdin_io_incomplete
                    proc_rc = proc.returncode
                    with ctx.parser_lock:
                        parsed = ctx.parser.finalize(
                            exit_code=proc_rc,
                            aux_files=built.aux_files,
                            prefer_error=(proc_rc != 0),
                        )
                    classification = runner.classify_failure(
                        exit_code=proc_rc,
                        parsed=parsed,
                        stderr_tail=stderr_tail_text,
                    )
                    last_retry_after = classification.retry_after_seconds
                    attempt_session_mismatch = bool(
                        task.session_id
                        and (
                            observed_session_mismatch
                            or (parsed.session_id is not None and parsed.session_id != task.session_id)
                        )
                    )
                    if (
                        not cancelled
                        and not timed_out
                        and not idle_timed_out
                        and not root_idle_timed_out
                        and not io_incomplete
                        and not attempt_session_mismatch
                        and classification.retryable_startup
                        and not parsed.side_effects_started
                        and attempt + 1 < max_attempts
                    ):
                        _append_log(f"\n[retry] transient startup error; retrying attempt {attempt + 2}/{max_attempts}...\n", force=True)
                        if cancel_evt.wait(timeout=self.startup_retry_delay) or self._shutdown.is_set():
                            cancelled = True
                            break
                        continue
                    break

                if (
                    not prestart_blocked
                    and not cancelled
                    and not timed_out
                    and not idle_timed_out
                    and not root_idle_timed_out
                    and (cancel_evt.is_set() or self._shutdown.is_set())
                    and proc_rc != 0
                ):
                    cancelled = True

                resume_session_mismatch = bool(
                    task.session_id
                    and (
                        observed_session_mismatch
                        or (parsed.session_id is not None and parsed.session_id != task.session_id)
                        or (
                            proc_rc == 0
                            and parsed.terminal_state == "completed"
                            and parsed.session_id != task.session_id
                        )
                    )
                )
                protocol_failed = (not parsed.protocol_valid) or (parsed.terminal_state in ("failed", "incomplete"))
                if io_incomplete or resume_session_mismatch or protocol_failed:
                    if task.session_id is None:
                        session_id = None
                        clear_session_id = True
                else:
                    session_id = parsed.session_id or session_id
                    if task.session_id is None and session_id:
                        new_session_confirmed = True
                token_usage = parsed.token_usage
                denied_actions = parsed.denied_actions
                if prestart_blocked:
                    pass
                elif cancelled:
                    status = "cancelled"
                    exit_code = proc_rc if proc_rc is not None else -15
                    failure_class = "cancelled"
                    note = "Task cancelled while running."
                    summary = _format_bounded_summary(f"{note}\n", parsed.summary) if parsed.summary != "(no output)" else note
                elif timed_out or idle_timed_out or root_idle_timed_out:
                    status = "failed"
                    exit_code = 124
                    failure_class = "timeout"
                    if timed_out:
                        timeout_reason = "execution_budget"
                    elif root_idle_timed_out:
                        timeout_reason = "root_idle_timeout"
                    else:
                        timeout_reason = "idle_timeout"
                    note = "Task timed out or stalled."
                    summary = _format_bounded_summary(f"{note}\n", parsed.summary) if parsed.summary != "(no output)" else note
                elif resume_session_mismatch:
                    status = "failed"
                    exit_code = proc_rc if proc_rc not in (None, 0) else -4
                    failure_class = "protocol_error"
                    note = (
                        f"Resume session_id mismatch: requested {task.session_id!r}, "
                        f"runner emitted {parsed.session_id!r}."
                    )
                    summary = _format_bounded_summary(f"{note}\n", parsed.summary) if parsed.summary != "(no output)" else note
                elif io_incomplete:
                    status = "failed"
                    exit_code = proc_rc if proc_rc not in (None, 0) else -6
                    if (
                        not stream_io_incomplete
                        and parsed.protocol_valid
                        and parsed.terminal_state == "failed"
                        and classification.from_structured_error
                        and classification.failure_class in ("quota_exhausted", "rate_limited", "auth_error")
                    ):
                        failure_class = classification.failure_class
                        summary = _format_bounded_summary(
                            f"{task.runner} exited with code {exit_code}.\n",
                            parsed.summary,
                        )
                        if classification.invalidate_capabilities:
                            should_invalidate_caps = True
                    else:
                        failure_class = "io_error"
                        err_detail = io_error_detail or stdin_error_detail
                        note = (
                            f"Subprocess I/O stream error ({err_detail})."
                            if err_detail
                            else "Subprocess stream pump did not drain before timeout."
                        )
                        summary = _format_bounded_summary(f"{note}\n", parsed.summary) if parsed.summary != "(no output)" else note
                elif proc_rc == 0 and not protocol_failed:
                    status = "done"
                    exit_code = 0
                    failure_class = "ok"
                    summary = parsed.summary
                    if denied_actions:
                        note = f"Auto-denied actions: {', '.join(sorted(set(denied_actions)))}"
                        summary = _format_bounded_summary(f"WARNING: {note}\n", summary)
                else:
                    status = "failed"
                    exit_code = proc_rc
                    if proc_rc == 0 and protocol_failed:
                        failure_class = (
                            classification.failure_class
                            if classification.failure_class not in ("ok", "runtime_error")
                            else "protocol_error"
                        )
                        note = f"Runner exited 0 but stream protocol reported terminal_state={parsed.terminal_state!r}, protocol_valid={parsed.protocol_valid}."
                        summary = _format_bounded_summary(f"{note}\n", parsed.summary)
                    else:
                        failure_class = classification.failure_class
                        summary = _format_bounded_summary(
                            f"{task.runner} exited with code {exit_code}.\n",
                            parsed.summary,
                        )
                    if failure_class == "timeout" and timeout_reason is None:
                        timeout_reason = "runner_timeout"
                    if classification.invalidate_capabilities:
                        should_invalidate_caps = True

                if (
                    runner.pool_type == "agent"
                    and policy.mode != "read_only"
                    and not cancelled
                    and not self._shutdown.is_set()
                ):
                    git_diff_stat = _collect_git_diff_stat(
                        str(policy.cwd),
                        start_head,
                        policy=policy,
                        task_tmp_dir=task_tmp_dir,
                        bus_dir=self.config.bus_dir,
                        iso_config=self.iso_config,
                        protected=self.protected,
                    )

        except isolation.IsolationError as exc:
            exit_code = -5
            failure_class = "policy_denied"
            note = f"Execution policy / write isolation rejected (fail-closed): {exc}"
            summary = note
        except PermissionError as exc:
            msg = str(exc)
            exit_code = -3
            if msg.startswith("path_rebound:"):
                failure_class = "path_rebound"
            elif msg.startswith("symlink_rejected:"):
                failure_class = "symlink_rejected"
            else:
                failure_class = "policy_denied"
            note = msg
            summary = note
        except ValueError as exc:
            exit_code = -2
            failure_class = "validation_error"
            note = str(exc)
            summary = note
        except Exception as exc:
            exit_code = -1
            failure_class = "runtime_error"
            note = f"Unhandled worker error: {exc}"
            summary = note
        finally:
            if task_tmp_identity is not None:
                isolation.cleanup_private_task_tmp(self.config.bus_dir, task.task_id, task_tmp_identity)

            if task.session_id is None and not new_session_confirmed:
                session_id = None
                clear_session_id = True
            should_record_binding = bool(
                task.session_id is None
                and new_session_confirmed
                and session_id
                and not clear_session_id
                and failure_class not in ("protocol_error", "io_error", "policy_denied", "validation_error", "crash_recovery", "runtime_error", "path_rebound", "symlink_rejected")
            )
            ro_payload: dict[str, Any] | None = None
            if not prestart_blocked:
                ro_bkey = self._extract_routing_bucket_key(row, task.task_id, task.runner, task.model)
                if ro_bkey is not None:
                    eff_fc = failure_class or ("ok" if status == "done" else "runtime_error")
                    exh_win: int | None = None
                    if eff_fc == "quota_exhausted":
                        low_sum = (summary or "").lower()
                        if "week" in low_sum or "7d" in low_sum or "7-day" in low_sum:
                            exh_win = quota.WINDOW_WEEK_SECONDS
                        elif "5h" in low_sum or "five hour" in low_sum or "5 hour" in low_sum:
                            exh_win = quota.WINDOW_5H_SECONDS
                    ro_payload = {
                        "bucket_key": list(ro_bkey),
                        "failure_class": eff_fc,
                        "retry_after_seconds": last_retry_after,
                        "task_started_at": row.get("started_at"),
                        "exhausted_window_seconds": exh_win,
                    }

            self._commit_terminal_with_retry(
                {
                    "task_id": task.task_id,
                    "status": status,
                    "exit_code": exit_code,
                    "summary": summary[:4000],
                    "session_id": session_id,
                    "clear_session_id": clear_session_id,
                    "record_session_binding": should_record_binding,
                    "git_diff_stat": git_diff_stat,
                    "token_usage": token_usage,
                    "denied_actions": denied_actions or None,
                    "failure_class": failure_class,
                    "timeout_reason": timeout_reason,
                    "effective_write_policy": effective_wp,
                    "policy_domain": policy_domain,
                    "routing_outcome": ro_payload,
                    "release_reservation_immediately": not launch_gate_ever_released,
                }
            )
            if not prestart_blocked:
                eff_fc = failure_class or ("ok" if status == "done" else "runtime_error")
                if should_invalidate_caps or (
                    task.runner in ("agy", "codex")
                    and (launch_gate_ever_released or eff_fc in ("quota_exhausted", "auth_error"))
                ):
                    self.invalidate_capabilities(providers=[task.runner])

            active_lease.release_once()
            with self._lock:
                self._active_cancel_events.pop(task.task_id, None)
                self._active_procs.pop(task.task_id, None)

            watcher = self._watcher
            if watcher is not None:
                watcher.notify_internal()

            try:
                if log_fh is not None:
                    footer = [
                        "",
                        "--- RESULT ---",
                        f"finished_at: {db.utc_now_iso()}",
                        f"status: {status}",
                        f"exit_code: {exit_code}",
                    ]
                    if effective_wp:
                        footer.append(f"effective_write_policy: {effective_wp}")
                    if failure_class:
                        footer.append(f"failure_class: {failure_class}")
                    if timeout_reason:
                        footer.append(f"timeout_reason: {timeout_reason}")
                    if note:
                        footer.append(f"note: {note}")
                    if git_diff_stat:
                        footer.extend(["", "--- GIT DIFF STAT ---", git_diff_stat])
                    footer.append("")
                    _append_log("\n".join(footer), force=True)
                    log_fh.close()
            except OSError:
                pass

            if self.config.enable_notifications and task.runner != "shell" and not self._shutdown.is_set():
                send_notification(f"GCmcp: {status}", f"{task.task_id} ({Path(task.cwd).name}) exit={exit_code}")

    def _run_presolve_batch(self) -> int:
        """Resolve up to MAX_PRESOLVE_BATCH queued file tasks within a 50ms soft budget."""
        rows = db.list_queued_file_tasks(
            limit=MAX_PRESOLVE_BATCH,
            bus_dir=self.config.bus_dir,
            busy_timeout_ms=self._current_busy_timeout_ms(),
        )
        if not rows:
            return 0
        resolved = 0
        deadline = time.monotonic() + PRESOLVE_SOFT_BUDGET_SECONDS
        for row in rows:
            if self._shutdown.is_set():
                break
            if file_ops.presolve_file_task(
                row,
                self.iso_config,
                self.protected,
                bus_dir=self.config.bus_dir,
                busy_timeout_ms=self._current_busy_timeout_ms(),
            ):
                resolved += 1
            if time.monotonic() >= deadline:
                break
        return resolved

    def _maybe_schedule_presolve(self, presolve_executor: ThreadPoolExecutor) -> None:
        if self._shutdown.is_set() or self._draining:
            return
        if not db.has_queued_file_tasks(
            bus_dir=self.config.bus_dir,
            busy_timeout_ms=self._current_busy_timeout_ms(),
        ):
            return
        with self._lock:
            if self._presolve_future is not None:
                self._presolve_dirty = True
                return
            try:
                fut = presolve_executor.submit(self._run_presolve_batch)
            except RuntimeError:
                return
            self._presolve_future = fut

        def _on_presolve_done(done_fut: Future[int]) -> None:
            # STRICT ORDER (§5.1): clear _presolve_future & read/clear _presolve_dirty FIRST under _lock.
            with self._lock:
                self._presolve_future = None
                dirty = self._presolve_dirty
                self._presolve_dirty = False
            exc = done_fut.exception()
            if exc is not None:
                logger.warning("Background presolve batch error: %s", exc)
                self._presolve_backoff = 0.2 if self._presolve_backoff == 0.0 else min(5.0, self._presolve_backoff * 2.0)
                return
            self._presolve_backoff = 0.0
            resolved_count = done_fut.result()
            if resolved_count > 0 or dirty:
                watcher = self._watcher
                if watcher is not None:
                    watcher.notify_internal()

        fut.add_done_callback(_on_presolve_done)

    def _poll_and_dispatch(self, executor: ThreadPoolExecutor) -> int:
        dispatched = 0
        while not self._shutdown.is_set() and not self._draining:
            with self._lock:
                allowed_runners: list[str] = []
                if len(self._active_agent_futures) < self.config.max_agent_workers:
                    allowed_runners.extend(self.registry.names(pool_type="agent"))
                if len(self._active_shell_futures) < self.config.max_shell_workers:
                    allowed_runners.extend(self.registry.names(pool_type="shell"))
                if len(self._active_file_futures) < self.config.max_file_workers:
                    allowed_runners.append("file")
                if not allowed_runners:
                    break
                read_snapshot = set(self._busy_read_counts.keys())
                write_snapshot = set(self._busy_write_cwds)
                session_snapshot = set(self._busy_sessions)

            row = db.claim_next_task(
                busy_read_cwds=read_snapshot,
                busy_write_cwds=write_snapshot,
                busy_sessions=session_snapshot,
                allowed_runners=allowed_runners,
                worker_pid=os.getpid(),
                bus_dir=self.config.bus_dir,
                busy_timeout_ms=self._current_busy_timeout_ms(),
            )
            if row is None:
                break

            runner_name = str(row["runner"])
            is_file = runner_name == "file"
            runner_obj = None if is_file else self.registry.get(runner_name)
            is_shell_pool = runner_obj is not None and runner_obj.pool_type == "shell"
            is_ro = db.is_read_only_task(row)
            claimed_mk = row.get("_mutex_key")
            mutex_key = claimed_mk if isinstance(claimed_mk, str) else db.resolve_mutex_key(row["cwd"], row["project_root"])
            row["_mutex_key"] = mutex_key
            row_sid = row.get("session_id")
            session_key = (runner_name, str(row_sid)) if row_sid else None

            lease = LockLease(self, mutex_key=mutex_key, is_read_only=is_ro, session_key=session_key)
            dispatch_ready = threading.Event()
            dispatch_aborted = threading.Event()
            try:
                with self._lock:
                    if is_ro:
                        self._busy_read_counts[mutex_key] = self._busy_read_counts.get(mutex_key, 0) + 1
                    else:
                        self._busy_write_cwds.add(mutex_key)
                    if session_key is not None:
                        self._busy_sessions.add(session_key)

                def _run_if_dispatched(
                    task_row: dict[str, Any] = row,
                    task_lease: LockLease = lease,
                    ready_evt: threading.Event = dispatch_ready,
                    aborted_evt: threading.Event = dispatch_aborted,
                ) -> None:
                    ready_evt.wait()
                    if aborted_evt.is_set():
                        task_lease.release_once()
                        return
                    self.execute_task(task_row, task_lease)

                fut = executor.submit(_run_if_dispatched)
                target_pool = (
                    self._active_file_futures
                    if is_file
                    else (self._active_shell_futures if is_shell_pool else self._active_agent_futures)
                )
                with self._lock:
                    target_pool.add(fut)
                dispatch_ready.set()
            except Exception as exc:
                dispatch_aborted.set()
                dispatch_ready.set()
                logger.error("Failed dispatching claimed task %s: %s", row.get("id"), exc)
                try:
                    db.abort_dispatched_task(
                        str(row["id"]),
                        reason=f"Worker dispatch error: {exc}",
                        bus_dir=self.config.bus_dir,
                        busy_timeout_ms=self._current_busy_timeout_ms(),
                    )
                except Exception:
                    pass
                lease.release_once()
                watcher = self._watcher
                if watcher is not None:
                    watcher.notify_internal()
                continue

            def _on_done(done_fut: Future[None], pool: set[Future[None]] = target_pool) -> None:
                with self._lock:
                    pool.discard(done_fut)
                    now_active = (
                        len(self._active_agent_futures)
                        + len(self._active_shell_futures)
                        + len(self._active_file_futures)
                    )
                if self._draining and now_active == 0:
                    # Immediate heartbeat flush when active_tasks drops to 0 during drain (§5.2).
                    self._write_capabilities_atomic(force=True)
                watcher = self._watcher
                if watcher is not None:
                    watcher.notify_internal()
                exc = done_fut.exception()
                if exc is not None:
                    logger.error("Unhandled exception in worker thread: %s", exc)

            fut.add_done_callback(_on_done)
            dispatched += 1
        return dispatched

    def _recover_orphans_on_startup(self) -> None:
        """Terminate surviving orphan child_pgids for non-file tasks and clean task_tmp safely."""
        stale_running = db.list_running_tasks(bus_dir=self.config.bus_dir)
        if not stale_running:
            return
        for item in stale_running:
            pgid = item.get("child_pgid")
            if isinstance(pgid, int) and pgid > 1:
                if _terminate_orphan_pgid(pgid, started_at=item.get("started_at"), grace_seconds=0.5):
                    logger.warning("Terminated surviving orphan process group pgid=%d for task %s", pgid, item.get("id"))

        recovered = db.recover_orphaned_tasks(bus_dir=self.config.bus_dir)
        if not recovered:
            return
        logger.warning("Recovered %d orphaned non-file 'running' task(s) on startup.", len(recovered))

        try:
            parent_fd, parent_dir = isolation.open_trusted_task_tmp_parent_fd(self.config.bus_dir, create=False)
        except (isolation.IsolationError, OSError):
            return
        try:
            for item in recovered:
                tid = item.get("id")
                if not isinstance(tid, str) or not db.is_valid_task_id(tid):
                    continue
                try:
                    st = os.lstat(tid, dir_fd=parent_fd)
                except OSError:
                    continue
                if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                    try:
                        shutil.rmtree(parent_dir / tid)
                    except OSError:
                        pass
        finally:
            os.close(parent_fd)

    def run_forever(self) -> None:
        isolation.validate_config(self.iso_config)

        if not self.config.allow_network_fs:
            is_net, fstype = cfg_mod.is_network_filesystem(self.config.bus_dir)
            if is_net:
                raise RuntimeError(
                    f"Refusing SQLite WAL bus_dir on network filesystem ({fstype}): {self.config.bus_dir}. "
                    "Use a local filesystem directory or set GCMCP_ALLOW_NETWORK_FS=1 to override."
                )

        instance_lock = WorkerInstanceLock(self.config.bus_dir)
        instance_lock.acquire()

        # Worker is the SOLE owner of signal.set_wakeup_fd; WakeWatcher always uses register_signals=False.
        watcher = wake.WakeWatcher(
            self.config.bus_dir,
            mode=self.config.wake_mode,
            register_signals=False,
        )
        self._watcher = watcher

        # Install sole signal coordinator thread when register_signals=True on main thread (§4.3.1).
        sig_pipes: tuple[int, int, int, int] | None = None
        coord_thread: threading.Thread | None = None
        prev_wakeup_fd: int | None = None
        prev_sigint: Any = None
        prev_sigterm: Any = None
        signals_installed = False

        if self.register_signals and threading.current_thread() is threading.main_thread():
            sig_r, sig_w = _make_nonblocking_pipe()
            stop_r, stop_w = _make_nonblocking_pipe()
            sig_pipes = (sig_r, sig_w, stop_r, stop_w)
            target_sigs = {signal.SIGINT}
            if hasattr(signal, "SIGTERM"):
                target_sigs.add(signal.SIGTERM)

            def _noop_handler(_signum: int, _frame: Any) -> None:
                pass

            prev_sigint = signal.getsignal(signal.SIGINT)
            signal.signal(signal.SIGINT, _noop_handler)
            if hasattr(signal, "SIGTERM"):
                prev_sigterm = signal.getsignal(signal.SIGTERM)
                signal.signal(signal.SIGTERM, _noop_handler)
            prev_wakeup_fd = signal.set_wakeup_fd(sig_w, warn_on_full_buffer=False)
            signals_installed = True

            def _signal_coordinator_loop() -> None:
                poller = select.poll()
                poller.register(sig_r, select.POLLIN)
                poller.register(stop_r, select.POLLIN)
                while True:
                    try:
                        events = poller.poll()
                    except InterruptedError:
                        continue
                    except OSError:
                        return
                    for fd, _ev in events:
                        if fd == stop_r:
                            return
                        if fd == sig_r:
                            try:
                                data = os.read(sig_r, 64)
                            except OSError:
                                data = b""
                            for b in data:
                                if b in target_sigs:
                                    if self._shutdown_deadline is None:
                                        self._shutdown_deadline = time.monotonic() + self.shutdown_total_budget_seconds
                                    self._shutdown.set()
                                    self._probe_wakeup.set()
                                    self._signal_all_active_tasks_for_shutdown()
                                    watcher.mark_signal_received(b)
                                    return

            coord_thread = threading.Thread(
                target=_signal_coordinator_loop,
                name="gcmcp-sig-coord",
                daemon=True,
            )
            coord_thread.start()

        hb_thread: threading.Thread | None = None
        probe_thread: threading.Thread | None = None
        executor: ThreadPoolExecutor | None = None
        presolve_executor: ThreadPoolExecutor | None = None
        wal_keepalive_conn: Any = None
        force_exit_needed = False

        try:
            db.init_db(self.config.bus_dir, enforce_local_fs=not self.config.allow_network_fs)
            # Hold a read-only WAL keepalive connection so bus.db-wal/-shm stay available
            # for sandboxed read-only `gcmcp status` while the Worker is idle.
            wal_keepalive_conn = db.open_wal_keepalive_conn(self.config.bus_dir)
            # Clear any stale maintenance_drain targeting a previous Worker instance.
            self._check_maintenance_drain()
            self._recover_orphans_on_startup()
            file_ops.recover_file_tasks(self.iso_config, self.protected, bus_dir=self.config.bus_dir)

            hb_thread = threading.Thread(target=self._heartbeat_loop, name="gcmcp-heartbeat", daemon=True)
            probe_thread = threading.Thread(target=self._probe_and_prune_loop, name="gcmcp-probe", daemon=True)
            hb_thread.start()
            probe_thread.start()

            total_workers = (
                self.config.max_agent_workers + self.config.max_shell_workers + self.config.max_file_workers
            )
            executor = ThreadPoolExecutor(max_workers=total_workers, thread_name_prefix="gcmcp-exec")
            presolve_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="gcmcp-presolve")

            logger.info(
                "GCmcp Worker started (bus_dir=%s, wake=%s, fallback=%.2fs, agent=%d, shell=%d, file=%d)",
                self.config.bus_dir,
                watcher.effective_mode,
                self.config.fallback_scan_seconds,
                self.config.max_agent_workers,
                self.config.max_shell_workers,
                self.config.max_file_workers,
            )

            db_error_backoff = 0.0
            while not self._shutdown.is_set():
                if watcher.signal_received:
                    logger.info("Received signal %s; initiating bounded graceful shutdown...", watcher.last_signal)
                    if self._shutdown_deadline is None:
                        self._shutdown_deadline = time.monotonic() + self.shutdown_total_budget_seconds
                    self._shutdown.set()
                    break

                # 1. Drain pending events BEFORE querying DB (Zero Lost Wakeup invariant).
                watcher.drain()
                self._flush_terminal_retry_queue()
                self._propagate_fast_cancellations()
                self._consume_mcp_refresh_requests()

                # 2. Periodic 15s file timeout sweep.
                now_mono = time.monotonic()
                if now_mono - self._last_file_sweep_mono >= FILE_SWEEP_INTERVAL_SECONDS:
                    self._last_file_sweep_mono = now_mono
                    try:
                        db.sweep_expired_file_tasks(
                            bus_dir=self.config.bus_dir,
                            busy_timeout_ms=self._current_busy_timeout_ms(),
                        )
                    except Exception as exc:
                        logger.debug("File timeout sweep error: %s", exc)

                # 3. Check structured maintenance_drain & schedule presolve / claim+dispatch.
                try:
                    draining = self._check_maintenance_drain()
                    if not draining:
                        self._maybe_schedule_presolve(presolve_executor)
                        self._poll_and_dispatch(executor)
                    db_error_backoff = 0.0
                except Exception:
                    logger.exception("Error in worker dispatch loop")
                    db_error_backoff = 0.2 if db_error_backoff == 0.0 else min(5.0, db_error_backoff * 2.0)

                if self._shutdown.is_set() or watcher.signal_received:
                    if self._shutdown_deadline is None:
                        self._shutdown_deadline = time.monotonic() + self.shutdown_total_budget_seconds
                    self._shutdown.set()
                    break

                # 4. Wait until external wake, internal release, signal, or clamped fallback timeout.
                eff_backoff = max(db_error_backoff, self._presolve_backoff)
                raw_wait = eff_backoff if eff_backoff > 0.0 else self.config.fallback_scan_seconds
                wait_timeout = max(0.05, min(raw_wait, self.config.fallback_scan_seconds))
                watcher.wait(timeout=wait_timeout)

            # --- Bounded Shutdown (3s grace / 5s total budget, NO implicit blocking join) ---
            if self._shutdown_deadline is None:
                self._shutdown_deadline = time.monotonic() + self.shutdown_total_budget_seconds
            self._signal_all_active_tasks_for_shutdown()
            logger.info("Waiting for in-flight tasks within bounded shutdown budget...")

            with self._lock:
                all_futs: set[Future[Any]] = set()
                all_futs.update(self._active_agent_futures)
                all_futs.update(self._active_shell_futures)
                all_futs.update(self._active_file_futures)
                if self._presolve_future is not None:
                    all_futs.add(self._presolve_future)

            if all_futs:
                rem = max(0.0, self._shutdown_deadline - time.monotonic())
                _done, not_done = concurrent.futures.wait(all_futs, timeout=rem)
                if not_done:
                    logger.warning(
                        "%d worker future(s) did not finish within %.1fs shutdown budget; forcing SIGKILL.",
                        len(not_done),
                        self.shutdown_total_budget_seconds,
                    )
                    self._kill_all_active_procs()
                    force_exit_needed = True

            if executor is not None:
                executor.shutdown(wait=False, cancel_futures=True)
            if presolve_executor is not None:
                presolve_executor.shutdown(wait=False, cancel_futures=True)

            if time.monotonic() < self._shutdown_deadline:
                self._flush_terminal_retry_queue()
            if time.monotonic() >= self._shutdown_deadline:
                force_exit_needed = True

            self._probe_wakeup.set()
            if not force_exit_needed:
                if hb_thread is not None:
                    rem_s = max(0.0, self._shutdown_deadline - time.monotonic())
                    if rem_s > 0:
                        hb_thread.join(timeout=min(0.2, rem_s))
                if probe_thread is not None:
                    rem_s = max(0.0, self._shutdown_deadline - time.monotonic())
                    if rem_s > 0:
                        probe_thread.join(timeout=min(0.05, rem_s))
                if time.monotonic() >= self._shutdown_deadline:
                    force_exit_needed = True
                else:
                    logger.info("GCmcp Worker stopped cleanly.")
            if force_exit_needed and self._allow_force_os_exit:
                # Preserve worker.lock and .gcmcp-maintenance.lock until kernel terminates process!
                os._exit(0)
        finally:
            # Strict teardown order (§4.3.1): restore signal handlers/wakeup_fd -> write _stop_w -> join -> close FDs.
            if signals_installed and threading.current_thread() is threading.main_thread():
                try:
                    signal.set_wakeup_fd(prev_wakeup_fd if prev_wakeup_fd is not None else -1)
                except Exception:
                    pass
                try:
                    if prev_sigint is not None:
                        signal.signal(signal.SIGINT, prev_sigint)
                    if hasattr(signal, "SIGTERM") and prev_sigterm is not None:
                        signal.signal(signal.SIGTERM, prev_sigterm)
                except Exception:
                    pass
            if sig_pipes is not None:
                sig_r, sig_w, stop_r, stop_w = sig_pipes
                try:
                    os.write(stop_w, b"1")
                except OSError:
                    pass
                if coord_thread is not None:
                    coord_thread.join(timeout=1.0)
                for fd in (sig_r, sig_w, stop_r, stop_w):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

            if wal_keepalive_conn is not None and not (force_exit_needed and self._allow_force_os_exit):
                try:
                    wal_keepalive_conn.close()
                except Exception:
                    pass
            self._watcher = None
            watcher.close()
            if not (force_exit_needed and self._allow_force_os_exit):
                instance_lock.release()


def main() -> None:
    cfg_mod.adopt_maintenance_lock_fd()
    worker = GCmcpWorker(register_signals=True, allow_force_os_exit=True)
    configure_worker_logging(worker.config.bus_dir, attach_file=True)
    try:
        worker.run_forever()
    except (WorkerLockError, isolation.IsolationError, RuntimeError) as exc:
        logger.error("%s", exc)
        sys.exit(2)


if __name__ == "__main__":
    main()
