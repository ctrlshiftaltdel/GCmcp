"""Event-driven concurrent host Worker for GCmcp."""

from __future__ import annotations

from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
import ctypes
from dataclasses import dataclass, field
from datetime import datetime
import fcntl
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import platform
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from typing import Any, IO, Iterator

from gcmcp import config as cfg_mod, db, isolation, wake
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
_SUMMARY_TRUNC_MARKER = "...[truncated; showing tail; see log_path for full output]\n"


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
    """Return [(uid, start_epoch), ...] for processes in `pgid` via macOS libproc (works inside Seatbelt)."""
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
    """Fallback POSIX probe via `/bin/ps` returning [(uid, start_epoch), ...] for `pgid`, or None on error."""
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
) -> subprocess.CompletedProcess[str] | None:
    git_bin = shutil.which("git")
    if not git_bin or not Path(cwd).is_dir():
        return None
    cmd = [git_bin, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args]
    git_env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}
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
                extra_deny_dirs=(Path(__file__).resolve().parents[2],),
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
) -> str | None:
    kwargs = dict(cwd=cwd, policy=policy, task_tmp_dir=task_tmp_dir, bus_dir=bus_dir, iso_config=iso_config)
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
    """Yield newline-delimited UTF-8 lines capped strictly at `max_bytes` raw bytes without EOF boundary false positives."""
    for line, _was_truncated in _iter_bounded_lines_bytes_flagged(pipe, max_bytes=max_bytes):
        yield line


_DEFAULT_ITER_BOUNDED_LINES_BYTES = _iter_bounded_lines_bytes


def _iter_bounded_lines(pipe: IO[str], max_chars: int = MAX_STREAM_LINE_CHARS) -> Iterator[str]:
    """Yield newline-delimited text lines capped at `max_chars`; drain oversized lines without buffering OOM."""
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
    """Write all bytes to child stdin handling partial writes, zero-byte writes, and I/O errors."""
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
    """Event-driven concurrent Worker with dual pools, least-privilege isolation, and 4-stage shutdown."""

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
    ) -> None:
        self.config = worker_config or cfg_mod.WorkerConfig.from_env()
        self.iso_config = isolation_config or isolation.IsolationConfig.from_env()
        self.registry = registry or build_default_registry(
            allow_host_commands=cfg_mod.parse_env_bool("GCMCP_ALLOW_HOST_COMMANDS", True),
            bus_dir=self.config.bus_dir,
        )
        self.register_signals = register_signals
        self.task_timeout = task_timeout
        self.idle_timeout = idle_timeout
        self.root_idle_timeout = root_idle_timeout
        self.startup_retry_max = startup_retry_max
        self.startup_retry_delay = startup_retry_delay
        self.shutdown_grace_seconds = shutdown_grace_seconds

        self._lock = threading.Lock()
        self._busy_read_counts: dict[str, int] = {}
        self._busy_write_cwds: set[str] = set()
        self._busy_sessions: set[tuple[str, str]] = set()
        self._active_agent_futures: set[Future[None]] = set()
        self._active_shell_futures: set[Future[None]] = set()
        self._active_cancel_events: dict[str, threading.Event] = {}
        self._active_procs: dict[str, subprocess.Popen[Any]] = {}
        self._terminal_retry_queue: list[dict[str, Any]] = []

        self._shutdown = threading.Event()
        self._probe_wakeup = threading.Event()
        self._started_at = db.utc_now_iso()
        self._watcher: wake.WakeWatcher | None = None

        self._caps_lock = threading.Lock()
        self._cached_runners_caps: dict[str, Any] = {}
        self._capabilities_refreshed_at: str | None = None
        self._last_prune_mono = 0.0

    def stop(self) -> None:
        """Signal graceful shutdown and wake main loop + background threads immediately."""
        self._shutdown.set()
        self._probe_wakeup.set()
        watcher = self._watcher
        if watcher is not None:
            watcher.notify_internal()

    def invalidate_capabilities(self) -> None:
        """Trigger immediate background runner capability re-probe (e.g. after 429 quota error)."""
        self._probe_wakeup.set()

    def _build_capabilities_payload(self) -> dict[str, Any]:
        with self._caps_lock:
            runners_snapshot = dict(self._cached_runners_caps)
            refreshed_at = self._capabilities_refreshed_at
        watcher = self._watcher
        return {
            "worker_pid": os.getpid(),
            "worker_started_at": self._started_at,
            "heartbeat_at": db.utc_now_iso(),
            "capabilities_refreshed_at": refreshed_at,
            "platform": platform.system(),
            "wake_mode": watcher.effective_mode if watcher else self.config.wake_mode,
            "wake_degraded_reason": watcher.degraded_reason if watcher else None,
            "max_agent_workers": self.config.max_agent_workers,
            "max_shell_workers": self.config.max_shell_workers,
            "isolation": isolation.probe_isolation_backend(self.iso_config),
            "runners": runners_snapshot,
        }

    def _write_capabilities_atomic(self) -> None:
        if self._shutdown.is_set():
            return
        try:
            db.write_capabilities(self._build_capabilities_payload(), bus_dir=self.config.bus_dir)
        except Exception as exc:
            logger.debug("Failed writing capabilities.json: %s", exc)

    def _heartbeat_loop(self) -> None:
        """Dedicated lightweight heartbeat thread — never blocked by slow CLI capability probes."""
        while not self._shutdown.is_set():
            self._write_capabilities_atomic()
            self._shutdown.wait(timeout=self.config.heartbeat_interval)

    def _probe_and_prune_loop(self) -> None:
        """Dedicated slow background thread for runner capability probing (with backoff) & DB pruning."""
        backoff = 5.0
        while not self._shutdown.is_set():
            all_ok = True
            new_caps: dict[str, Any] = {}
            for runner in self.registry.all():
                if self._shutdown.is_set():
                    return
                try:
                    rc = runner.probe_capabilities(timeout=10.0)
                    new_caps[runner.name] = rc.to_dict()
                    if not rc.available and runner.name != "shell":
                        all_ok = False
                except Exception as exc:
                    all_ok = False
                    new_caps[runner.name] = {"name": runner.name, "available": False, "error": str(exc)}

            if self._shutdown.is_set():
                return
            with self._caps_lock:
                self._cached_runners_caps = new_caps
                self._capabilities_refreshed_at = db.utc_now_iso()
            self._write_capabilities_atomic()

            now_mono = time.monotonic()
            if not self._shutdown.is_set() and (now_mono - self._last_prune_mono >= self.config.prune_interval):
                self._last_prune_mono = now_mono
                try:
                    db.prune_tasks(
                        keep_days=self.config.prune_keep_days,
                        keep_min=self.config.prune_keep_min,
                        bus_dir=self.config.bus_dir,
                    )
                except Exception as exc:
                    logger.debug("Background prune error: %s", exc)

            if all_ok:
                backoff = 5.0
                wait_s = self.config.capabilities_interval
            else:
                wait_s = backoff
                backoff = min(60.0, backoff * 3.0)

            self._probe_wakeup.clear()
            deadline = time.monotonic() + wait_s
            while not self._shutdown.is_set() and not self._probe_wakeup.is_set():
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._probe_wakeup.wait(timeout=min(1.0, rem))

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
        for attempt in range(len(delays) + 1):
            try:
                return db.complete_task(bus_dir=self.config.bus_dir, **active_payload)
            except (db.SessionBindingConflictError, db.SessionBindingVerificationError) as exc:
                logger.error(
                    "Session binding error committing terminal state for %s; recording failed terminal state without session_id: %s",
                    active_payload["task_id"],
                    exc,
                )
                active_payload = self._build_session_binding_fallback_payload(active_payload, exc)
                try:
                    return db.complete_task(bus_dir=self.config.bus_dir, **active_payload)
                except Exception as fb_exc:
                    logger.error(
                        "Failed immediate fallback commit for %s; queueing fallback retry: %s",
                        active_payload["task_id"],
                        fb_exc,
                    )
                    with self._lock:
                        self._terminal_retry_queue.append(active_payload)
                    return False
            except Exception as exc:
                if attempt < len(delays):
                    logger.warning(
                        "Transient DB error committing terminal state for %s (attempt %d): %s",
                        active_payload["task_id"],
                        attempt + 1,
                        exc,
                    )
                    time.sleep(delays[attempt])
                else:
                    logger.error(
                        "Exhausted retries committing terminal state for %s; queueing fallback retry: %s",
                        active_payload["task_id"],
                        exc,
                    )
                    with self._lock:
                        self._terminal_retry_queue.append(active_payload)
                    return False
        return False

    def _flush_terminal_retry_queue(self) -> None:
        with self._lock:
            if not self._terminal_retry_queue:
                return
            pending = list(self._terminal_retry_queue)
            self._terminal_retry_queue.clear()
        still_failed: list[dict[str, Any]] = []
        for item in pending:
            try:
                db.complete_task(bus_dir=self.config.bus_dir, **item)
            except (db.SessionBindingConflictError, db.SessionBindingVerificationError) as exc:
                fallback = self._build_session_binding_fallback_payload(item, exc)
                try:
                    db.complete_task(bus_dir=self.config.bus_dir, **fallback)
                except Exception:
                    still_failed.append(fallback)
            except Exception:
                still_failed.append(item)
        if still_failed:
            with self._lock:
                self._terminal_retry_queue.extend(still_failed)

    def _propagate_fast_cancellations(self) -> None:
        with self._lock:
            if not self._active_cancel_events:
                return
            active_map = dict(self._active_cancel_events)
        try:
            cancel_ids = db.list_cancel_requested_running_ids(bus_dir=self.config.bus_dir)
        except Exception:
            return
        for tid in cancel_ids:
            ev = active_map.get(tid)
            if ev is not None:
                ev.set()

    def _signal_all_active_tasks_for_shutdown(self) -> None:
        """Stage 2 of 4-stage shutdown (<200ms): wake all task threads & SIGTERM active process groups."""
        with self._lock:
            events = list(self._active_cancel_events.values())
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

    def execute_task(self, row: dict[str, Any]) -> None:
        task = TaskSpec.from_row(row, default_timeout=self.task_timeout)
        mutex_key: str | None = row.get("_mutex_key") if isinstance(row.get("_mutex_key"), str) else None
        is_read_only = db.is_read_only_task(row)
        locked_session_key = (task.runner, task.session_id) if task.session_id else None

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
        effective_wp: str | None = None
        policy_domain: str | None = None
        note: str | None = None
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
            runner = self.registry.get(task.runner)
            if runner is None:
                raise ValueError(f"Unknown runner: {task.runner!r}")

            policy = isolation.resolve_execution_policy(task, self.iso_config)
            effective_wp = policy.effective_write_policy
            policy_domain = policy.policy_domain
            if task.session_id:
                db.validate_session_binding(
                    task.session_id,
                    task.runner,
                    task.project_root,
                    policy_domain=policy.policy_domain,
                    bus_dir=self.config.bus_dir,
                )
            runner.validate_task(task, policy)

            if self._shutdown.is_set() or cancel_evt.is_set() or db.is_cancel_requested(task.task_id, bus_dir=self.config.bus_dir):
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
                built = runner.build_command(task, policy, task_tmp_dir)
                task_env = {**os.environ, **built.env_overrides, "TMPDIR": str(task_tmp_dir), "GOTMPDIR": str(task_tmp_dir)}
                if policy.effective_write_policy == "readonly":
                    task_env["GIT_OPTIONAL_LOCKS"] = "0"

                launch_argv = list(built.argv)
                if policy.effective_write_policy in ("readonly", "workspace"):
                    rw_spec = runner.sandbox_write_spec(task_env, policy)
                    launch_argv, _sbpl = isolation.wrap_command_with_isolation(
                        built.argv,
                        policy=policy.effective_write_policy,
                        project_root=policy.project_root,
                        task_tmp_dir=task_tmp_dir,
                        bus_dir=self.config.bus_dir,
                        config=self.iso_config,
                        runner_write_spec=rw_spec,
                        extra_deny_dirs=(Path(__file__).resolve().parents[2],),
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
                        # Preserve compatibility when tests monkeypatch `_iter_bounded_lines_bytes` directly.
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

                    # Atomic pre-launch shutdown/cancel check + active proc registration (P0-7).
                    with self._lock:
                        if self._shutdown.is_set() or cancel_evt.is_set():
                            cancelled = True
                            break
                        proc = subprocess.Popen(
                            launch_argv,
                            cwd=str(policy.cwd),
                            env=task_env,
                            stdin=subprocess.PIPE if use_stdin else subprocess.DEVNULL,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=False,
                            bufsize=-1,
                            start_new_session=True,
                        )
                        self._active_procs[task.task_id] = proc

                    t_in: threading.Thread | None = None
                    t_out: threading.Thread | None = None
                    t_err: threading.Thread | None = None
                    t_in_started = False
                    t_out_started = False
                    t_err_started = False
                    normal_exit = False
                    try:
                        try:
                            db.set_task_runtime_meta(
                                task.task_id,
                                child_pgid=proc.pid,
                                effective_write_policy=effective_wp,
                                policy_domain=policy_domain,
                                bus_dir=self.config.bus_dir,
                            )
                        except Exception:
                            pass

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
                    t_out.join(timeout=join_timeout)
                    t_err.join(timeout=join_timeout)
                    with ctx.state_lock:
                        io_error_detail = ctx.io_error
                        stdin_error_detail = ctx.stdin_error
                        stderr_tail_text = "".join(ctx.stderr_tail_chunks)
                        observed_session_mismatch = ctx.observed_session_mismatch
                    stream_io_incomplete = (
                        t_out.is_alive()
                        or t_err.is_alive()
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
                    not cancelled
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
                if cancelled:
                    status = "cancelled"
                    exit_code = proc_rc if proc_rc is not None else -15
                    failure_class = "cancelled"
                    note = "Task cancelled while running."
                    summary = _format_bounded_summary(f"{note}\n", parsed.summary) if parsed.summary != "(no output)" else note
                elif timed_out or idle_timed_out or root_idle_timed_out:
                    status = "failed"
                    exit_code = 124
                    failure_class = "timeout"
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
                            self.invalidate_capabilities()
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
                    if classification.invalidate_capabilities:
                        self.invalidate_capabilities()

                # P0-7: Never run slow git probes during cancellation or graceful shutdown.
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
                    )

        except isolation.IsolationError as exc:
            exit_code = -5
            failure_class = "policy_denied"
            note = f"Execution policy / write isolation rejected (fail-closed): {exc}"
            summary = note
        except PermissionError as exc:
            exit_code = -3
            failure_class = "policy_denied"
            note = str(exc)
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
            # 1. Clean up private task_tmp first.
            if task_tmp_identity is not None:
                isolation.cleanup_private_task_tmp(self.config.bus_dir, task.task_id, task_tmp_identity)

            # 2. P0-3 STRICT ORDER: Commit terminal DB state BEFORE releasing mutex & waking main loop.
            # Never leave an unverified mid-stream session_id on a newly created task that exited abnormally.
            if task.session_id is None and not new_session_confirmed:
                session_id = None
                clear_session_id = True
            # Only write a new session_bindings row for newly established sessions (resumed sessions are already bound).
            should_record_binding = bool(
                task.session_id is None
                and new_session_confirmed
                and session_id
                and not clear_session_id
                and failure_class not in ("protocol_error", "io_error", "policy_denied", "validation_error", "crash_recovery", "runtime_error")
            )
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
                    "effective_write_policy": effective_wp,
                    "policy_domain": policy_domain,
                }
            )

            # 3. Release in-memory project RW lock, session lock & active tracking inside innermost guard.
            with self._lock:
                if mutex_key is not None:
                    if is_read_only:
                        remaining = self._busy_read_counts.get(mutex_key, 0) - 1
                        if remaining <= 0:
                            self._busy_read_counts.pop(mutex_key, None)
                        else:
                            self._busy_read_counts[mutex_key] = remaining
                    else:
                        self._busy_write_cwds.discard(mutex_key)
                if locked_session_key is not None:
                    self._busy_sessions.discard(locked_session_key)
                self._active_cancel_events.pop(task.task_id, None)
                self._active_procs.pop(task.task_id, None)

            # 4. FIRST internal wakeup (outside lock): DB is already terminal, same-project tasks claim now.
            watcher = self._watcher
            if watcher is not None:
                watcher.notify_internal()

            # 5. Non-critical post-steps (log footer & optional desktop notification).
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

    def _poll_and_dispatch(self, executor: ThreadPoolExecutor) -> int:
        dispatched = 0
        while not self._shutdown.is_set():
            with self._lock:
                allowed_runners: list[str] = []
                if len(self._active_agent_futures) < self.config.max_agent_workers:
                    allowed_runners.extend(self.registry.names(pool_type="agent"))
                if len(self._active_shell_futures) < self.config.max_shell_workers:
                    allowed_runners.extend(self.registry.names(pool_type="shell"))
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
            )
            if row is None:
                break

            mutex_key: str | None = None
            lock_acquired = False
            is_ro = False
            row_sid = row.get("session_id")
            session_key = (str(row["runner"]), str(row_sid)) if row_sid else None
            dispatch_ready = threading.Event()
            dispatch_aborted = threading.Event()
            try:
                runner_obj = self.registry.get(str(row["runner"]))
                is_shell_pool = runner_obj is not None and runner_obj.pool_type == "shell"
                is_ro = db.is_read_only_task(row)
                claimed_mk = row.get("_mutex_key")
                mutex_key = claimed_mk if isinstance(claimed_mk, str) else db.resolve_mutex_key(row["cwd"], row["project_root"])
                row["_mutex_key"] = mutex_key
                with self._lock:
                    if is_ro:
                        self._busy_read_counts[mutex_key] = self._busy_read_counts.get(mutex_key, 0) + 1
                    else:
                        self._busy_write_cwds.add(mutex_key)
                    if session_key is not None:
                        self._busy_sessions.add(session_key)
                    lock_acquired = True

                def _run_if_dispatched(
                    task_row: dict[str, Any] = row,
                    ready_evt: threading.Event = dispatch_ready,
                    aborted_evt: threading.Event = dispatch_aborted,
                ) -> None:
                    ready_evt.wait()
                    if aborted_evt.is_set():
                        return
                    self.execute_task(task_row)

                fut = executor.submit(_run_if_dispatched)
                target_pool = self._active_shell_futures if is_shell_pool else self._active_agent_futures
                with self._lock:
                    target_pool.add(fut)
                dispatch_ready.set()
            except Exception as exc:
                dispatch_aborted.set()
                dispatch_ready.set()
                logger.error("Failed dispatching claimed task %s: %s", row.get("id"), exc)
                self._commit_terminal_with_retry(
                    {
                        "task_id": str(row["id"]),
                        "status": "failed",
                        "exit_code": -1,
                        "summary": f"Worker dispatch error: {exc}"[:4000],
                        "failure_class": "runtime_error",
                        "record_session_binding": False,
                    }
                )
                if lock_acquired:
                    with self._lock:
                        if mutex_key is not None:
                            if is_ro:
                                rem = self._busy_read_counts.get(mutex_key, 0) - 1
                                if rem <= 0:
                                    self._busy_read_counts.pop(mutex_key, None)
                                else:
                                    self._busy_read_counts[mutex_key] = rem
                            else:
                                self._busy_write_cwds.discard(mutex_key)
                        if session_key is not None:
                            self._busy_sessions.discard(session_key)
                watcher = self._watcher
                if watcher is not None:
                    watcher.notify_internal()
                continue

            def _on_done(done_fut: Future[None], pool: set[Future[None]] = target_pool) -> None:
                with self._lock:
                    pool.discard(done_fut)
                # SECOND internal wakeup (outside lock): pool slot freed for other projects.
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
        """P0-4: Terminate surviving orphan child_pgids BEFORE marking DB failed and cleaning task_tmp safely."""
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
        logger.warning("Recovered %d orphaned 'running' task(s) on startup.", len(recovered))

        # A5 symlink-hardened task_tmp cleanup.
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

        # P1-8: Enforce local filesystem BEFORE creating worker.lock or wake files.
        if not self.config.allow_network_fs:
            is_net, fstype = cfg_mod.is_network_filesystem(self.config.bus_dir)
            if is_net:
                raise RuntimeError(
                    f"Refusing SQLite WAL bus_dir on network filesystem ({fstype}): {self.config.bus_dir}. "
                    "Use a local filesystem directory or set GCMCP_ALLOW_NETWORK_FS=1 to override."
                )

        instance_lock = WorkerInstanceLock(self.config.bus_dir)
        instance_lock.acquire()

        watcher = wake.WakeWatcher(
            self.config.bus_dir,
            mode=self.config.wake_mode,
            register_signals=self.register_signals,
        )
        self._watcher = watcher

        hb_thread: threading.Thread | None = None
        probe_thread: threading.Thread | None = None

        try:
            db.init_db(self.config.bus_dir, enforce_local_fs=not self.config.allow_network_fs)
            self._recover_orphans_on_startup()

            hb_thread = threading.Thread(target=self._heartbeat_loop, name="gcmcp-heartbeat", daemon=True)
            probe_thread = threading.Thread(target=self._probe_and_prune_loop, name="gcmcp-probe", daemon=True)
            hb_thread.start()
            probe_thread.start()

            total_workers = self.config.max_agent_workers + self.config.max_shell_workers
            logger.info(
                "GCmcp Worker started (bus_dir=%s, wake=%s, fallback=%.2fs, agent_pool=%d, shell_pool=%d)",
                self.config.bus_dir,
                watcher.effective_mode,
                self.config.fallback_scan_seconds,
                self.config.max_agent_workers,
                self.config.max_shell_workers,
            )

            db_error_backoff = 0.0
            with ThreadPoolExecutor(max_workers=total_workers, thread_name_prefix="gcmcp-exec") as executor:
                while not self._shutdown.is_set():
                    if watcher.signal_received:
                        logger.info("Received signal %s; initiating 4-stage graceful shutdown...", watcher.last_signal)
                        self._shutdown.set()
                        break

                    # 1. Drain pending events BEFORE querying DB (Zero Lost Wakeup invariant).
                    watcher.drain()
                    self._flush_terminal_retry_queue()
                    self._propagate_fast_cancellations()

                    # 2. Claim & dispatch all available work.
                    try:
                        self._poll_and_dispatch(executor)
                        db_error_backoff = 0.0
                    except Exception:
                        logger.exception("Error in worker dispatch loop")
                        db_error_backoff = 0.2 if db_error_backoff == 0.0 else min(5.0, db_error_backoff * 2.0)

                    if self._shutdown.is_set() or watcher.signal_received:
                        self._shutdown.set()
                        break

                    # 3. Wait until external wake, internal release, signal, or clamped fallback timeout.
                    raw_wait = db_error_backoff if db_error_backoff > 0.0 else self.config.fallback_scan_seconds
                    wait_timeout = max(0.05, min(raw_wait, self.config.fallback_scan_seconds))
                    watcher.wait(timeout=wait_timeout)

                # Stage 2 & 3: Signal all active tasks & wait for ThreadPoolExecutor to join every thread.
                self._signal_all_active_tasks_for_shutdown()
                logger.info("Waiting for in-flight tasks to finish graceful cleanup...")

            # P1-8: Final flush of any pending terminal state commits after all task threads joined.
            self._flush_terminal_retry_queue()

            # Stage 4: Stop maintenance threads and close watcher FDs strictly after thread join.
            self._probe_wakeup.set()
            if hb_thread is not None:
                hb_thread.join(timeout=0.2)
            if probe_thread is not None:
                # probe_thread is daemon=True and checks self._shutdown before writing caps/pruning;
                # keep join brief so idle SIGTERM isn't stalled by an in-flight CLI capability probe.
                probe_thread.join(timeout=0.05)
            logger.info("GCmcp Worker stopped cleanly.")
        finally:
            self._watcher = None
            watcher.close()
            instance_lock.release()


def main() -> None:
    worker = GCmcpWorker(register_signals=True)
    configure_worker_logging(worker.config.bus_dir, attach_file=True)
    try:
        worker.run_forever()
    except (WorkerLockError, isolation.IsolationError, RuntimeError) as exc:
        logger.error("%s", exc)
        sys.exit(2)


if __name__ == "__main__":
    main()
