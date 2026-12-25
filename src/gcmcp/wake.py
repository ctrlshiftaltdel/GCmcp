"""Event-driven wakeup engine for GCmcp Worker (`kqueue` + self-pipe + reliable SIGTERM)."""

from __future__ import annotations

import errno
import fcntl
import logging
import os
import select
import signal
import stat
import threading
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger("gcmcp.wake")

WAKE_FILENAME = "wake"
SELF_TEST_TIMEOUT_SECONDS = 0.2


def _open_trusted_dir_fd(bus_dir: Path) -> int:
    bus_real = Path(os.path.realpath(str(bus_dir)))
    bus_real.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(bus_real), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(f"bus_dir is not a directory: {bus_real}")
    except Exception:
        os.close(fd)
        raise
    return fd


def _validate_wake_stat(st: os.stat_result) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError("Refusing non-regular wake file (possible FIFO/symlink/device)")
    if st.st_nlink != 1:
        raise PermissionError(f"Refusing wake file with st_nlink={st.st_nlink} != 1 (possible hardlink)")
    if st.st_uid != os.geteuid():
        raise PermissionError(f"Refusing wake file owned by uid={st.st_uid} != euid={os.geteuid()}")
    if st.st_size > 1:
        raise PermissionError(f"Refusing unexpected wake file size={st.st_size} > 1")


def signal_wake(bus_dir: str | Path) -> bool:
    """Best-effort, non-blocking, hardened 1-byte pwrite to `<bus_dir>/wake`.

    Must be called strictly AFTER SQLite COMMIT and outside any DB transaction context.
    Never raises to callers.
    """
    bus_path = Path(bus_dir)
    dir_fd: int | None = None
    fd: int | None = None
    try:
        dir_fd = _open_trusted_dir_fd(bus_path)
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(WAKE_FILENAME, flags, 0o600, dir_fd=dir_fd)
        st = os.fstat(fd)
        _validate_wake_stat(st)
        os.pwrite(fd, b"1", 0)
        return True
    except (OSError, PermissionError) as exc:
        logger.warning("signal_wake(%s) skipped/failed: %s", bus_path, exc)
        return False
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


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


class WakeWatcher:
    """Unified event waiter supporting macOS kqueue + level-triggered self-pipe + poll fallback.

    Both kqueue and poll fallback modes wake reliably within ~50ms on SIGTERM/SIGINT
    via kernel signal delivery (KQ_FILTER_SIGNAL or signal.set_wakeup_fd).
    """

    def __init__(
        self,
        bus_dir: str | Path,
        *,
        mode: str = "auto",
        register_signals: bool = False,
        run_self_test: bool = True,
    ) -> None:
        self.bus_dir = Path(os.path.realpath(str(bus_dir)))
        self.requested_mode = (mode or "auto").strip().lower()
        self.effective_mode: str = "poll"
        self.degraded_reason: str | None = None

        self._lock = threading.Lock()
        self._closed = False
        self._signal_flag = False
        self._last_signal: int | None = None

        self._pipe_r, self._pipe_w = _make_nonblocking_pipe()
        self._kq: Any = None
        self._dir_fd: int | None = None
        self._wake_fd: int | None = None
        self._wake_identity: tuple[int, int] | None = None

        self._signals_registered = False
        self._prev_sigint: Any = None
        self._prev_sigterm: Any = None
        self._prev_wakeup_fd: int | None = None

        if self.requested_mode in ("auto", "kqueue"):
            if hasattr(select, "kqueue"):
                try:
                    self._init_kqueue(run_self_test=run_self_test)
                    self.effective_mode = "kqueue"
                except Exception as exc:
                    self.degraded_reason = f"kqueue_init_failed: {exc}"
                    logger.warning("Falling back to poll wake mode (%s)", self.degraded_reason)
                    self._teardown_kqueue()
                    self.effective_mode = "poll"
            else:
                self.degraded_reason = "kqueue_unsupported_platform"
                self.effective_mode = "poll"

        if register_signals and threading.current_thread() is threading.main_thread():
            self._register_signal_handlers()

    def _ensure_and_open_wake_fd(self) -> tuple[int, tuple[int, int]]:
        assert self._dir_fd is not None
        # Ensure wake file exists and passes security checks first.
        create_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        init_fd = os.open(WAKE_FILENAME, create_flags, 0o600, dir_fd=self._dir_fd)
        try:
            st = os.fstat(init_fd)
            _validate_wake_stat(st)
        finally:
            os.close(init_fd)

        open_flags = (
            getattr(os, "O_EVTONLY", os.O_RDONLY)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        wake_fd = os.open(WAKE_FILENAME, open_flags, dir_fd=self._dir_fd)
        try:
            st = os.fstat(wake_fd)
            _validate_wake_stat(st)
            return wake_fd, (st.st_dev, st.st_ino)
        except Exception:
            os.close(wake_fd)
            raise

    def _register_vnode_kevent(self, wake_fd: int) -> None:
        assert self._kq is not None
        fflags = (
            select.KQ_NOTE_WRITE
            | select.KQ_NOTE_ATTRIB
            | select.KQ_NOTE_EXTEND
            | select.KQ_NOTE_DELETE
            | select.KQ_NOTE_RENAME
            | getattr(select, "KQ_NOTE_LINK", 0)
            | getattr(select, "KQ_NOTE_REVOKE", 0)
        )
        ev = select.kevent(
            wake_fd,
            filter=select.KQ_FILTER_VNODE,
            flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
            fflags=fflags,
        )
        self._kq.control([ev], 0, 0)

    def _init_kqueue(self, *, run_self_test: bool) -> None:
        self._dir_fd = _open_trusted_dir_fd(self.bus_dir)
        self._kq = select.kqueue()
        try:
            os.set_inheritable(self._kq.fileno(), False)
        except OSError:
            pass

        # Level-triggered EVFILT_READ on self-pipe (NO KQ_EV_CLEAR) prevents pipe-full lost wakeups.
        pipe_ev = select.kevent(
            self._pipe_r,
            filter=select.KQ_FILTER_READ,
            flags=select.KQ_EV_ADD,
        )
        self._kq.control([pipe_ev], 0, 0)

        self._wake_fd, self._wake_identity = self._ensure_and_open_wake_fd()
        self._register_vnode_kevent(self._wake_fd)

        if run_self_test:
            # Drain any stale events, then verify self-pwrite triggers EVFILT_VNODE within 200ms.
            self._kq.control([], 8, 0)
            if not signal_wake(self.bus_dir):
                raise RuntimeError("self-test signal_wake failed")
            events = self._kq.control([], 8, SELF_TEST_TIMEOUT_SECONDS)
            got_vnode = any(
                ev.filter == select.KQ_FILTER_VNODE and ev.ident == self._wake_fd
                for ev in events
            )
            if not got_vnode:
                raise RuntimeError("kqueue vnode self-test timed out (200ms)")

    def _teardown_kqueue(self) -> None:
        if self._wake_fd is not None:
            try:
                os.close(self._wake_fd)
            except OSError:
                pass
            self._wake_fd = None
        self._wake_identity = None
        if self._kq is not None:
            try:
                self._kq.close()
            except OSError:
                pass
            self._kq = None
        if self._dir_fd is not None:
            try:
                os.close(self._dir_fd)
            except OSError:
                pass
            self._dir_fd = None

    def _rearm_vnode_if_needed(self, *, force: bool = False) -> None:
        if self.effective_mode != "kqueue" or self._kq is None or self._dir_fd is None:
            return
        need_rearm = force or self._wake_fd is None or self._wake_identity is None
        if not need_rearm:
            try:
                st = os.lstat(WAKE_FILENAME, dir_fd=self._dir_fd)
                if (st.st_dev, st.st_ino) != self._wake_identity or not stat.S_ISREG(st.st_mode):
                    need_rearm = True
            except OSError:
                need_rearm = True

        if not need_rearm:
            return

        old_fd = self._wake_fd
        self._wake_fd = None
        self._wake_identity = None
        if old_fd is not None:
            try:
                os.close(old_fd)
            except OSError:
                pass
        try:
            self._wake_fd, self._wake_identity = self._ensure_and_open_wake_fd()
            self._register_vnode_kevent(self._wake_fd)
            logger.info("Re-armed kqueue vnode watcher on %s", self.bus_dir / WAKE_FILENAME)
        except Exception as exc:
            self.degraded_reason = f"kqueue_rearm_failed: {exc}"
            logger.warning("Re-arm failed; degrading wake watcher to poll (%s)", self.degraded_reason)
            self._teardown_kqueue()
            self.effective_mode = "poll"
            # Note: signal.set_wakeup_fd(self._pipe_w) was already registered once in
            # _register_signal_handlers() and self._pipe_w stays open until close().
            # Do NOT call set_wakeup_fd again here or _prev_wakeup_fd would be overwritten.

    def _register_signal_handlers(self) -> None:
        """Install lock-free signal handlers that wake both kqueue and poll modes within ~50ms."""
        def _handler(signum: int, _frame: Any) -> None:
            # Strict signal-safety: plain attribute assignments only; no locks, Event, or logging.
            self._signal_flag = True
            self._last_signal = signum

        self._prev_sigint = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, _handler)
        if hasattr(signal, "SIGTERM"):
            self._prev_sigterm = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGTERM, _handler)

        # set_wakeup_fd writes the signal byte directly into self._pipe_w on arrival,
        # waking BOTH kqueue (EVFILT_READ on pipe_r) AND poll (select on pipe_r) immediately.
        self._prev_wakeup_fd = signal.set_wakeup_fd(self._pipe_w, warn_on_full_buffer=False)

        if self.effective_mode == "kqueue" and self._kq is not None and hasattr(select, "KQ_FILTER_SIGNAL"):
            sig_events = [
                select.kevent(signal.SIGINT, filter=select.KQ_FILTER_SIGNAL, flags=select.KQ_EV_ADD)
            ]
            if hasattr(signal, "SIGTERM"):
                sig_events.append(
                    select.kevent(signal.SIGTERM, filter=select.KQ_FILTER_SIGNAL, flags=select.KQ_EV_ADD)
                )
            try:
                self._kq.control(sig_events, 0, 0)
            except OSError:
                pass

        self._signals_registered = True

    @property
    def signal_received(self) -> bool:
        return self._signal_flag

    @property
    def last_signal(self) -> int | None:
        return self._last_signal

    def mark_signal_received(self, signum: int | None = None) -> None:
        """Mark external shutdown signal received (used by Worker's sole signal coordinator thread)."""
        self._signal_flag = True
        if signum is not None:
            self._last_signal = int(signum)
        self.notify_internal()

    def _drain_pipe(self) -> bool:
        drained = False
        while True:
            try:
                chunk = os.read(self._pipe_r, 4096)
                if not chunk:
                    break
                drained = True
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                    break
                break
        return drained

    def drain(self) -> None:
        """Non-blocking drain of pending internal and vnode events before querying DB."""
        if self._closed:
            return
        self._drain_pipe()
        if self.effective_mode == "kqueue" and self._kq is not None:
            try:
                events = self._kq.control([], 16, 0)
            except OSError:
                events = []
            rearm_needed = False
            for ev in events:
                if ev.filter == select.KQ_FILTER_VNODE:
                    if ev.fflags & (
                        select.KQ_NOTE_DELETE
                        | select.KQ_NOTE_RENAME
                        | getattr(select, "KQ_NOTE_REVOKE", 0)
                    ):
                        rearm_needed = True
            self._rearm_vnode_if_needed(force=rearm_needed)

    def notify_internal(self) -> None:
        """Thread-safe internal wakeup via self-pipe (never blocks, safe after close)."""
        with self._lock:
            if self._closed:
                return
            w_fd = self._pipe_w
            try:
                os.write(w_fd, b"1")
            except BlockingIOError:
                # Pipe already has unread bytes; waiter is guaranteed to wake.
                pass
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                    logger.debug("notify_internal write error: %s", exc)

    def wait(self, timeout: float) -> bool:
        """Block up to `timeout` seconds until external wake, internal notify, or signal.

        Returns True if woken by an event/signal, False on timeout.
        """
        if self._closed or self._signal_flag:
            return True
        safe_timeout = max(0.0, float(timeout))

        if self.effective_mode == "kqueue" and self._kq is not None:
            try:
                events = self._kq.control([], 16, safe_timeout)
            except InterruptedError:
                self._drain_pipe()
                return True
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    self._drain_pipe()
                    return True
                logger.warning("kqueue wait error (%s); degrading to poll", exc)
                self.degraded_reason = f"kqueue_wait_error: {exc}"
                self._teardown_kqueue()
                self.effective_mode = "poll"
                return True

            if not events:
                # Periodic inode sanity check even on quiet timeout.
                self._rearm_vnode_if_needed(force=False)
                return self._signal_flag

            rearm_needed = False
            for ev in events:
                if ev.filter == select.KQ_FILTER_READ and ev.ident == self._pipe_r:
                    self._drain_pipe()
                elif ev.filter == select.KQ_FILTER_VNODE:
                    if ev.fflags & (
                        select.KQ_NOTE_DELETE
                        | select.KQ_NOTE_RENAME
                        | getattr(select, "KQ_NOTE_REVOKE", 0)
                    ):
                        rearm_needed = True
                elif hasattr(select, "KQ_FILTER_SIGNAL") and ev.filter == select.KQ_FILTER_SIGNAL:
                    self._signal_flag = True
                    self._last_signal = int(ev.ident)

            self._rearm_vnode_if_needed(force=rearm_needed)
            return True

        # Poll / degraded fallback mode: select() on self-pipe (woken immediately by set_wakeup_fd or notify_internal).
        try:
            rlist, _, _ = select.select([self._pipe_r], [], [], safe_timeout)
        except InterruptedError:
            self._drain_pipe()
            return True
        except OSError as exc:
            if exc.errno == errno.EINTR:
                self._drain_pipe()
                return True
            return True
        if rlist:
            self._drain_pipe()
            return True
        return self._signal_flag

    def close(self) -> None:
        """Close all OS descriptors AFTER all worker threads have joined."""
        if self._signals_registered and threading.current_thread() is threading.main_thread():
            try:
                if self._prev_wakeup_fd is not None:
                    signal.set_wakeup_fd(self._prev_wakeup_fd)
                else:
                    signal.set_wakeup_fd(-1)
            except Exception:
                pass
            try:
                if self._prev_sigint is not None:
                    signal.signal(signal.SIGINT, self._prev_sigint)
                if hasattr(signal, "SIGTERM") and self._prev_sigterm is not None:
                    signal.signal(signal.SIGTERM, self._prev_sigterm)
            except Exception:
                pass
            self._signals_registered = False

        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._teardown_kqueue()
            for fd in (self._pipe_r, self._pipe_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
