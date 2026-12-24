"""Tests for GCmcp WakeWatcher (kqueue, level-triggered self-pipe, SIGTERM, FIFO/hardlink safety)."""

from __future__ import annotations

import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

import pytest

from gcmcp import wake


def test_kqueue_wake_end_to_end_latency(tmp_path: Path) -> None:
    watcher = wake.WakeWatcher(tmp_path, mode="auto", register_signals=False)
    try:
        if sys.platform == "darwin":
            assert watcher.effective_mode == "kqueue"
        watcher.drain()

        def _trigger() -> None:
            time.sleep(0.03)
            assert wake.signal_wake(tmp_path) is True

        t = threading.Thread(target=_trigger)
        t.start()
        t0 = time.monotonic()
        woken = watcher.wait(timeout=2.0)
        elapsed = time.monotonic() - t0
        t.join()

        assert woken is True
        # Trigger waited 30ms; wake latency after trigger should be well under 50ms (total < 0.25s).
        assert elapsed < 0.25, f"Expected fast wake, took {elapsed:.3f}s"
    finally:
        watcher.close()


def test_wake_rejects_fifo_and_hardlink(tmp_path: Path) -> None:
    # 1. FIFO must not block and must be rejected.
    fifo_dir = tmp_path / "fifo_bus"
    fifo_dir.mkdir()
    fifo_path = fifo_dir / wake.WAKE_FILENAME
    os.mkfifo(fifo_path)
    t0 = time.monotonic()
    ok_fifo = wake.signal_wake(fifo_dir)
    assert time.monotonic() - t0 < 0.5
    assert ok_fifo is False

    # 2. Hardlink (st_nlink > 1) must be rejected without modifying target file!
    hl_dir = tmp_path / "hl_bus"
    hl_dir.mkdir()
    victim = hl_dir / "bus.db"
    victim.write_bytes(b"SQLite format 3\x00")
    os.link(victim, hl_dir / wake.WAKE_FILENAME)
    ok_hl = wake.signal_wake(hl_dir)
    assert ok_hl is False
    assert victim.read_bytes() == b"SQLite format 3\x00"


@pytest.mark.skipif(sys.platform != "darwin", reason="kqueue vnode re-arm test is macOS-specific")
def test_kqueue_rearms_after_wake_file_deleted_and_replaced(tmp_path: Path) -> None:
    watcher = wake.WakeWatcher(tmp_path, mode="kqueue", register_signals=False)
    try:
        assert watcher.effective_mode == "kqueue"
        wake_file = tmp_path / wake.WAKE_FILENAME
        old_ino = wake_file.stat().st_ino

        # Rename the wake file so old_ino remains allocated while wake is missing,
        # guaranteeing the re-armed wake file gets a strictly distinct inode.
        renamed = tmp_path / "wake.old"
        wake_file.rename(renamed)
        watcher.wait(timeout=0.3)

        assert wake_file.exists()
        assert watcher.effective_mode == "kqueue"
        assert wake_file.stat().st_ino != old_ino
        # After re-arming, a fresh signal_wake MUST wake watcher immediately.
        watcher.drain()
        t = threading.Thread(target=lambda: (time.sleep(0.03), wake.signal_wake(tmp_path)))
        t.start()
        t0 = time.monotonic()
        assert watcher.wait(timeout=1.5) is True
        assert time.monotonic() - t0 < 0.3
        t.join()
    finally:
        watcher.close()


@pytest.mark.skipif(sys.platform != "darwin", reason="kqueue re-arm degradation test is macOS-specific")
def test_kqueue_rearm_failure_preserves_prev_wakeup_fd_on_close(tmp_path: Path) -> None:
    """P0-5: Degrading from kqueue to poll during _rearm_vnode_if_needed must NOT overwrite
    _prev_wakeup_fd with self._pipe_w (which would leave a closed fd registered after close())."""
    script = f"""
import os, signal, sys
from pathlib import Path
from gcmcp.wake import WakeWatcher

bus = Path({str(tmp_path)!r})
w = WakeWatcher(bus, mode="kqueue", register_signals=True)
orig_prev = w._prev_wakeup_fd
assert orig_prev != w._pipe_w

# Force _ensure_and_open_wake_fd to fail on re-arm so watcher degrades to poll.
def _boom():
    raise OSError("simulated vnode rearm failure")

w._ensure_and_open_wake_fd = _boom
w._rearm_vnode_if_needed(force=True)
assert w.effective_mode == "poll"
assert w._prev_wakeup_fd == orig_prev, f"overwritten: {{w._prev_wakeup_fd}} vs {{orig_prev}}"
w.close()
# After close(), kernel wakeup fd must be restored to orig_prev (not the closed pipe_w).
cur_fd = signal.set_wakeup_fd(-1)
assert cur_fd == orig_prev, f"leaked wakeup_fd={{cur_fd}}, expected {{orig_prev}}"
print("OK")
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert proc.stdout.strip().endswith("OK")


def test_self_pipe_concurrent_notify_and_safe_close(tmp_path: Path) -> None:
    watcher = wake.WakeWatcher(tmp_path, mode="auto", register_signals=False)
    errors: list[Exception] = []

    def _spam() -> None:
        try:
            for _ in range(500):
                watcher.notify_internal()
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_spam) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    assert watcher.wait(timeout=0.5) is True
    watcher.drain()
    watcher.close()
    # Calling notify_internal after close must be a safe no-op (no EBADF).
    watcher.notify_internal()


def test_poll_degraded_mode_sigterm_wakes_immediately(tmp_path: Path) -> None:
    """Verify poll fallback mode uses select + set_wakeup_fd so SIGTERM wakes in < 300ms (not 5s)."""
    script = f"""
import os, sys, time
from gcmcp.wake import WakeWatcher
w = WakeWatcher({str(tmp_path)!r}, mode="poll", register_signals=True)
print("READY", flush=True)
t0 = time.monotonic()
w.wait(timeout=5.0)
dt = time.monotonic() - t0
sig = w.signal_received
w.close()
print(f"DONE {{sig}} {{dt:.4f}}", flush=True)
"""
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    ready = proc.stdout.readline().strip()
    assert ready == "READY"
    time.sleep(0.05)
    proc.send_signal(signal.SIGTERM)
    out, err = proc.communicate(timeout=3.0)
    assert proc.returncode == 0, f"stderr={err}"
    line = out.strip().splitlines()[-1]
    parts = line.split()
    assert parts[0] == "DONE"
    assert parts[1] == "True"
    elapsed = float(parts[2])
    assert elapsed < 0.5, f"poll mode SIGTERM took too long: {elapsed}s"
