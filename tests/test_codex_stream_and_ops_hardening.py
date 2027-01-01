"""Unit tests for P0 (Codex implicit turn), P1 (quota refresh), P2 (gcmcp allowlist), and P3 (WAL checkpoint & orphan logs)."""

from __future__ import annotations

from concurrent.futures import Future
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import time
from typing import Any

import pytest

from gcmcp import config, db, isolation, quota, routing, worker as worker_mod
from gcmcp.runners import RunnerRegistry
from gcmcp.runners.base import (
    BuiltCommand,
    FailureClassification,
    ParsedRunResult,
    ResolvedExecutionPolicy,
    RunnerCapabilities,
    RunnerPreparationPlan,
    SandboxWriteSpec,
    StreamUpdate,
    TaskSpec,
)
from gcmcp.runners.codex import CodexRunner, CodexStreamParser
from gcmcp.runners.shell import ShellRunner, verify_readonly_shell_command

VALID_UUID = "11111111-2222-3333-4444-555555555555"


# ---------------------------------------------------------------------------
# P0: CodexStreamParser implicit turn compatibility & fail-closed boundaries
# ---------------------------------------------------------------------------


def test_codex_stream_parser_omitted_turn_started() -> None:
    """thread.started -> item.completed -> turn.completed succeeds via implicit turn."""
    parser = CodexStreamParser()
    u1 = parser.feed_line(
        json.dumps({"type": "thread.started", "thread_id": VALID_UUID}) + "\n",
        stream="stdout",
    )
    assert u1.session_id == VALID_UUID

    u2 = parser.feed_line(
        json.dumps(
            {
                "type": "item.completed",
                "item": {"type": "agent_message", "phase": "final_answer", "text": "implicit ok"},
            }
        )
        + "\n",
        stream="stdout",
    )
    assert "implicit ok" in u2.log_text

    parser.feed_line(
        json.dumps(
            {
                "type": "turn.completed",
                "usage": {"input_tokens": 10, "output_tokens": 5, "cached_input_tokens": 2},
            }
        )
        + "\n",
        stream="stdout",
    )
    res = parser.finalize(exit_code=0, aux_files={})
    assert res.protocol_valid is True
    assert res.terminal_state == "completed"
    assert res.session_id == VALID_UUID
    assert res.summary == "implicit ok"
    assert res.token_usage == {
        "input_tokens": 10,
        "output_tokens": 5,
        "cache_read_tokens": 2,
        "total_tokens": 15,
    }


def test_codex_stream_parser_late_turn_started_idempotent() -> None:
    """thread.started -> item.started -> turn.started -> item.completed -> turn.completed succeeds."""
    parser = CodexStreamParser()
    parser.feed_line(json.dumps({"type": "thread.started", "thread_id": VALID_UUID}) + "\n", stream="stdout")
    parser.feed_line(
        json.dumps({"type": "item.started", "item": {"type": "reasoning"}}) + "\n",
        stream="stdout",
    )
    upd_turn = parser.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    assert "[turn.started]" in upd_turn.log_text

    parser.feed_line(
        json.dumps(
            {
                "type": "item.completed",
                "item": {"type": "agent_message", "phase": "final_answer", "text": "late turn ok"},
            }
        )
        + "\n",
        stream="stdout",
    )
    parser.feed_line(json.dumps({"type": "turn.completed"}) + "\n", stream="stdout")

    res = parser.finalize(exit_code=0, aux_files={})
    assert res.protocol_valid is True
    assert res.terminal_state == "completed"
    assert res.summary == "late turn ok"


def test_codex_stream_parser_duplicate_turn_started_still_protocol_error() -> None:
    """Duplicate turn.started (both normal and after late turn.started) stays fail-closed."""
    # Case 1: THREAD_STARTED -> turn.started -> turn.started
    p1 = CodexStreamParser()
    p1.feed_line(json.dumps({"type": "thread.started", "thread_id": VALID_UUID}) + "\n", stream="stdout")
    p1.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p1.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p1.feed_line(json.dumps({"type": "turn.completed"}) + "\n", stream="stdout")
    r1 = p1.finalize(exit_code=0, aux_files={})
    assert r1.protocol_valid is False
    assert r1.error_code == "protocol_error"

    # Case 2: THREAD_STARTED -> item.started -> turn.started -> turn.started
    p2 = CodexStreamParser()
    p2.feed_line(json.dumps({"type": "thread.started", "thread_id": VALID_UUID}) + "\n", stream="stdout")
    p2.feed_line(json.dumps({"type": "item.started", "item": {"type": "reasoning"}}) + "\n", stream="stdout")
    p2.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p2.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p2.feed_line(json.dumps({"type": "turn.completed"}) + "\n", stream="stdout")
    r2 = p2.finalize(exit_code=0, aux_files={})
    assert r2.protocol_valid is False
    assert r2.error_code == "protocol_error"


def test_codex_stream_parser_init_item_completed_still_protocol_error() -> None:
    """INIT -> item.completed (without thread.started) remains fail-closed PROTOCOL_ERROR."""
    parser = CodexStreamParser()
    parser.feed_line(
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "oops"}}) + "\n",
        stream="stdout",
    )
    parser.feed_line(json.dumps({"type": "turn.completed"}) + "\n", stream="stdout")
    res = parser.finalize(exit_code=0, aux_files={})
    assert res.protocol_valid is False
    assert res.error_code == "protocol_error"


def test_codex_stream_parser_implicit_turn_marks_side_effects_started() -> None:
    """Implicit turn via reasoning item marks side_effects_started=True so transient failure is not retried."""
    parser = CodexStreamParser()
    parser.feed_line(json.dumps({"type": "thread.started", "thread_id": VALID_UUID}) + "\n", stream="stdout")
    parser.feed_line(
        json.dumps({"type": "item.started", "item": {"type": "reasoning"}}) + "\n",
        stream="stdout",
    )
    parser.feed_line(
        json.dumps({"type": "turn.failed", "error": {"message": "connection reset by peer"}}) + "\n",
        stream="stdout",
    )
    res = parser.finalize(exit_code=1, aux_files={})
    assert res.side_effects_started is True
    classification = CodexRunner().classify_failure(exit_code=1, parsed=res, stderr_tail="")
    assert classification.retryable_startup is False


def test_codex_telemetry_sessions_roots_excludes_bucket(tmp_path: Path) -> None:
    """CodexRunner.telemetry_sessions_roots() must only inspect trusted codex_source_dir."""
    src_dir = tmp_path / "codex_src"
    (src_dir / "sessions").mkdir(parents=True)
    bucket_root = tmp_path / "codex_bucket_root"
    (bucket_root / "restricted" / "abc" / "sessions").mkdir(parents=True)

    runner = CodexRunner(codex_home_root=bucket_root, codex_source_dir=src_dir)
    roots = runner.telemetry_sessions_roots()
    resolved_bucket = Path(os.path.realpath(str(bucket_root)))
    assert roots == [Path(os.path.realpath(str(src_dir / "sessions")))]
    assert all(resolved_bucket not in r.parents and r != resolved_bucket for r in roots)


# ---------------------------------------------------------------------------
# P1: Post-task unified quota snapshot invalidation in GCmcpWorker.execute_task
# ---------------------------------------------------------------------------


class _FakeCodexParser:
    def __init__(self, *, protocol_valid: bool = True, terminal_state: str = "completed") -> None:
        self._protocol_valid = protocol_valid
        self._terminal_state = terminal_state
        self._lines: list[str] = []

    def feed_line(self, line: str, *, stream: str = "stdout") -> StreamUpdate:
        self._lines.append(line)
        return StreamUpdate(log_text=line, is_progress=True)

    def finalize(
        self,
        *,
        exit_code: int | None,
        aux_files: dict[str, Path] | None = None,
        prefer_error: bool = False,
    ) -> ParsedRunResult:
        del exit_code, aux_files, prefer_error
        return ParsedRunResult(
            summary="".join(self._lines).strip() or "done",
            terminal_state=self._terminal_state,  # type: ignore[arg-type]
            protocol_valid=self._protocol_valid,
            error_code="protocol_error" if not self._protocol_valid else None,
        )


class _FakeCodexRunner:
    def __init__(
        self,
        *,
        exit_code: int = 0,
        protocol_valid: bool = True,
        terminal_state: str = "completed",
        failure_class: str = "ok",
        invalidate_capabilities: bool = False,
    ) -> None:
        self.name = "codex"
        self.pool_type = "agent"
        self._exit_code = exit_code
        self._protocol_valid = protocol_valid
        self._terminal_state = terminal_state
        self._failure_class = failure_class
        self._invalidate_capabilities = invalidate_capabilities

    def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
        del timeout
        return RunnerCapabilities(name=self.name, available=True)

    def sensitive_paths(self, env: Any) -> tuple[Path, ...]:
        del env
        return ()

    def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
        del task, policy

    def plan_preparation(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        env: dict[str, str],
    ) -> RunnerPreparationPlan:
        del task, policy, task_tmp_dir
        return RunnerPreparationPlan(child_env=dict(env), sandbox_write_spec=SandboxWriteSpec())

    def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
        del plan

    def build_command(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        plan: RunnerPreparationPlan,
    ) -> BuiltCommand:
        del task, policy, task_tmp_dir, plan
        return BuiltCommand(argv=[sys.executable, "-c", f"import sys; print('ok'); sys.exit({self._exit_code})"])

    def create_stream_parser(self) -> _FakeCodexParser:
        return _FakeCodexParser(protocol_valid=self._protocol_valid, terminal_state=self._terminal_state)

    def classify_failure(
        self,
        *,
        exit_code: int | None,
        parsed: ParsedRunResult,
        stderr_tail: str,
    ) -> FailureClassification:
        del exit_code, parsed, stderr_tail
        return FailureClassification(
            failure_class=self._failure_class,
            invalidate_capabilities=self._invalidate_capabilities,
        )


def _make_worker_for_p1(tmp_path: Path, name: str, runner: _FakeCodexRunner) -> tuple[Path, Path, worker_mod.GCmcpWorker, list[Any]]:
    bus = tmp_path / f"bus_{name}"
    proj = tmp_path / f"proj_{name}"
    proj.mkdir(parents=True, exist_ok=True)
    (proj / ".git").mkdir(exist_ok=True)
    db.init_db(bus)

    reg = RunnerRegistry()
    reg.register(runner)
    wcfg = config.WorkerConfig(bus_dir=bus, enable_notifications=False)
    iso_cfg = isolation.IsolationConfig(
        default_policy="host",
        allow_host_policy=True,
        allowed_project_roots=(str(proj),),
        host_allowed_roots=(str(proj),),
    )
    w = worker_mod.GCmcpWorker(wcfg, isolation_config=iso_cfg, registry=reg, startup_retry_max=0)
    calls: list[Any] = []
    orig = w.invalidate_capabilities

    def _spy(providers: list[str] | set[str] | None = None, *, force: bool = False) -> None:
        calls.append(list(providers) if providers is not None else None)
        orig(providers=providers, force=force)

    w.invalidate_capabilities = _spy  # type: ignore[method-assign]
    return bus, proj, w, calls


def test_p1_explicit_codex_launched_triggers_invalidate_capabilities(tmp_path: Path) -> None:
    """Explicit non-auto-routed codex tasks (ok, protocol_error, runtime_error) trigger provider refresh."""
    for case_name, runner_kwargs, expected_fc in (
        ("ok", {"exit_code": 0, "protocol_valid": True, "terminal_state": "completed", "failure_class": "ok"}, "ok"),
        ("proto_err", {"exit_code": 0, "protocol_valid": False, "terminal_state": "failed", "failure_class": "protocol_error"}, "protocol_error"),
        ("runtime_err", {"exit_code": 1, "protocol_valid": True, "terminal_state": "failed", "failure_class": "runtime_error"}, "runtime_error"),
    ):
        bus, proj, w, calls = _make_worker_for_p1(tmp_path, case_name, _FakeCodexRunner(**runner_kwargs))
        t, _ = db.enqueue_task(
            runner="codex",
            prompt=case_name,
            cwd=str(proj),
            mode="full",
            write_policy="host",
            bus_dir=bus,
        )
        claimed = db.claim_next_task(bus_dir=bus)
        assert claimed is not None and claimed["id"] == t["id"]
        w.execute_task(claimed)
        final = db.get_task(t["id"], bus_dir=bus)
        assert final is not None and final["failure_class"] == expected_fc
        assert calls == [["codex"]], f"case={case_name} expected [['codex']], got {calls!r}"


def test_p1_unlaunched_tasks_do_not_trigger_invalidate_capabilities(tmp_path: Path) -> None:
    """prestart_gate_blocked and cancelled-before-launch must not falsely trigger quota refresh."""
    # Case A: cancelled before launch
    bus_c, proj_c, w_c, calls_c = _make_worker_for_p1(tmp_path, "pre_cancel", _FakeCodexRunner())
    t_c, _ = db.enqueue_task(
        runner="codex",
        prompt="cancel before launch",
        cwd=str(proj_c),
        mode="full",
        write_policy="host",
        bus_dir=bus_c,
    )
    claimed_c = db.claim_next_task(bus_dir=bus_c)
    assert claimed_c is not None
    db.cancel_task(t_c["id"], bus_dir=bus_c)
    w_c.execute_task(claimed_c)
    final_c = db.get_task(t_c["id"], bus_dir=bus_c)
    assert final_c is not None and final_c["status"] == "cancelled"
    assert calls_c == []

    # Case B: auto-routed task blocked at prestart hard gate (no active reservation)
    bus_b, proj_b, w_b, calls_b = _make_worker_for_p1(tmp_path, "pre_blocked", _FakeCodexRunner())
    t_b, _ = db.enqueue_task(
        runner="codex",
        prompt="blocked at gate",
        cwd=str(proj_b),
        mode="full",
        write_policy="host",
        bus_dir=bus_b,
    )
    claimed_b = db.claim_next_task(bus_dir=bus_b)
    assert claimed_b is not None
    claimed_b["routing_decision"] = {
        "profile": "code_review",
        "bucket_key": ["codex", "default", "codex"],
    }
    w_b.execute_task(claimed_b)
    final_b = db.get_task(t_b["id"], bus_dir=bus_b)
    assert final_b is not None and final_b["failure_class"] == "prestart_gate_blocked"
    assert calls_b == []


def test_p1_quota_exhausted_invalidates_once_post_commit_scoped(tmp_path: Path) -> None:
    """quota_exhausted/auth_error calls invalidate_capabilities once, scoped to [task.runner], after DB commit."""
    for fc in ("quota_exhausted", "auth_error"):
        runner = _FakeCodexRunner(
            exit_code=1,
            protocol_valid=True,
            terminal_state="failed",
            failure_class=fc,
            invalidate_capabilities=True,
        )
        bus, proj, w, _ = _make_worker_for_p1(tmp_path, f"post_commit_{fc}", runner)
        t, _ = db.enqueue_task(
            runner="codex",
            prompt=fc,
            cwd=str(proj),
            mode="full",
            write_policy="host",
            bus_dir=bus,
        )
        observed_calls: list[tuple[Any, str | None]] = []
        orig = w.invalidate_capabilities

        def _post_commit_spy(
            providers: list[str] | set[str] | None = None,
            *,
            force: bool = False,
            _tid: str = t["id"],
            _bus: Path = bus,
            _orig: Any = orig,
        ) -> None:
            snap = db.get_task(_tid, bus_dir=_bus)
            observed_calls.append((list(providers) if providers is not None else None, snap["status"] if snap else None))
            _orig(providers=providers, force=force)

        w.invalidate_capabilities = _post_commit_spy  # type: ignore[method-assign]
        claimed = db.claim_next_task(bus_dir=bus)
        assert claimed is not None
        w.execute_task(claimed)
        assert observed_calls == [(["codex"], "failed")], f"fc={fc} got {observed_calls!r}"


# ---------------------------------------------------------------------------
# P2: Bare `gcmcp` and `~/.local/bin/gcmcp` symlink read-only allowlist
# ---------------------------------------------------------------------------


def test_p2_bare_gcmcp_and_local_bin_symlink_allowlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bus = tmp_path / "bus"
    runtime_root = tmp_path / "runtime"
    trusted_bin = bus / "bin" / "gcmcp"
    trusted_bin.parent.mkdir(parents=True)
    trusted_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    trusted_bin.chmod(0o755)

    local_bin_link = tmp_path / "home" / ".local" / "bin" / "gcmcp"
    local_bin_link.parent.mkdir(parents=True)
    local_bin_link.symlink_to(trusted_bin)

    fake_tmp_bin = tmp_path / "fake_tmp" / "gcmcp"
    fake_tmp_bin.parent.mkdir(parents=True)
    fake_tmp_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_tmp_bin.chmod(0o755)

    monkeypatch.setattr(config, "get_bus_dir", lambda _b=None: bus)
    monkeypatch.setattr(config, "get_runtime_root", lambda: runtime_root)
    monkeypatch.setattr(shutil, "which", lambda name, *_a, **_kw: str(local_bin_link) if name == "gcmcp" else None)

    assert verify_readonly_shell_command("gcmcp doctor --json") == (True, None)
    assert verify_readonly_shell_command("gcmcp status --limit 10") == (True, None)
    assert verify_readonly_shell_command(f"{local_bin_link} status --limit 5") == (True, None)

    sr = ShellRunner()
    ro_policy = ResolvedExecutionPolicy(
        mode="read_only",
        approval_mode="default",
        effective_write_policy="readonly",
        mutex_exempt=True,
        project_root=tmp_path,
        cwd=tmp_path,
    )
    canonical_trusted = os.path.realpath(str(trusted_bin))
    for cmd_str, expected_tail in (
        ("gcmcp doctor --json", ["doctor", "--json"]),
        ("gcmcp status --limit 10", ["status", "--limit", "10"]),
        (f"{local_bin_link} status", ["status"]),
    ):
        spec = TaskSpec(
            task_id="task_1700000000_a1b2c3d4",
            runner="shell",
            prompt=cmd_str,
            cwd=str(tmp_path),
            project_root=str(tmp_path),
        )
        built = sr.build_command(spec, ro_policy, tmp_path, RunnerPreparationPlan())
        assert built.argv == [canonical_trusted, *expected_tail]

    # Reject relative path, fake /tmp/gcmcp, and escaping anchor symlink
    assert verify_readonly_shell_command("./gcmcp doctor --json")[0] is False
    assert verify_readonly_shell_command(f"{fake_tmp_bin} status")[0] is False

    trusted_bin.unlink()
    trusted_bin.symlink_to(fake_tmp_bin)
    assert verify_readonly_shell_command("gcmcp doctor --json")[0] is False
    assert verify_readonly_shell_command(f"{local_bin_link} status")[0] is False


# ---------------------------------------------------------------------------
# P3: SQLite idle WAL checkpoint & orphan task log cleanup
# ---------------------------------------------------------------------------


def test_p3_checkpoint_wal_with_keepalive_and_readonly_list(tmp_path: Path) -> None:
    """checkpoint_wal truncates bus.db-wal even with wal_keepalive_conn open, preserving readonly reads."""
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    db.init_db(bus)

    keepalive = db.open_wal_keepalive_conn(bus)
    try:
        for i in range(15):
            db.enqueue_task(
                runner="shell",
                prompt=f"echo {'x' * 512}_{i}",
                cwd=str(proj),
                mode="read_only",
                bus_dir=bus,
            )
        wal_path = bus / "bus.db-wal"
        assert wal_path.is_file()
        assert wal_path.stat().st_size > 0

        res = db.checkpoint_wal(bus_dir=bus, mode="TRUNCATE")
        assert res["busy"] == 0
        assert wal_path.is_file()
        assert wal_path.stat().st_size == 0

        listed = db.list_tasks(limit=20, bus_dir=bus, read_only_conn=True)
        assert len(listed) == 15
    finally:
        keepalive.close()


def test_p3_checkpoint_wal_degrades_when_reader_busy(tmp_path: Path) -> None:
    """If another connection holds an active read TX, TRUNCATE degrades gracefully without raising."""
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    db.init_db(bus)

    reader = sqlite3.connect(str(bus / "bus.db"), isolation_level=None)
    try:
        reader.execute("BEGIN;")
        reader.execute("SELECT COUNT(*) FROM tasks;").fetchone()
        db.enqueue_task(runner="shell", prompt="echo hi", cwd=str(proj), mode="read_only", bus_dir=bus)

        res = db.checkpoint_wal(bus_dir=bus, mode="TRUNCATE", busy_timeout_ms=100)
        assert set(res.keys()) == {"busy", "log", "checkpointed"}
    finally:
        reader.execute("ROLLBACK;")
        reader.close()


def test_p3_prune_tasks_cleans_expired_orphan_logs_safely(tmp_path: Path) -> None:
    """prune_tasks counts/removes expired orphan task_*.log without touching in-table logs, fresh orphans, or symlinks."""
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    db.init_db(bus)

    # Create 1 active/in-table task with an old log file (protected by keep_min=1)
    t_live, _ = db.enqueue_task(runner="shell", prompt="echo live", cwd=str(proj), mode="read_only", bus_dir=bus)
    logs_dir = db.get_logs_dir(bus)
    live_log = logs_dir / f"{t_live['id']}.log"
    live_log.write_text("live task log\n", encoding="utf-8")

    old_epoch = time.time() - 15 * 86400
    os.utime(live_log, (old_epoch, old_epoch))

    # Expired orphan log (not in tasks)
    expired_orphan = logs_dir / "task_1700000000_deadbeef.log"
    expired_orphan.write_text("orphan payload\n", encoding="utf-8")
    os.utime(expired_orphan, (old_epoch, old_epoch))

    # Fresh orphan log (mtime recent -> must survive)
    fresh_orphan = logs_dir / "task_1700000001_beefcafe.log"
    fresh_orphan.write_text("fresh orphan\n", encoding="utf-8")

    # Symlink matching task_*.log (must NEVER be unlinked)
    outside = tmp_path / "outside.log"
    outside.write_text("do not delete\n", encoding="utf-8")
    sym_orphan = logs_dir / "task_1700000002_cafebabe.log"
    sym_orphan.symlink_to(outside)

    # Non-task log file (must survive)
    service_log = logs_dir / "worker.log"
    service_log.write_text("worker service log\n", encoding="utf-8")
    os.utime(service_log, (old_epoch, old_epoch))

    dry = db.prune_tasks(keep_days=7, keep_min=1, max_tasks=100, dry_run=True, bus_dir=bus)
    assert dry["deleted_tasks"] == 0
    assert dry["deleted_orphan_logs"] == 1
    assert dry["deleted_logs"] == 1
    assert dry["freed_bytes"] == expired_orphan.stat().st_size
    assert expired_orphan.exists()

    real = db.prune_tasks(keep_days=7, keep_min=1, max_tasks=100, dry_run=False, bus_dir=bus)
    assert real["deleted_tasks"] == 0
    assert real["deleted_orphan_logs"] == 1
    assert real["deleted_logs"] == 1
    assert not expired_orphan.exists()
    assert live_log.exists()
    assert fresh_orphan.exists()
    assert sym_orphan.is_symlink() and outside.exists()
    assert service_log.exists()


def test_p3_checkpoint_wal_rejects_empty_and_non_string_mode(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    with pytest.raises(ValueError):
        db.checkpoint_wal(bus_dir=bus, mode="")
    with pytest.raises(ValueError):
        db.checkpoint_wal(bus_dir=bus, mode=None)  # type: ignore[arg-type]


def test_p3_prune_tasks_keep_days_zero_preserves_orphan_logs(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    logs_dir = db.get_logs_dir(bus)
    old_orphan = logs_dir / "task_1700000099_abcd1234.log"
    old_orphan.write_text("keep when keep_days=0\n", encoding="utf-8")
    old_epoch = time.time() - 30 * 86400
    os.utime(old_orphan, (old_epoch, old_epoch))

    res = db.prune_tasks(keep_days=0, keep_min=1, max_tasks=100, dry_run=False, bus_dir=bus)
    assert res["deleted_orphan_logs"] == 0
    assert old_orphan.exists()
