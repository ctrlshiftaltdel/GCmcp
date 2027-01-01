"""Regression tests for PR #1 Round-2 Codex blind-review findings (P0-1, P1-1..P1-5, P2-1..P2-4)."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import uuid

import pytest

from gcmcp import config, db, isolation, worker
from gcmcp.runners import RunnerRegistry
from gcmcp.runners.base import (
    BuiltCommand,
    FailureClassification,
    ParsedRunResult,
    PoolType,
    ResolvedExecutionPolicy,
    RunnerCapabilities,
    RunnerPreparationPlan,
    SandboxWriteSpec,
    TaskSpec,
)
from gcmcp.runners.codex import CodexRunner, CodexStreamParser
from gcmcp.runners.shell import ShellRunner, ShellStreamParser


def _make_script(path: Path, body: str) -> Path:
    path.write_text(f"#!/usr/bin/env python3\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _make_dirs(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    root = config.canonicalize_path(tmp_path)
    proj = root / "proj_alpha"
    bus_dir = root / "bus"
    codex_src = root / "dot_codex"
    codex_home_root = root / "codex_home_buckets"
    for d in (proj, bus_dir, codex_src, codex_home_root):
        d.mkdir(parents=True, exist_ok=True)
    (codex_src / "auth.json").write_text('{"token": "secret"}\n', encoding="utf-8")
    (codex_src / "config.toml").write_text('model = "gpt-6.3-astra"\n', encoding="utf-8")
    return proj, bus_dir, codex_src, codex_home_root


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS case-insensitive filesystem alias check")
def test_r2_p0_1_macos_case_alias_overlap_and_mutex_key(tmp_path: Path) -> None:
    """R2 P0-1: Case aliases (PROJ_ALPHA vs proj_alpha) MUST be detected as overlapping and share the same mutex key & bucket."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    upper_proj = proj.parent / "PROJ_ALPHA"
    if not upper_proj.exists() or not os.path.samefile(proj, upper_proj):
        pytest.skip("Current volume is case-sensitive")

    assert config.paths_overlap(proj, upper_proj) is True
    assert config.paths_overlap(codex_src, codex_src.parent / "DOT_CODEX") is True
    assert db.resolve_mutex_key(proj) == db.resolve_mutex_key(upper_proj)

    # CodexRunner rejects uppercase alias of codex_source_dir as CODEX_HOME or project_root!
    upper_src = codex_src.parent / "DOT_CODEX"
    root = config.canonicalize_path(tmp_path)
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allow_host_policy=False,
        allowed_project_roots=(str(root),),
    )
    bad_runner = CodexRunner(
        codex_bin="/usr/bin/true",
        codex_home_root=upper_src,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    t = TaskSpec(
        task_id="task_1700000000_00000201",
        runner="codex",
        prompt="hi",
        cwd=str(proj),
        project_root=str(proj),
        mode="read_only",
    )
    pol = isolation.resolve_execution_policy(t, iso_cfg)
    with pytest.raises(isolation.IsolationError, match="overlapping"):
        bad_runner.plan_preparation(t, pol, tmp_path, dict(os.environ))

    # Bucket path for lower & upper alias of the same project MUST be identical!
    good_runner = CodexRunner(
        codex_bin="/usr/bin/true",
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    t_upper = TaskSpec(
        task_id="task_1700000000_00000202",
        runner="codex",
        prompt="hi",
        cwd=str(upper_proj),
        project_root=str(upper_proj),
        mode="read_only",
    )
    pol_upper = isolation.resolve_execution_policy(t_upper, iso_cfg)
    assert good_runner._compute_bucket_path(pol) == good_runner._compute_bucket_path(pol_upper)


def test_r2_p1_1_fsm_rejects_item_before_turn_and_error_after_completed() -> None:
    """R2 P1-1: item.completed in INIT and error after turn.completed MUST both fail protocol validation."""
    sid = str(uuid.uuid4())

    # 1. item.completed in INIT injects nothing and marks protocol_valid=False
    p1 = CodexStreamParser()
    p1.feed_line(
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "phase": "final_answer", "text": "injected"}}) + "\n",
        stream="stdout",
    )
    p1.feed_line(json.dumps({"type": "thread.started", "thread_id": sid}) + "\n", stream="stdout")
    p1.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p1.feed_line(json.dumps({"type": "turn.completed"}) + "\n", stream="stdout")
    r1 = p1.finalize(exit_code=0, aux_files={})
    assert r1.protocol_valid is False
    assert r1.terminal_state == "failed"

    # 2. error event after turn.completed invalidates protocol
    p2 = CodexStreamParser()
    p2.feed_line(json.dumps({"type": "thread.started", "thread_id": sid}) + "\n", stream="stdout")
    p2.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p2.feed_line(json.dumps({"type": "turn.completed"}) + "\n", stream="stdout")
    p2.feed_line(json.dumps({"type": "error", "message": "late error"}) + "\n", stream="stdout")
    r2 = p2.finalize(exit_code=0, aux_files={})
    assert r2.protocol_valid is False
    assert r2.terminal_state == "failed"


def test_r2_p1_2_protocol_failure_does_not_persist_session_binding(tmp_path: Path) -> None:
    """R2 P1-2: A new task that emits thread.started and then violates protocol MUST NOT leave session_id or session_bindings."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    leaked_sid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    fake_codex = _make_script(
        root / "fake_codex_proto_fail.py",
        f"""
import json, sys
_ = sys.stdin.read()
print(json.dumps({{"type": "thread.started", "thread_id": {leaked_sid!r}}}), flush=True)
print(json.dumps({{"type": "turn.started"}}), flush=True)
# Truncate without turn.completed -> protocol_error!
sys.exit(0)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=0,
    )
    t, _ = db.enqueue_task(runner="codex", prompt="truncate", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "protocol_error"
    assert row["session_id"] is None
    with pytest.raises(ValueError, match="Unknown or unbound"):
        db.validate_session_binding(leaked_sid, "codex", str(proj), bus_dir=bus_dir)


def test_r2_p1_3_lone_unicode_surrogate_does_not_wedge_running(tmp_path: Path) -> None:
    """R2 P1-3: Lone UTF-16 surrogate \\ud800 in JSONL output is sanitized and commits cleanly without SQLite UnicodeEncodeError."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    fake_codex = _make_script(
        root / "fake_codex_surrogate.py",
        r"""
import sys
_ = sys.stdin.read()
sys.stdout.write('{"type":"thread.started","thread_id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"}\n')
sys.stdout.write('{"type":"turn.started"}\n')
sys.stdout.write('{"type":"item.completed","item":{"type":"agent_message","phase":"final_answer","text":"bad \\ud800 surrogate"}}\n')
sys.stdout.write('{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1}}\n')
sys.stdout.flush()
sys.exit(0)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=0,
    )
    t, _ = db.enqueue_task(runner="codex", prompt="surrogate", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "done"
    assert "surrogate" in (row["summary"] or "")
    assert w._terminal_retry_queue == []


def test_r2_p1_4_migration_rejects_null_effective_policy_and_unstarted_tasks(tmp_path: Path) -> None:
    """R2 P1-4: Migration treats tasks with NULL effective_write_policy or NULL started_at as 'unknown' (fail-closed)."""
    bus_dir = tmp_path / "legacy_bus_r2"
    bus_dir.mkdir()
    proj = str(tmp_path / "proj")
    db_file = db.get_db_path(bus_dir)

    sid_null_eff = str(uuid.uuid4())
    sid_unstarted = str(uuid.uuid4())
    sid_mixed = str(uuid.uuid4())

    conn = sqlite3.connect(str(db_file))
    conn.executescript(
        f"""
        CREATE TABLE tasks (
            id TEXT PRIMARY KEY,
            runner TEXT NOT NULL,
            prompt TEXT NOT NULL,
            cwd TEXT NOT NULL,
            project_root TEXT NOT NULL,
            mode TEXT NOT NULL DEFAULT 'workspace',
            approval_mode TEXT NOT NULL DEFAULT 'default',
            model TEXT,
            effort TEXT,
            group_id TEXT,
            parent_task_id TEXT,
            session_id TEXT,
            client_request_id TEXT,
            read_only INTEGER NOT NULL DEFAULT 0,
            read_only_downgraded INTEGER NOT NULL DEFAULT 0,
            read_only_reason TEXT,
            write_policy TEXT NOT NULL DEFAULT '',
            effective_write_policy TEXT,
            timeout_seconds INTEGER,
            status TEXT NOT NULL DEFAULT 'pending',
            cancel_requested INTEGER NOT NULL DEFAULT 0,
            worker_pid INTEGER,
            child_pgid INTEGER,
            exit_code INTEGER,
            failure_class TEXT,
            live_activity TEXT,
            summary TEXT,
            git_diff_stat TEXT,
            token_usage_json TEXT,
            denied_actions_json TEXT,
            log_path TEXT,
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT
        );
        CREATE TABLE session_bindings (
            session_id TEXT PRIMARY KEY,
            runner TEXT NOT NULL,
            project_root TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO tasks (id, runner, prompt, cwd, project_root, mode, write_policy, session_id, effective_write_policy, status, created_at, started_at)
        VALUES
            ('task_1700000000_00000211', 'agy', 'a', '{proj}', '{proj}', 'workspace', '', '{sid_null_eff}', NULL, 'done', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00'),
            ('task_1700000000_00000212', 'agy', 'b', '{proj}', '{proj}', 'workspace', '', '{sid_unstarted}', 'workspace', 'pending', '2026-01-01T00:00:00+00:00', NULL),
            ('task_1700000000_00000213', 'agy', 'c', '{proj}', '{proj}', 'workspace', '', '{sid_mixed}', 'workspace', 'done', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00'),
            ('task_1700000000_00000214', 'agy', 'd', '{proj}', '{proj}', 'full', 'host', '{sid_mixed}', 'host', 'done', '2026-01-01T00:00:02+00:00', '2026-01-01T00:00:03+00:00');
        INSERT INTO session_bindings (session_id, runner, project_root, created_at)
        VALUES
            ('{sid_null_eff}', 'agy', '{proj}', '2026-01-01T00:00:00+00:00'),
            ('{sid_unstarted}', 'agy', '{proj}', '2026-01-01T00:00:00+00:00'),
            ('{sid_mixed}', 'agy', '{proj}', '2026-01-01T00:00:00+00:00');
        """
    )
    conn.commit()
    conn.close()

    db.init_db(bus_dir)
    for bad_sid in (sid_null_eff, sid_unstarted, sid_mixed):
        with pytest.raises(ValueError, match="unknown/ambiguous policy_domain"):
            db.validate_session_binding(bad_sid, "agy", proj, policy_domain="restricted", bus_dir=bus_dir)


def test_r2_p1_5_io_thread_error_triggers_io_incomplete_and_blocks_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R2 P1-5: An exception inside _iter_bounded_lines_bytes records ctx.io_error -> io_error, no retry."""
    proj, bus_dir, _, _ = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    attempts_file = root / "io_err_attempts.txt"
    fake_bin = _make_script(
        root / "fake_io_err.py",
        f"""
with open({str(attempts_file)!r}, "a") as f:
    f.write("1\\n")
print("hello", flush=True)
""",
    )

    class _RetryableDummyRunner:
        name = "dummy_io"
        pool_type: PoolType = "agent"

        def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
            return None

        def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
            return RunnerCapabilities(name=self.name, available=True)

        def sensitive_paths(self, env: dict[str, str]) -> tuple[Path, ...]:
            return ()

        def plan_preparation(
            self,
            task: TaskSpec,
            policy: ResolvedExecutionPolicy,
            task_tmp_dir: Path,
            base_env: dict[str, str],
        ) -> RunnerPreparationPlan:
            return RunnerPreparationPlan()

        def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
            return None

        def sandbox_write_spec(self, env: dict[str, str], policy: ResolvedExecutionPolicy) -> SandboxWriteSpec:
            return SandboxWriteSpec()

        def build_command(
            self,
            task: TaskSpec,
            policy: ResolvedExecutionPolicy,
            task_tmp_dir: Path,
            plan: RunnerPreparationPlan,
        ) -> BuiltCommand:
            return BuiltCommand(argv=[str(fake_bin)])

        def create_stream_parser(self) -> ShellStreamParser:
            return ShellStreamParser()

        def classify_failure(self, *, exit_code: int | None, parsed: ParsedRunResult, stderr_tail: str) -> FailureClassification:
            return FailureClassification(failure_class="startup_error", retryable_startup=True)

    def _boom_reader(pipe, max_bytes=worker.MAX_STREAM_LINE_BYTES):
        raise OSError("simulated pipe read failure")

    monkeypatch.setattr(worker, "_iter_bounded_lines_bytes", _boom_reader)

    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), _RetryableDummyRunner()]),
        startup_retry_max=2,
        startup_retry_delay=0.01,
    )
    t, _ = db.enqueue_task(runner="dummy_io", prompt="go", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["dummy_io"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "io_error"
    assert "simulated pipe read failure" in (row["summary"] or "")
    assert len(attempts_file.read_text(encoding="utf-8").splitlines()) == 1


def test_r2_p2_1_structured_transient_startup_error_beats_stderr_rate_limit() -> None:
    """R2 P2-1: Structured 'connection reset by peer' beats stderr 'rate limit' and classifies as retryable startup_error."""
    runner = CodexRunner(codex_bin="/usr/bin/true")
    p = runner.create_stream_parser()
    p.feed_line(json.dumps({"type": "turn.failed", "error": {"message": "connection reset by peer"}}) + "\n", stream="stdout")
    parsed = p.finalize(exit_code=1, aux_files={}, prefer_error=True)
    cls = runner.classify_failure(exit_code=1, parsed=parsed, stderr_tail="WARN: HTTP 429 rate limit")
    assert cls.failure_class == "startup_error"
    assert cls.retryable_startup is True


def test_r2_p2_2_cross_pool_writer_barrier_blocks_later_writers_too(tmp_path: Path) -> None:
    """R2 P2-2: Pending codex writer on project P blocks a later shell WRITER when claiming shell pool."""
    bus_dir = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    db.init_db(bus_dir)

    t_w_codex, _ = db.enqueue_task(runner="codex", prompt="edit 1", cwd=str(proj), mode="workspace", bus_dir=bus_dir)
    t_w_shell, _ = db.enqueue_task(runner="shell", prompt="touch a", cwd=str(proj), read_only=False, bus_dir=bus_dir)

    # Agent pool is busy (so only shell pool is claiming); shell writer MUST NOT jump ahead of earlier codex writer!
    assert db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir) is None

    # When agent pool claims, earlier codex writer runs first.
    c1 = db.claim_next_task(allowed_runners=["codex", "shell"], bus_dir=bus_dir)
    assert c1 is not None and c1["id"] == t_w_codex["id"]
    db.complete_task(task_id=c1["id"], status="done", exit_code=0, summary="ok", bus_dir=bus_dir)
    c2 = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir)
    assert c2 is not None and c2["id"] == t_w_shell["id"]


def test_r2_p2_3_exact_max_bytes_eof_line_without_newline_is_not_truncated() -> None:
    """R2 P2-3: A final line of exact `max_bytes` length with no trailing newline at EOF MUST NOT be truncated."""
    exact_payload = b"X" * 1024
    lines = list(worker._iter_bounded_lines_bytes(io.BytesIO(exact_payload), max_bytes=1024))
    assert lines == ["X" * 1024]

    # And max_bytes + 1 ending in newline truncates only that line without eating the next line!
    over_plus_next = (b"Y" * 1024) + b"\nnext\n"
    lines2 = list(worker._iter_bounded_lines_bytes(io.BytesIO(over_plus_next), max_bytes=1024))
    assert len(lines2) == 2
    assert "line truncated" in lines2[0]
    assert lines2[1] == "next\n"


def test_r3_p0_1_case_sensitive_volume_does_not_collide_and_unicode_eszett_distinct(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R3 P0-1: On a case-sensitive volume, Foo vs foo MUST stay distinct; Straße vs Strasse MUST NOT collide."""
    root = config.canonicalize_path(tmp_path)
    p_upper = root / "ProjA"
    p_lower = root / "proja"

    # Simulate a case-sensitive volume: keys, overlap, and Codex bucket paths MUST remain distinct!
    monkeypatch.setattr(config, "is_path_case_sensitive", lambda _p: True)
    assert config.path_comparison_key(p_upper) != config.path_comparison_key(p_lower)
    assert config.paths_overlap(p_upper, p_lower) is False

    bus_dir = root / "bus"
    codex_src = root / "dot_codex"
    codex_home_root = root / "codex_home_buckets"
    for d in (bus_dir, codex_src, codex_home_root):
        d.mkdir(parents=True, exist_ok=True)
    runner = CodexRunner(
        codex_bin="/usr/bin/true",
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    pol_upper = ResolvedExecutionPolicy(
        mode="read_only",
        approval_mode="default",
        effective_write_policy="readonly",
        cwd=p_upper,
        project_root=p_upper,
        mutex_exempt=True,
    )
    pol_lower = ResolvedExecutionPolicy(
        mode="read_only",
        approval_mode="default",
        effective_write_policy="readonly",
        cwd=p_lower,
        project_root=p_lower,
        mutex_exempt=True,
    )
    assert runner._compute_bucket_path(pol_upper) != runner._compute_bucket_path(pol_lower)

    # Even on a case-insensitive volume, simple lower() must NOT conflate Straße with Strasse.
    monkeypatch.setattr(config, "is_path_case_sensitive", lambda _p: False)
    assert config.path_comparison_key(root / "Straße") != config.path_comparison_key(root / "Strasse")


def test_r3_p1_1_fsm_rejects_malformed_item_events_in_init_and_turn_started() -> None:
    """R3 P1-1: Missing or non-dict `item` in item.started MUST fail protocol validation in INIT and TURN_STARTED."""
    sid = str(uuid.uuid4())

    # 1. Missing `item` in INIT followed by valid events -> protocol_valid=False
    p1 = CodexStreamParser()
    for ev in (
        {"type": "item.started"},
        {"type": "thread.started", "thread_id": sid},
        {"type": "turn.started"},
        {"type": "turn.completed"},
    ):
        p1.feed_line(json.dumps(ev) + "\n", stream="stdout")
    r1 = p1.finalize(exit_code=0, aux_files={})
    assert r1.protocol_valid is False
    assert r1.terminal_state == "failed"
    assert r1.error_code == "protocol_error"

    # 2. Non-dict `item` during TURN_STARTED -> protocol_valid=False
    p2 = CodexStreamParser()
    for ev in (
        {"type": "thread.started", "thread_id": sid},
        {"type": "turn.started"},
        {"type": "item.updated", "item": "not-a-dict"},
        {"type": "turn.completed"},
    ):
        p2.feed_line(json.dumps(ev) + "\n", stream="stdout")
    r2 = p2.finalize(exit_code=0, aux_files={})
    assert r2.protocol_valid is False
    assert r2.terminal_state == "failed"


def test_r3_p1_2_concurrent_resume_does_not_backfill_running_task_binding(tmp_path: Path) -> None:
    """R3 P1-2: Running task's mid-stream session_id MUST NOT be backfilled into session_bindings by concurrent resume."""
    bus_dir = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    db.init_db(bus_dir)

    sid = str(uuid.uuid4())
    t, _ = db.enqueue_task(runner="codex", prompt="first", cwd=str(proj), mode="workspace", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    db.set_task_runtime_meta(
        t["id"],
        effective_write_policy="workspace",
        session_id=sid,
        bus_dir=bus_dir,
    )

    # Concurrent resume while task is still running MUST fail and MUST NOT backfill session_bindings!
    with pytest.raises(ValueError, match="Unknown or unbound"):
        db.validate_session_binding(sid, "codex", str(proj), policy_domain="restricted", bus_dir=bus_dir)

    # After original task fails with protocol_error and clears session_id, session_bindings stays empty.
    db.complete_task(
        task_id=t["id"],
        status="failed",
        exit_code=0,
        summary="proto err",
        session_id=None,
        clear_session_id=True,
        failure_class="protocol_error",
        bus_dir=bus_dir,
    )
    with sqlite3.connect(str(db.get_db_path(bus_dir))) as conn:
        count = conn.execute("SELECT COUNT(*) FROM session_bindings WHERE session_id = ?;", (sid,)).fetchone()[0]
    assert count == 0


def test_r3_p1_4_migration_rejects_mismatched_runner_or_project_root_history(tmp_path: Path) -> None:
    """R3 P1-4: Phase 1 migration marks policy_domain='unknown' if historical tasks disagree on runner or project_root."""
    bus_dir = tmp_path / "legacy_bus_r3"
    bus_dir.mkdir()
    proj_a = str(tmp_path / "proj_a")
    proj_b = str(tmp_path / "proj_b")
    db_file = db.get_db_path(bus_dir)

    sid_runner_mismatch = str(uuid.uuid4())
    sid_proj_mismatch = str(uuid.uuid4())
    sid_clean = str(uuid.uuid4())

    conn = sqlite3.connect(str(db_file))
    conn.executescript(
        f"""
        CREATE TABLE tasks (
            id TEXT PRIMARY KEY,
            runner TEXT NOT NULL,
            prompt TEXT NOT NULL,
            cwd TEXT NOT NULL,
            project_root TEXT NOT NULL,
            mode TEXT NOT NULL DEFAULT 'workspace',
            approval_mode TEXT NOT NULL DEFAULT 'default',
            model TEXT,
            effort TEXT,
            group_id TEXT,
            parent_task_id TEXT,
            session_id TEXT,
            client_request_id TEXT,
            read_only INTEGER NOT NULL DEFAULT 0,
            read_only_downgraded INTEGER NOT NULL DEFAULT 0,
            read_only_reason TEXT,
            write_policy TEXT NOT NULL DEFAULT '',
            effective_write_policy TEXT,
            timeout_seconds INTEGER,
            status TEXT NOT NULL DEFAULT 'pending',
            cancel_requested INTEGER NOT NULL DEFAULT 0,
            worker_pid INTEGER,
            child_pgid INTEGER,
            exit_code INTEGER,
            failure_class TEXT,
            live_activity TEXT,
            summary TEXT,
            git_diff_stat TEXT,
            token_usage_json TEXT,
            denied_actions_json TEXT,
            log_path TEXT,
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT
        );
        CREATE TABLE session_bindings (
            session_id TEXT PRIMARY KEY,
            runner TEXT NOT NULL,
            project_root TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO tasks (id, runner, prompt, cwd, project_root, mode, write_policy, session_id, effective_write_policy, status, created_at, started_at)
        VALUES
            ('task_1700000000_00000301', 'agy', 'a', '{proj_a}', '{proj_a}', 'workspace', '', '{sid_runner_mismatch}', 'workspace', 'done', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00'),
            ('task_1700000000_00000302', 'codex', 'b', '{proj_a}', '{proj_a}', 'workspace', '', '{sid_runner_mismatch}', 'workspace', 'done', '2026-01-01T00:00:02+00:00', '2026-01-01T00:00:03+00:00'),
            ('task_1700000000_00000303', 'agy', 'c', '{proj_a}', '{proj_a}', 'workspace', '', '{sid_proj_mismatch}', 'workspace', 'done', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00'),
            ('task_1700000000_00000304', 'agy', 'd', '{proj_b}', '{proj_b}', 'workspace', '', '{sid_proj_mismatch}', 'workspace', 'done', '2026-01-01T00:00:02+00:00', '2026-01-01T00:00:03+00:00'),
            ('task_1700000000_00000305', 'agy', 'e', '{proj_a}', '{proj_a}', 'workspace', '', '{sid_clean}', 'workspace', 'done', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00');
        INSERT INTO session_bindings (session_id, runner, project_root, created_at)
        VALUES
            ('{sid_runner_mismatch}', 'agy', '{proj_a}', '2026-01-01T00:00:00+00:00'),
            ('{sid_proj_mismatch}', 'agy', '{proj_a}', '2026-01-01T00:00:00+00:00'),
            ('{sid_clean}', 'agy', '{proj_a}', '2026-01-01T00:00:00+00:00');
        """
    )
    conn.commit()
    conn.close()

    db.init_db(bus_dir)
    for bad_sid in (sid_runner_mismatch, sid_proj_mismatch):
        with pytest.raises(ValueError, match="unknown/ambiguous policy_domain"):
            db.validate_session_binding(bad_sid, "agy", proj_a, policy_domain="restricted", bus_dir=bus_dir)
    # Clean consistent history migrates to 'restricted' and succeeds.
    db.validate_session_binding(sid_clean, "agy", proj_a, policy_domain="restricted", bus_dir=bus_dir)


def test_r3_p1_5_parser_exception_sets_io_error_and_blocks_retry(tmp_path: Path) -> None:
    """R3 P1-5: Exception inside StreamEventParser.feed_line MUST record ctx.io_error -> io_error, no retry."""
    proj, bus_dir, _, _ = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    attempts_file = root / "parser_exc_attempts.txt"
    fake_bin = _make_script(
        root / "fake_parser_exc.py",
        f"""
with open({str(attempts_file)!r}, "a") as f:
    f.write("1\\n")
print("trigger line", flush=True)
""",
    )

    class _BoomParser(ShellStreamParser):
        def feed_line(self, line: str, *, stream: str):  # type: ignore[override]
            raise RuntimeError("boom in parser")

    class _BoomParserRunner:
        name = "boom_parser"
        pool_type: PoolType = "agent"

        def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
            return None

        def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
            return RunnerCapabilities(name=self.name, available=True)

        def sensitive_paths(self, env: dict[str, str]) -> tuple[Path, ...]:
            return ()

        def plan_preparation(
            self,
            task: TaskSpec,
            policy: ResolvedExecutionPolicy,
            task_tmp_dir: Path,
            base_env: dict[str, str],
        ) -> RunnerPreparationPlan:
            return RunnerPreparationPlan()

        def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
            return None

        def sandbox_write_spec(self, env: dict[str, str], policy: ResolvedExecutionPolicy) -> SandboxWriteSpec:
            return SandboxWriteSpec()

        def build_command(
            self,
            task: TaskSpec,
            policy: ResolvedExecutionPolicy,
            task_tmp_dir: Path,
            plan: RunnerPreparationPlan,
        ) -> BuiltCommand:
            return BuiltCommand(argv=[str(fake_bin)])

        def create_stream_parser(self) -> _BoomParser:
            return _BoomParser()

        def classify_failure(self, *, exit_code: int | None, parsed: ParsedRunResult, stderr_tail: str) -> FailureClassification:
            return FailureClassification(failure_class="startup_error", retryable_startup=True)

    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), _BoomParserRunner()]),
        startup_retry_max=2,
        startup_retry_delay=0.01,
    )
    t, _ = db.enqueue_task(runner="boom_parser", prompt="go", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["boom_parser"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "io_error"
    assert "boom in parser" in (row["summary"] or "")
    assert len(attempts_file.read_text(encoding="utf-8").splitlines()) == 1


def test_r3_p2_4_feed_stdin_partial_write_and_zero_byte_write() -> None:
    """R3 P2-4: _feed_stdin_all loops across partial writes cleanly and records io_error on 0-byte write."""

    class _PartialPipe:
        def __init__(self, chunk: int) -> None:
            self.chunk = chunk
            self.buf = bytearray()
            self.flushed = False
            self.closed = False

        def write(self, data: memoryview) -> int:
            if self.chunk == 0:
                return 0
            n = min(len(data), self.chunk)
            self.buf.extend(data[:n])
            return n

        def flush(self) -> None:
            self.flushed = True

        def close(self) -> None:
            self.closed = True

    ctx_ok = worker._AttemptContext(parser=ShellStreamParser())
    p_partial = _PartialPipe(chunk=3)
    worker._feed_stdin_all(p_partial, b"hello world!", ctx_ok)  # type: ignore[arg-type]
    assert bytes(p_partial.buf) == b"hello world!"
    assert p_partial.flushed is True and p_partial.closed is True
    assert ctx_ok.stdin_error is None

    ctx_zero = worker._AttemptContext(parser=ShellStreamParser())
    p_zero = _PartialPipe(chunk=0)
    worker._feed_stdin_all(p_zero, b"hello", ctx_zero)  # type: ignore[arg-type]
    assert p_zero.closed is True
    assert ctx_zero.stdin_error is not None and "0 bytes" in ctx_zero.stdin_error


def test_r4_p1_1_crash_recovery_clears_unconfirmed_session_and_blocks_backfill(tmp_path: Path) -> None:
    """R4 P1-1: recover_orphaned_tasks() clears unconfirmed session_id and legacy backfill refuses crash_recovery."""
    bus_dir = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    db.init_db(bus_dir)

    sid = str(uuid.uuid4())
    t, _ = db.enqueue_task(runner="codex", prompt="crash me", cwd=str(proj), mode="workspace", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    db.set_task_runtime_meta(t["id"], effective_write_policy="workspace", session_id=sid, bus_dir=bus_dir)

    recovered = db.recover_orphaned_tasks(bus_dir=bus_dir)
    assert len(recovered) == 1

    # Unconfirmed session_id was wiped on crash recovery
    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "crash_recovery"
    assert row["session_id"] is None

    with pytest.raises(ValueError, match="Unknown or unbound"):
        db.validate_session_binding(sid, "codex", str(proj), policy_domain="restricted", bus_dir=bus_dir)

    # Even if a legacy DB already has a crash_recovery row with session_id populated, backfill MUST still refuse it!
    legacy_sid = str(uuid.uuid4())
    with sqlite3.connect(str(db.get_db_path(bus_dir))) as conn:
        conn.execute(
            """
            INSERT INTO tasks (
                id, runner, cwd, project_root, prompt, mode, session_id,
                effective_write_policy, status, failure_class, log_path,
                created_at, started_at, updated_at, finished_at
            ) VALUES (
                'task_1700000000_00000401', 'codex', ?, ?, 'x', 'workspace', ?,
                'workspace', 'failed', 'crash_recovery', 'x.log',
                '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00',
                '2026-01-01T00:00:02+00:00', '2026-01-01T00:00:02+00:00'
            );
            """,
            (str(proj), str(proj), legacy_sid),
        )
        conn.commit()
    with pytest.raises(ValueError, match="Unknown or unbound"):
        db.validate_session_binding(legacy_sid, "codex", str(proj), policy_domain="restricted", bus_dir=bus_dir)


def test_r4_p1_2_oversized_truncated_jsonl_event_fails_protocol_and_blocks_retry() -> None:
    """R4 P1-2: A >max_bytes JSONL event truncated by _iter_bounded_lines_bytes MUST trigger PROTOCOL_ERROR."""
    sid = str(uuid.uuid4())
    huge_event = json.dumps({"type": "item.completed", "item": "A" * 4096}) + "\n"
    raw_stream = (
        json.dumps({"type": "thread.started", "thread_id": sid}).encode("utf-8")
        + b"\n"
        + json.dumps({"type": "turn.started"}).encode("utf-8")
        + b"\n"
        + huge_event.encode("utf-8")
        + json.dumps({"type": "turn.completed"}).encode("utf-8")
        + b"\n"
    )
    runner = CodexRunner(codex_bin="/usr/bin/true")
    parser = runner.create_stream_parser()
    for line in worker._iter_bounded_lines_bytes(io.BytesIO(raw_stream), max_bytes=1024):
        parser.feed_line(line, stream="stdout")
    parsed = parser.finalize(exit_code=0, aux_files={})
    assert parsed.protocol_valid is False
    assert parsed.terminal_state == "failed"
    assert parsed.error_code == "protocol_error"
    cls = runner.classify_failure(exit_code=0, parsed=parsed, stderr_tail="")
    assert cls.failure_class == "protocol_error"
    assert cls.retryable_startup is False


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS pathconf case-sensitivity failure test")
def test_r4_p1_3_pathconf_failure_or_exception_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R4 P1-3: fpathconf returning -1 or raising MUST fail-closed instead of silently folding to lowercase."""
    root = config.canonicalize_path(tmp_path)
    proj = root / "ProjCS"
    proj.mkdir()

    monkeypatch.setattr(os, "fpathconf", lambda _fd, _name: -1)
    assert config.detect_path_case_sensitivity(proj) is None
    with pytest.raises(RuntimeError, match="case sensitivity"):
        config.path_comparison_key(proj)

    def _boom_fpathconf(_fd: int, _name: int) -> int:
        raise OSError("fpathconf failed")

    monkeypatch.setattr(os, "fpathconf", _boom_fpathconf)
    assert config.detect_path_case_sensitivity(proj) is None
    with pytest.raises(RuntimeError, match="case sensitivity"):
        config.paths_overlap(proj, root / "other_proj")


def test_r5_p1_1_migration_ignores_untrusted_failure_classes(tmp_path: Path) -> None:
    """R5 P1-1: Phase 1 migration MUST treat crash_recovery / io_error / protocol_error-only history as 'unknown'."""
    bus_dir = tmp_path / "legacy_bus_r5"
    bus_dir.mkdir()
    proj = str(tmp_path / "proj")
    db_file = db.get_db_path(bus_dir)

    sids = {
        "crash_recovery": str(uuid.uuid4()),
        "io_error": str(uuid.uuid4()),
        "protocol_error": str(uuid.uuid4()),
    }
    conn = sqlite3.connect(str(db_file))
    conn.executescript(
        f"""
        CREATE TABLE tasks (
            id TEXT PRIMARY KEY,
            runner TEXT NOT NULL,
            prompt TEXT NOT NULL,
            cwd TEXT NOT NULL,
            project_root TEXT NOT NULL,
            mode TEXT NOT NULL DEFAULT 'workspace',
            approval_mode TEXT NOT NULL DEFAULT 'default',
            model TEXT,
            effort TEXT,
            group_id TEXT,
            parent_task_id TEXT,
            session_id TEXT,
            client_request_id TEXT,
            read_only INTEGER NOT NULL DEFAULT 0,
            read_only_downgraded INTEGER NOT NULL DEFAULT 0,
            read_only_reason TEXT,
            write_policy TEXT NOT NULL DEFAULT '',
            effective_write_policy TEXT,
            timeout_seconds INTEGER,
            status TEXT NOT NULL DEFAULT 'pending',
            cancel_requested INTEGER NOT NULL DEFAULT 0,
            worker_pid INTEGER,
            child_pgid INTEGER,
            exit_code INTEGER,
            failure_class TEXT,
            live_activity TEXT,
            summary TEXT,
            git_diff_stat TEXT,
            token_usage_json TEXT,
            denied_actions_json TEXT,
            log_path TEXT,
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT
        );
        CREATE TABLE session_bindings (
            session_id TEXT PRIMARY KEY,
            runner TEXT NOT NULL,
            project_root TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO tasks (id, runner, prompt, cwd, project_root, mode, write_policy, session_id, effective_write_policy, status, failure_class, created_at, started_at)
        VALUES
            ('task_1700000000_00000501', 'codex', 'a', '{proj}', '{proj}', 'workspace', '', '{sids["crash_recovery"]}', 'workspace', 'failed', 'crash_recovery', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00'),
            ('task_1700000000_00000502', 'codex', 'b', '{proj}', '{proj}', 'workspace', '', '{sids["io_error"]}', 'workspace', 'failed', 'io_error', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00'),
            ('task_1700000000_00000503', 'codex', 'c', '{proj}', '{proj}', 'workspace', '', '{sids["protocol_error"]}', 'workspace', 'failed', 'protocol_error', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00');
        INSERT INTO session_bindings (session_id, runner, project_root, created_at)
        VALUES
            ('{sids["crash_recovery"]}', 'codex', '{proj}', '2026-01-01T00:00:00+00:00'),
            ('{sids["io_error"]}', 'codex', '{proj}', '2026-01-01T00:00:00+00:00'),
            ('{sids["protocol_error"]}', 'codex', '{proj}', '2026-01-01T00:00:00+00:00');
        """
    )
    conn.commit()
    conn.close()

    db.init_db(bus_dir)
    for fc, sid in sids.items():
        with pytest.raises(ValueError, match="unknown/ambiguous policy_domain"):
            db.validate_session_binding(sid, "codex", proj, policy_domain="restricted", bus_dir=bus_dir)


def test_r5_p1_2_path_probe_failure_after_claim_never_strands_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R5 P1-2: If case-sensitivity detection fails after claim, execute_task and _poll_and_dispatch MUST commit failed terminal state."""
    proj, bus_dir, _, _ = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    db.init_db(bus_dir)

    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner()]),
    )

    # 1. Direct execute_task when _mutex_key is absent and case-sensitivity fails -> failed, NOT stuck in running!
    t1, _ = db.enqueue_task(runner="shell", prompt="echo hi", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed1 = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir)
    assert claimed1 is not None
    claimed1.pop("_mutex_key", None)

    monkeypatch.setattr(config, "detect_path_case_sensitivity", lambda _p: None)
    w.execute_task(claimed1)
    row1 = db.get_task(t1["id"], bus_dir=bus_dir)
    assert row1 is not None
    assert row1["status"] == "failed"
    assert row1["failure_class"] == "runtime_error"

    # 2. _poll_and_dispatch if post-claim dispatch fails -> commits failed terminal state & releases locks!
    monkeypatch.undo()
    t2, _ = db.enqueue_task(runner="shell", prompt="echo hi2", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)

    class _BoomExecutor:
        def submit(self, *_args, **_kwargs):
            raise RuntimeError("simulated executor failure")

    dispatched = w._poll_and_dispatch(_BoomExecutor())  # type: ignore[arg-type]
    assert dispatched == 0
    row2 = db.get_task(t2["id"], bus_dir=bus_dir)
    assert row2 is not None
    assert row2["status"] == "failed"
    assert row2["failure_class"] == "runtime_error"
    assert w._busy_write_cwds == set()
    assert w._busy_read_counts == {}


def test_r6_p1_1_resumed_session_path_probe_failure_commits_failed_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R6 P1-1: Resumed session whose path case-sensitivity probe fails after claim MUST commit failed without wedging."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    sid = str(uuid.uuid4())
    db.register_session_binding(sid, "codex", db.resolve_project_root(proj), policy_domain="host", bus_dir=bus_dir)
    t, _ = db.enqueue_task(
        runner="codex",
        prompt="resume me",
        cwd=str(proj),
        mode="full",
        write_policy="host",
        session_id=sid,
        bus_dir=bus_dir,
    )
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None

    codex_runner = CodexRunner(
        codex_bin="/usr/bin/true",
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
    )

    # Simulate persistent case-sensitivity probe failure after claim
    monkeypatch.setattr(config, "detect_path_case_sensitivity", lambda _p: None)
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] in ("policy_denied", "runtime_error")
    assert row["session_id"] == sid
    assert w._terminal_retry_queue == []


def test_r6_p1_2_real_threadpool_start_failure_never_executes_aborted_task(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R6 P1-2: Real ThreadPoolExecutor where Thread.start() fails MUST NOT later execute the aborted work item."""
    from concurrent.futures import ThreadPoolExecutor
    import threading

    proj, bus_dir, _, _ = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    db.init_db(bus_dir)

    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner()]),
    )

    executed_ids: list[str] = []
    monkeypatch.setattr(w, "execute_task", lambda r, *_args: executed_ids.append(str(r["id"])))

    t1, _ = db.enqueue_task(runner="shell", prompt="echo fail_start", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)

    real_start = threading.Thread.start
    fail_once = {"armed": True}

    def _flaky_start(self_t: threading.Thread) -> None:
        if fail_once["armed"]:
            fail_once["armed"] = False
            raise RuntimeError("can't start new thread")
        real_start(self_t)

    monkeypatch.setattr(threading.Thread, "start", _flaky_start)

    with ThreadPoolExecutor(max_workers=2) as executor:
        dispatched = w._poll_and_dispatch(executor)
        assert dispatched == 0
        row1 = db.get_task(t1["id"], bus_dir=bus_dir)
        assert row1 is not None and row1["status"] == "failed"
        assert w._busy_write_cwds == set()

        # Now thread creation recovers and a new item runs on the SAME executor -> drains queue!
        marker = executor.submit(lambda: "ok")
        assert marker.result(timeout=5) == "ok"

    # The aborted t1 work item MUST NOT have invoked execute_task!
    assert t1["id"] not in executed_ids


def test_r7_p1_1_consecutive_dispatch_in_same_poll_never_executes_aborted_first_task(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R7 P1-1: Two tasks in ONE _poll_and_dispatch() call where task A fails Thread.start() MUST NOT execute A when B runs."""
    from concurrent.futures import ThreadPoolExecutor
    import threading

    proj, bus_dir, _, _ = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    proj_b = root / "proj_beta"
    proj_b.mkdir(parents=True, exist_ok=True)
    db.init_db(bus_dir)

    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir, max_shell_workers=4),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner()]),
    )

    executed_ids: list[str] = []
    monkeypatch.setattr(w, "execute_task", lambda r, *_args: executed_ids.append(str(r["id"])))

    t_a, _ = db.enqueue_task(runner="shell", prompt="echo A", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    t_b, _ = db.enqueue_task(runner="shell", prompt="echo B", cwd=str(proj_b), mode="full", write_policy="host", bus_dir=bus_dir)

    real_start = threading.Thread.start
    fail_once = {"armed": True}

    def _flaky_start(self_t: threading.Thread) -> None:
        if fail_once["armed"]:
            fail_once["armed"] = False
            raise RuntimeError("can't start new thread for A")
        real_start(self_t)

    monkeypatch.setattr(threading.Thread, "start", _flaky_start)

    with ThreadPoolExecutor(max_workers=2) as executor:
        dispatched = w._poll_and_dispatch(executor)
        assert dispatched == 1

    row_a = db.get_task(t_a["id"], bus_dir=bus_dir)
    assert row_a is not None and row_a["status"] == "failed"
    assert t_a["id"] not in executed_ids
    assert t_b["id"] in executed_ids


def test_r7_p1_2_new_session_path_probe_failure_during_terminal_commit_falls_back_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R7 P1-2: Persistent path probe failure when recording a NEW session binding falls back to failed cleanly without wedging running."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    new_sid = str(uuid.uuid4())
    t, _ = db.enqueue_task(runner="codex", prompt="new session", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None

    codex_runner = CodexRunner(
        codex_bin="/usr/bin/true",
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
    )

    monkeypatch.setattr(config, "detect_path_case_sensitivity", lambda _p: None)
    committed = w._commit_terminal_with_retry(
        {
            "task_id": t["id"],
            "status": "done",
            "exit_code": 0,
            "summary": "ok",
            "session_id": new_sid,
            "clear_session_id": False,
            "record_session_binding": True,
            "failure_class": "ok",
            "effective_write_policy": "host",
            "policy_domain": "host",
        }
    )
    assert committed is True
    assert w._terminal_retry_queue == []

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "runtime_error"
    assert row["session_id"] is None
    with sqlite3.connect(str(db.get_db_path(bus_dir))) as conn:
        count = conn.execute("SELECT COUNT(*) FROM session_bindings WHERE session_id = ?;", (new_sid,)).fetchone()[0]
    assert count == 0


def test_r7_p1_3_io_thread_start_failure_terminates_and_reaps_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R7 P1-3: If I/O pump Thread.start() raises after Popen(), the spawned child process group MUST be terminated and reaped."""
    import threading

    proj, bus_dir, _, _ = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner()]),
    )

    t, _ = db.enqueue_task(runner="shell", prompt="sleep 30", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir)
    assert claimed is not None

    spawned: list[subprocess.Popen] = []
    real_popen = subprocess.Popen

    def _tracking_popen(*args, **kwargs):
        p = real_popen(*args, **kwargs)
        spawned.append(p)
        return p

    real_start = threading.Thread.start
    call_count = {"n": 0}

    def _fail_second_thread(self_t: threading.Thread) -> None:
        call_count["n"] += 1
        if call_count["n"] == 2:
            raise RuntimeError("can't start stderr pump thread")
        real_start(self_t)

    monkeypatch.setattr(subprocess, "Popen", _tracking_popen)
    monkeypatch.setattr(threading.Thread, "start", _fail_second_thread)

    w.execute_task(claimed)

    assert len(spawned) == 1
    proc = spawned[0]
    try:
        assert proc.poll() is not None, "Child process survived I/O thread start failure!"
        assert worker._pgid_is_alive(proc.pid) is False
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "runtime_error"
    assert w._active_procs == {}


def test_r8_p1_1_io_thread_start_failure_clears_unverified_midstream_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R8 P1-1: If stderr thread fails to start after stdout recorded thread.started, session_id MUST be cleared and unresumable."""
    import threading

    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    leaked_sid = str(uuid.uuid4())
    fake_codex = _make_script(
        root / "fake_codex_midstream_fail.py",
        f"""
import json, sys, time
print(json.dumps({{"type": "thread.started", "thread_id": {leaked_sid!r}}}), flush=True)
time.sleep(10)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=0,
    )

    t, _ = db.enqueue_task(runner="codex", prompt="hi", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None

    real_start = threading.Thread.start
    call_count = {"n": 0}

    def _fail_stderr_thread(self_t: threading.Thread) -> None:
        call_count["n"] += 1
        # Codex uses stdin (1), stdout (2), stderr (3): let stdout run briefly to write mid-stream session_id, then fail stderr.
        if call_count["n"] == 3:
            import time
            time.sleep(0.15)
            raise RuntimeError("can't start stderr thread")
        real_start(self_t)

    monkeypatch.setattr(threading.Thread, "start", _fail_stderr_thread)
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "runtime_error"
    assert row["session_id"] is None
    with pytest.raises(ValueError, match="Unknown or unbound"):
        db.validate_session_binding(leaked_sid, "codex", str(proj), policy_domain="host", bus_dir=bus_dir)


def test_r8_p1_2_canonicalize_path_does_not_block_on_fifo(tmp_path: Path) -> None:
    """R8 P1-2: Passing a FIFO to config.canonicalize_path() MUST return immediately without blocking."""
    import threading

    fifo_path = tmp_path / "blocking_fifo"
    os.mkfifo(str(fifo_path))

    result: list[Path] = []
    errors: list[BaseException] = []

    def _worker() -> None:
        try:
            result.append(config.canonicalize_path(fifo_path))
        except BaseException as exc:
            errors.append(exc)

    th = threading.Thread(target=_worker, daemon=True)
    th.start()
    th.join(timeout=2.0)
    assert not th.is_alive(), "config.canonicalize_path() blocked on FIFO!"
    assert not errors
    assert len(result) == 1
    assert result[0].name == "blocking_fifo"


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS case-insensitive filesystem alias check")
def test_r8_p2_2_macos_case_alias_cwd_authorized_under_project_root(tmp_path: Path) -> None:
    """R8 P2-2: Uppercase/mixed-case alias of a directory on case-insensitive APFS MUST pass enqueue & policy resolution."""
    proj, bus_dir, _, _ = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    upper_proj = proj.parent / "PROJ_ALPHA"
    if not upper_proj.exists() or not os.path.samefile(proj, upper_proj):
        pytest.skip("Current volume is case-sensitive")

    db.init_db(bus_dir)
    t_row, _ = db.enqueue_task(
        runner="shell",
        prompt="echo ok",
        cwd=str(upper_proj),
        mode="workspace",
        bus_dir=bus_dir,
    )
    assert t_row["cwd"] == str(proj)
    assert t_row["project_root"] == str(proj)

    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allow_host_policy=False,
        allowed_project_roots=(str(root).upper(),),
    )
    spec = TaskSpec.from_row(t_row, default_timeout=60)
    pol = isolation.resolve_execution_policy(spec, iso_cfg)
    assert pol.cwd == proj
    assert pol.project_root == proj


def test_r8_p2_3_resumed_session_pre_thread_quota_error_preserves_quota_class_and_invalidates_caps(
    tmp_path: Path,
) -> None:
    """R8 P2-3: Resumed session failing with usage limit BEFORE thread.started MUST report quota_exhausted & invalidate caps."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    sid = str(uuid.uuid4())
    db.register_session_binding(sid, "codex", db.resolve_project_root(proj), policy_domain="host", bus_dir=bus_dir)

    fake_codex = _make_script(
        root / "fake_codex_quota_resume.py",
        """
import json, sys
_ = sys.stdin.read()
print(json.dumps({"type": "error", "message": "You have hit your usage limit for today"}), flush=True)
sys.exit(1)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=0,
    )

    t, _ = db.enqueue_task(
        runner="codex",
        prompt="continue",
        cwd=str(proj),
        mode="full",
        write_policy="host",
        session_id=sid,
        bus_dir=bus_dir,
    )
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None

    assert w._probe_wakeup.is_set() is False
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "quota_exhausted"
    assert w._probe_wakeup.is_set() is True


def test_r9_p1_1_single_bad_project_path_probe_does_not_block_other_projects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R9 P1-1 (Phase 3): claim_next_task() performs zero path probes (uses persisted mutex_key); bad project fails during pre-exec without blocking healthy projects."""
    root = config.canonicalize_path(tmp_path)
    proj_bad = root / "proj_bad"
    proj_good = root / "proj_good"
    bus_dir = root / "bus"
    for d in (proj_bad, proj_good, bus_dir):
        d.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=str(proj_bad), check=True)
    subprocess.run(["git", "init", "-q"], cwd=str(proj_good), check=True)
    db.init_db(bus_dir)

    t_bad, _ = db.enqueue_task(runner="shell", prompt="echo bad", cwd=str(proj_bad), mode="full", write_policy="host", bus_dir=bus_dir)
    t_good, _ = db.enqueue_task(runner="shell", prompt="echo good", cwd=str(proj_good), mode="full", write_policy="host", bus_dir=bus_dir)

    probe_calls: list[str] = []
    real_detect = config.detect_path_case_sensitivity
    bad_str = str(proj_bad)

    def _flaky_detect(p: str | Path) -> bool | None:
        probe_calls.append(str(p))
        if bad_str in str(p):
            return None
        return real_detect(p)

    monkeypatch.setattr(config, "detect_path_case_sensitivity", _flaky_detect)

    # Zero-probe claim_next_task: uses persisted mutex_key with 0 filesystem probes
    claimed_bad = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir)
    claimed_good = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir)
    assert probe_calls == [], f"claim_next_task() must not probe filesystem, got {probe_calls}"
    assert claimed_bad is not None and claimed_bad["id"] == t_bad["id"]
    assert claimed_good is not None and claimed_good["id"] == t_good["id"]

    # Pre-exec re-verification fails proj_bad cleanly while proj_good succeeds
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner()]),
    )
    w.execute_task(claimed_bad)
    w.execute_task(claimed_good)

    row_bad = db.get_task(t_bad["id"], bus_dir=bus_dir)
    assert row_bad is not None
    assert row_bad["status"] == "failed"
    assert row_bad["failure_class"] in ("policy_denied", "runtime_error")

    row_good = db.get_task(t_good["id"], bus_dir=bus_dir)
    assert row_good is not None
    assert row_good["status"] == "done"


def test_r9_p1_2_corrupted_jsonl_events_trigger_non_retryable_protocol_error() -> None:
    """R9 P1-2: Malformed/truncated JSONL on stdout MUST fail protocol validation and block retry even with transient stderr."""
    sid = str(uuid.uuid4())
    runner = CodexRunner(codex_bin="/usr/bin/true")

    # Case 1: Truncated turn.failed after turn.completed -> protocol_valid=False, failure_class=protocol_error
    p1 = runner.create_stream_parser()
    for line in (
        json.dumps({"type": "thread.started", "thread_id": sid}) + "\n",
        json.dumps({"type": "turn.started"}) + "\n",
        json.dumps({"type": "turn.completed"}) + "\n",
        '{"type":"turn.failed","error":{"message":"trunc\n',
    ):
        p1.feed_line(line, stream="stdout")
    r1 = p1.finalize(exit_code=0, aux_files={})
    assert r1.protocol_valid is False
    assert r1.error_code == "protocol_error"
    assert r1.session_id is None
    cls1 = runner.classify_failure(exit_code=0, parsed=r1, stderr_tail="")
    assert cls1.failure_class == "protocol_error"
    assert cls1.retryable_startup is False

    # Case 2: Truncated turn.started + transient network error on stderr -> non-retryable protocol_error
    p2 = runner.create_stream_parser()
    for line in (
        json.dumps({"type": "thread.started", "thread_id": sid}) + "\n",
        '{"type":"turn.star\n',
    ):
        p2.feed_line(line, stream="stdout")
    r2 = p2.finalize(exit_code=1, aux_files={}, prefer_error=True)
    assert r2.protocol_valid is False
    assert r2.error_code == "protocol_error"
    cls2 = runner.classify_failure(exit_code=1, parsed=r2, stderr_tail="connection reset by peer")
    assert cls2.failure_class == "protocol_error"
    assert cls2.retryable_startup is False


def test_r9_p2_1_large_prompt_broken_pipe_preserves_structured_quota_error_and_invalidates_caps(
    tmp_path: Path,
) -> None:
    """R9 P2-1: Large 256 KiB prompt hitting BrokenPipeError when Codex exits early with usage limit preserves quota_exhausted."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    sid = str(uuid.uuid4())
    db.register_session_binding(sid, "codex", db.resolve_project_root(proj), policy_domain="host", bus_dir=bus_dir)

    # Exit immediately without reading stdin -> triggers BrokenPipeError on 256 KiB prompt
    fake_codex = _make_script(
        root / "fake_codex_early_quota.py",
        """
import json, sys
print(json.dumps({"type": "error", "message": "You have hit your usage limit for today"}), flush=True)
sys.exit(1)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=0,
    )

    large_prompt = "P" * (256 * 1024)
    t, _ = db.enqueue_task(
        runner="codex",
        prompt=large_prompt,
        cwd=str(proj),
        mode="full",
        write_policy="host",
        session_id=sid,
        bus_dir=bus_dir,
    )
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None

    assert w._probe_wakeup.is_set() is False
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "quota_exhausted"
    assert w._probe_wakeup.is_set() is True


def test_r10_p1_1_running_project_path_probe_failure_does_not_block_other_projects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R10 P1-1: If a RUNNING project's volume fails case-sensitivity detection, other healthy projects MUST still be claimed."""
    root = config.canonicalize_path(tmp_path)
    proj_running = root / "proj_running"
    proj_healthy = root / "proj_healthy"
    bus_dir = root / "bus"
    for d in (proj_running, proj_healthy, bus_dir):
        d.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=str(proj_running), check=True)
    subprocess.run(["git", "init", "-q"], cwd=str(proj_healthy), check=True)
    db.init_db(bus_dir)

    t_run, _ = db.enqueue_task(runner="shell", prompt="echo run", cwd=str(proj_running), mode="workspace", bus_dir=bus_dir)
    c_run = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir)
    assert c_run is not None and c_run["id"] == t_run["id"]

    t_ok, _ = db.enqueue_task(runner="shell", prompt="echo ok", cwd=str(proj_healthy), mode="workspace", bus_dir=bus_dir)

    real_detect = config.detect_path_case_sensitivity
    run_str = str(proj_running)

    def _flaky_detect(p: str | Path) -> bool | None:
        if run_str in str(p):
            return None
        return real_detect(p)

    monkeypatch.setattr(config, "detect_path_case_sensitivity", _flaky_detect)

    claimed = db.claim_next_task(
        busy_write_cwds={str(proj_running)},
        allowed_runners=["shell"],
        bus_dir=bus_dir,
    )
    assert claimed is not None
    assert claimed["id"] == t_ok["id"]


def test_r10_p2_1_to_p2_4_codex_parser_and_broken_pipe_edge_cases(tmp_path: Path) -> None:
    """R10 P2-1..P2-4: Huge int ValueError -> protocol_error; exit 124 after protocol_error stays protocol_error; auth_error & rc=0 BrokenPipe preserve class and invalidate caps."""
    runner = CodexRunner(codex_bin="/usr/bin/true")

    # P2-3 + P2-4: 5000-digit integer JSON line -> protocol_error (no uncaught ValueError), and exit_code=124 stays protocol_error!
    p = runner.create_stream_parser()
    p.feed_line('{"n":' + ("9" * 5000) + "}\n", stream="stdout")
    parsed = p.finalize(exit_code=124, aux_files={}, prefer_error=True)
    assert parsed.protocol_valid is False
    assert parsed.error_code == "protocol_error"
    cls = runner.classify_failure(exit_code=124, parsed=parsed, stderr_tail="")
    assert cls.failure_class == "protocol_error"
    assert cls.retryable_startup is False

    # P2-1: auth_error sets invalidate_capabilities=True
    p_auth = runner.create_stream_parser()
    p_auth.feed_line(json.dumps({"type": "error", "message": "401 Unauthorized"}) + "\n", stream="stdout")
    cls_auth = runner.classify_failure(exit_code=1, parsed=p_auth.finalize(exit_code=1, aux_files={}, prefer_error=True), stderr_tail="")
    assert cls_auth.failure_class == "auth_error"
    assert cls_auth.invalidate_capabilities is True

    # P2-2: rc=0 + BrokenPipe + structured quota_exhausted -> preserves quota_exhausted & invalidates caps!
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    fake_codex = _make_script(
        root / "fake_codex_rc0_quota.py",
        """
import json, sys
print(json.dumps({"type": "error", "message": "quota exceeded"}), flush=True)
sys.exit(0)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=0,
    )
    t, _ = db.enqueue_task(runner="codex", prompt="X" * (256 * 1024), cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)
    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "quota_exhausted"
    assert w._probe_wakeup.is_set() is True


def test_r11_p1_1_token_usage_overflow_triggers_protocol_error_and_commits_cleanly(tmp_path: Path) -> None:
    """R11 P1-1: 4300-digit token sum overflow MUST fail protocol cleanly and never wedge task in running."""
    sid = str(uuid.uuid4())
    huge_nines = "9" * 4300

    # 1. Parser unit check: 4300 nines + 1 does not raise ValueError and fails protocol with usage=None.
    p = CodexStreamParser()
    p.feed_line(json.dumps({"type": "thread.started", "thread_id": sid}) + "\n", stream="stdout")
    p.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p.feed_line(
        '{"type":"turn.completed","usage":{"input_tokens":' + huge_nines + ',"output_tokens":1}}\n',
        stream="stdout",
    )
    parsed = p.finalize(exit_code=0, aux_files={})
    assert parsed.protocol_valid is False
    assert parsed.error_code == "protocol_error"
    assert parsed.token_usage is None

    # 2. Full Worker execution check: commits failed cleanly without wedging in running or retry queue.
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    fake_codex = _make_script(
        root / "fake_codex_huge_tokens.py",
        f"""
import json, sys
_ = sys.stdin.read()
sys.stdout.write(json.dumps({{"type": "thread.started", "thread_id": {sid!r}}}) + "\\n")
sys.stdout.write(json.dumps({{"type": "turn.started"}}) + "\\n")
sys.stdout.write('{{"type":"turn.completed","usage":{{"input_tokens":' + ('9' * 4300) + ',"output_tokens":1}}}}\\n')
sys.stdout.flush()
sys.exit(0)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=0,
    )
    t, _ = db.enqueue_task(runner="codex", prompt="huge tokens", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "protocol_error"
    assert row["token_usage"] is None
    assert w._terminal_retry_queue == []


def test_r11_p2_1_exit_124_with_structured_quota_error_and_broken_pipe_preserves_quota(tmp_path: Path) -> None:
    """R11 P2-1: Subprocess self-exiting 124 after emitting structured quota error + BrokenPipe preserves quota_exhausted."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    fake_codex = _make_script(
        root / "fake_codex_rc124_quota.py",
        """
import json, sys
print(json.dumps({"type": "error", "message": "quota exceeded"}), flush=True)
sys.exit(124)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=0,
    )
    t, _ = db.enqueue_task(runner="codex", prompt="Z" * (256 * 1024), cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    assert w._probe_wakeup.is_set() is False
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "quota_exhausted"
    assert w._probe_wakeup.is_set() is True


def test_r11_p2_2_broken_pipe_does_not_trust_stderr_fallback_classification(tmp_path: Path) -> None:
    """R11 P2-2: BrokenPipeError with unrecognized structured turn.failed MUST NOT trust stderr '401 Unauthorized'."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    fake_codex = _make_script(
        root / "fake_codex_stderr_spoof.py",
        """
import json, sys
print(json.dumps({"type": "turn.failed", "error": {"message": "invalid model"}}), flush=True)
print("401 Unauthorized", file=sys.stderr, flush=True)
sys.exit(1)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=0,
    )
    t, _ = db.enqueue_task(runner="codex", prompt="Q" * (256 * 1024), cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    assert w._probe_wakeup.is_set() is False
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "io_error"
    # P1 triggers a scoped post-launch quota refresh for the launched provider,
    # while spoofed stderr '401 Unauthorized' MUST NOT trigger an auth_error cooldown.
    assert w._probe_wakeup.is_set() is True
    assert w._probe_pending_providers == {"codex"}
    _, _, cooldowns, _ = db.get_routing_state(bus_dir=bus_dir)
    assert cooldowns == {}


def test_r12_p2_1_session_mismatch_blocks_startup_retry(tmp_path: Path) -> None:
    """R12 P2-1: Resumed session emitting mismatched thread_id + transient error MUST NOT retry."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    sid_a = str(uuid.uuid4())
    sid_b = str(uuid.uuid4())
    db.register_session_binding(sid_a, "codex", db.resolve_project_root(proj), policy_domain="host", bus_dir=bus_dir)
    count_file = root / "r12_p2_1_count.txt"

    fake_codex = _make_script(
        root / "fake_codex_mismatch_retry.py",
        f"""
import json, sys
from pathlib import Path
_ = sys.stdin.read()
cf = Path({str(count_file)!r})
n = len(cf.read_text()) if cf.exists() else 0
cf.write_text("x" * (n + 1))
if n == 0:
    print(json.dumps({{"type": "thread.started", "thread_id": {sid_b!r}}}), flush=True)
    print(json.dumps({{"type": "turn.failed", "error": {{"message": "connection refused"}}}}), flush=True)
    sys.exit(124)
print(json.dumps({{"type": "thread.started", "thread_id": {sid_a!r}}}), flush=True)
print(json.dumps({{"type": "turn.started"}}), flush=True)
print(json.dumps({{"type": "turn.completed"}}), flush=True)
sys.exit(0)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=2,
        startup_retry_delay=0.01,
    )
    t, _ = db.enqueue_task(
        runner="codex",
        prompt="continue",
        cwd=str(proj),
        mode="full",
        write_policy="host",
        session_id=sid_a,
        bus_dir=bus_dir,
    )
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "protocol_error"
    assert count_file.read_text(encoding="utf-8") == "x"


def test_r12_p2_2_explicit_null_token_usage_fails_protocol() -> None:
    """R12 P2-2: Explicit null in turn.completed usage MUST fail protocol_error (while omitted key defaults to 0)."""
    sid = str(uuid.uuid4())

    p_null = CodexStreamParser()
    p_null.feed_line(json.dumps({"type": "thread.started", "thread_id": sid}) + "\n", stream="stdout")
    p_null.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p_null.feed_line(
        json.dumps({"type": "turn.completed", "usage": {"input_tokens": None, "output_tokens": 3}}) + "\n",
        stream="stdout",
    )
    res_null = p_null.finalize(exit_code=0, aux_files={})
    assert res_null.protocol_valid is False
    assert res_null.error_code == "protocol_error"
    assert res_null.token_usage is None

    # Missing optional key (cached_input_tokens omitted) still succeeds cleanly.
    p_ok = CodexStreamParser()
    p_ok.feed_line(json.dumps({"type": "thread.started", "thread_id": sid}) + "\n", stream="stdout")
    p_ok.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p_ok.feed_line(
        json.dumps({"type": "turn.completed", "usage": {"input_tokens": 2, "output_tokens": 3}}) + "\n",
        stream="stdout",
    )
    res_ok = p_ok.finalize(exit_code=0, aux_files={})
    assert res_ok.protocol_valid is True
    assert res_ok.token_usage == {"input_tokens": 2, "output_tokens": 3, "cache_read_tokens": 0, "total_tokens": 5}


def test_r12_p2_3_oversized_leading_spaces_jsonl_line_fails_protocol_in_worker(tmp_path: Path) -> None:
    """R12 P2-3: >2 MiB stdout line with >=4096 leading spaces MUST still fail protocol via out-of-band truncation flag."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    sid = str(uuid.uuid4())
    fake_codex = _make_script(
        root / "fake_codex_padded_oversized.py",
        f"""
import json, sys
_ = sys.stdin.read()
sys.stdout.write(json.dumps({{"type": "thread.started", "thread_id": {sid!r}}}) + "\\n")
sys.stdout.write(json.dumps({{"type": "turn.started"}}) + "\\n")
sys.stdout.write((" " * 5000) + '{{"type":"turn.failed","error":{{"message":"' + ("E" * (2 * 1024 * 1024 + 100)) + '"}}}}\\n')
sys.stdout.write(json.dumps({{"type": "turn.completed"}}) + "\\n")
sys.stdout.flush()
sys.exit(0)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=0,
    )
    t, _ = db.enqueue_task(runner="codex", prompt="padded", cwd=str(proj), mode="full", write_policy="host", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "protocol_error"


def test_r13_p2_1_incomplete_stream_session_mismatch_blocks_retry(tmp_path: Path) -> None:
    """R13 P2-1: Resumed session emitting mismatched thread_id + incomplete stream + transient stderr MUST NOT retry."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    sid_a = str(uuid.uuid4())
    sid_b = str(uuid.uuid4())
    db.register_session_binding(sid_a, "codex", db.resolve_project_root(proj), policy_domain="host", bus_dir=bus_dir)
    count_file = root / "r13_p2_1_count.txt"

    fake_codex = _make_script(
        root / "fake_codex_incomplete_mismatch.py",
        f"""
import json, sys
from pathlib import Path
_ = sys.stdin.read()
cf = Path({str(count_file)!r})
n = len(cf.read_text()) if cf.exists() else 0
cf.write_text("x" * (n + 1))
if n == 0:
    print(json.dumps({{"type": "thread.started", "thread_id": {sid_b!r}}}), flush=True)
    print("connection refused", file=sys.stderr, flush=True)
    sys.exit(1)
print(json.dumps({{"type": "thread.started", "thread_id": {sid_a!r}}}), flush=True)
print(json.dumps({{"type": "turn.started"}}), flush=True)
print(json.dumps({{"type": "turn.completed"}}), flush=True)
sys.exit(0)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=2,
        startup_retry_delay=0.01,
    )
    t, _ = db.enqueue_task(
        runner="codex",
        prompt="continue",
        cwd=str(proj),
        mode="full",
        write_policy="host",
        session_id=sid_a,
        bus_dir=bus_dir,
    )
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "protocol_error"
    assert count_file.read_text(encoding="utf-8") == "x"


def test_r13_p2_2_buffered_pipe_throughput_handles_8mb_fast(tmp_path: Path) -> None:
    """R13 P2-2: Buffered stdout pipe drains 8 MiB of normal output well within a 2s task timeout."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    sid = str(uuid.uuid4())
    fake_codex = _make_script(
        root / "fake_codex_8mb_stream.py",
        f"""
import json, sys
_ = sys.stdin.read()
sys.stdout.write(("x" * 1023 + "\\n") * 8192)
sys.stdout.write(json.dumps({{"type": "thread.started", "thread_id": {sid!r}}}) + "\\n")
sys.stdout.write(json.dumps({{"type": "turn.started"}}) + "\\n")
sys.stdout.write(json.dumps({{"type": "turn.completed"}}) + "\\n")
sys.stdout.flush()
sys.exit(0)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=0,
    )
    t, _ = db.enqueue_task(
        runner="codex",
        prompt="throughput",
        cwd=str(proj),
        mode="full",
        write_policy="host",
        timeout_seconds=2,
        bus_dir=bus_dir,
    )
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "done"
    assert row["failure_class"] == "ok"


def test_r14_p2_1_session_mismatch_beats_broken_pipe_and_quota_error(tmp_path: Path) -> None:
    """R14 P2-1: Confirmed session_id mismatch MUST classify as protocol_error even on stdin BrokenPipeError."""
    proj, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = config.canonicalize_path(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus_dir)

    sid_a = str(uuid.uuid4())
    sid_b = str(uuid.uuid4())
    db.register_session_binding(sid_a, "codex", db.resolve_project_root(proj), policy_domain="host", bus_dir=bus_dir)

    fake_codex = _make_script(
        root / "fake_codex_mismatch_broken_pipe.py",
        f"""
import json, sys
sys.stdin.close()
print(json.dumps({{"type": "thread.started", "thread_id": {sid_b!r}}}), flush=True)
print(json.dumps({{"type": "error", "message": "quota exceeded"}}), flush=True)
sys.exit(1)
""",
    )
    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    w = worker.GCmcpWorker(
        config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(
            default_policy="host",
            max_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(root),),
            host_allowed_roots=(str(root),),
        ),
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
        startup_retry_max=1,
        startup_retry_delay=0.01,
    )
    t, _ = db.enqueue_task(
        runner="codex",
        prompt="Z" * (256 * 1024),
        cwd=str(proj),
        mode="full",
        write_policy="host",
        session_id=sid_a,
        bus_dir=bus_dir,
    )
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)

    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "protocol_error"
    # P1 triggers a scoped post-launch quota refresh for the launched provider,
    # while ignored 'quota exceeded' MUST NOT record a quota_exhausted cooldown.
    assert w._probe_wakeup.is_set() is True
    assert w._probe_pending_providers == {"codex"}
    _, _, cooldowns, _ = db.get_routing_state(bus_dir=bus_dir)
    assert cooldowns == {}





