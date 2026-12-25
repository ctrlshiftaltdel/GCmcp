"""Regression tests for all PR #1 Codex blind-review findings (P0-1 through P2-4)."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import threading
import time
import uuid

import pytest

from gcmcp import config, db, isolation, worker
from gcmcp.runners import RunnerRegistry, build_default_registry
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
from gcmcp.runners import codex as codex_mod
from gcmcp.runners.codex import CodexRunner, CodexStreamParser
from gcmcp.runners.shell import ShellRunner, ShellStreamParser


def _make_script(path: Path, body: str) -> Path:
    path.write_text(f"#!/usr/bin/env python3\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _make_dirs(tmp_path: Path) -> tuple[Path, Path, Path, Path, Path]:
    root = Path(os.path.realpath(str(tmp_path)))
    proj_a = root / "proj_a"
    proj_b = root / "proj_b"
    bus_dir = root / "bus"
    codex_src = root / "dot_codex"
    codex_home_root = root / "codex_home_buckets"
    for d in (proj_a, proj_b, bus_dir, codex_src, codex_home_root):
        d.mkdir(parents=True, exist_ok=True)
    (codex_src / "auth.json").write_text('{"token": "secret"}\n', encoding="utf-8")
    (codex_src / "config.toml").write_text('model = "gpt-6.3-astra"\n', encoding="utf-8")
    return proj_a, proj_b, bus_dir, codex_src, codex_home_root


def test_p0_1_isolation_from_env_never_implicitly_enables_host(monkeypatch: pytest.MonkeyPatch) -> None:
    """P0-1: GCMCP_ALLOW_HOST_POLICY unset MUST NOT implicitly enable host even when default/max is host."""
    monkeypatch.delenv("GCMCP_ALLOW_HOST_POLICY", raising=False)
    monkeypatch.setenv("GCMCP_DEFAULT_WRITE_POLICY", "host")
    monkeypatch.setenv("GCMCP_MAX_WRITE_POLICY", "host")
    cfg = isolation.IsolationConfig.from_env()
    assert cfg.allow_host_policy is False
    with pytest.raises(isolation.IsolationError, match="GCMCP_ALLOW_HOST_POLICY"):
        isolation.validate_config(cfg)


def test_p0_3_session_binding_conflict_does_not_wedge_running(tmp_path: Path) -> None:
    """P0-3: SessionBindingConflictError during terminal commit falls back to failed without wedging in running."""
    proj_a, proj_b, bus_dir, _, _ = _make_dirs(tmp_path)
    db.init_db(bus_dir)
    sid = str(uuid.uuid4())
    db.register_session_binding(sid, "codex", str(proj_b), policy_domain="restricted", bus_dir=bus_dir)

    t1, _ = db.enqueue_task(runner="codex", prompt="p1", cwd=str(proj_a), mode="read_only", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None and claimed["id"] == t1["id"]

    w = worker.GCmcpWorker(config.WorkerConfig(bus_dir=bus_dir))
    ok = w._commit_terminal_with_retry(
        {
            "task_id": t1["id"],
            "status": "done",
            "exit_code": 0,
            "summary": "should conflict",
            "session_id": sid,
            "git_diff_stat": None,
            "token_usage": None,
            "denied_actions": None,
            "failure_class": "ok",
            "effective_write_policy": "readonly",
            "policy_domain": "restricted",
        }
    )
    assert ok is True
    row = db.get_task(t1["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "protocol_error"
    assert row["session_id"] is None
    assert "conflict" in (row["summary"] or "").lower()
    assert w._terminal_retry_queue == []


def test_p1_1_codex_stream_parser_strict_fsm_rejects_illegal_sequences() -> None:
    """P1-1: Strict FSM rejects invalid UUID, duplicate/conflicting thread.started, out-of-order turn.completed, and post-terminal events."""
    sid1 = str(uuid.uuid4())
    sid2 = str(uuid.uuid4())

    p1 = CodexStreamParser()
    p1.feed_line(json.dumps({"type": "thread.started", "thread_id": "not-a-uuid"}) + "\n", stream="stdout")
    assert p1.finalize(exit_code=0, aux_files={}).protocol_valid is False

    p2 = CodexStreamParser()
    p2.feed_line(json.dumps({"type": "thread.started", "thread_id": sid1}) + "\n", stream="stdout")
    p2.feed_line(json.dumps({"type": "thread.started", "thread_id": sid2}) + "\n", stream="stdout")
    assert p2.finalize(exit_code=0, aux_files={}).protocol_valid is False

    p3 = CodexStreamParser()
    p3.feed_line(json.dumps({"type": "thread.started", "thread_id": sid1}) + "\n", stream="stdout")
    p3.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p3.feed_line(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 1, "output_tokens": 1}}) + "\n", stream="stdout")
    p3.feed_line(json.dumps({"type": "turn.failed", "error": {"message": "late fail"}}) + "\n", stream="stdout")
    assert p3.finalize(exit_code=0, aux_files={}).protocol_valid is False

    p4 = CodexStreamParser()
    p4.feed_line(json.dumps({"type": "thread.started", "thread_id": sid1}) + "\n", stream="stdout")
    p4.feed_line(json.dumps({"type": "turn.completed"}) + "\n", stream="stdout")
    assert p4.finalize(exit_code=0, aux_files={}).protocol_valid is False


def test_p1_1_worker_resume_missing_thread_started_fails(tmp_path: Path) -> None:
    """P1-1: Resuming a protocol-aware runner that omits thread.started MUST fail with protocol_error."""
    proj_a, _, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = Path(os.path.realpath(str(tmp_path)))
    subprocess.run(["git", "init", "-q"], cwd=str(proj_a), check=True)
    db.init_db(bus_dir)
    sid = str(uuid.uuid4())
    db.register_session_binding(sid, "codex", str(proj_a), policy_domain="host", bus_dir=bus_dir)

    fake_codex = _make_script(
        root / "fake_codex_no_thread.py",
        """
import json, sys
_ = sys.stdin.read()
print(json.dumps({"type": "turn.started"}), flush=True)
print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 1, "output_tokens": 1}}), flush=True)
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
        config.WorkerConfig(bus_dir=bus_dir, max_agent_workers=1, max_shell_workers=1),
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
        prompt="resume without thread.started",
        cwd=str(proj_a),
        mode="full",
        write_policy="host",
        session_id=sid,
        bus_dir=bus_dir,
    )
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    w.execute_task(claimed)
    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["status"] == "failed"
    assert row["failure_class"] == "protocol_error"


def test_p1_2_set_task_runtime_meta_ignores_terminal_tasks(tmp_path: Path) -> None:
    """P1-2: Late set_task_runtime_meta calls on terminal tasks MUST NOT modify task or session_bindings."""
    proj_a, _, bus_dir, _, _ = _make_dirs(tmp_path)
    db.init_db(bus_dir)
    t, _ = db.enqueue_task(runner="codex", prompt="p", cwd=str(proj_a), mode="read_only", bus_dir=bus_dir)
    claimed = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus_dir)
    assert claimed is not None
    db.complete_task(task_id=t["id"], status="done", exit_code=0, summary="ok", bus_dir=bus_dir)

    late_sid = str(uuid.uuid4())
    db.set_task_runtime_meta(
        t["id"],
        live_activity="late noise",
        session_id=late_sid,
        runner="codex",
        project_root=str(proj_a),
        policy_domain="restricted",
        bus_dir=bus_dir,
    )
    row = db.get_task(t["id"], bus_dir=bus_dir)
    assert row is not None
    assert row["session_id"] is None
    assert row["live_activity"] is None
    with pytest.raises(ValueError, match="Unknown or unbound"):
        db.validate_session_binding(late_sid, "codex", str(proj_a), bus_dir=bus_dir)


def test_p1_3_multibyte_utf8_byte_cap_and_bounded_message_aggregation() -> None:
    """P1-3: Binary stream reader enforces raw byte cap on 4-byte UTF-8 and parser bounds aggregated message buffers."""
    payload = ("🚀" * 300).encode("utf-8") + b"\nok\n"
    lines = list(worker._iter_bounded_lines_bytes(io.BytesIO(payload), max_bytes=1024))
    assert len(lines) == 2
    assert "line truncated" in lines[0]
    assert lines[1] == "ok\n"

    p = CodexStreamParser()
    sid = str(uuid.uuid4())
    p.feed_line(json.dumps({"type": "thread.started", "thread_id": sid}) + "\n", stream="stdout")
    p.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    chunk = "A" * 50000
    for _ in range(5):
        p.feed_line(
            json.dumps({"type": "item.completed", "item": {"type": "agent_message", "phase": "final_answer", "text": chunk}}) + "\n",
            stream="stdout",
        )
    p.feed_line(json.dumps({"type": "turn.completed"}) + "\n", stream="stdout")
    res = p.finalize(exit_code=0, aux_files={})
    assert len(res.summary) <= codex_mod.MAX_STREAM_BUFFER_CHARS + 64


def test_p1_4_legacy_phase1_session_bindings_migration_backfill_and_fail_closed(tmp_path: Path) -> None:
    """P1-4: Migrating a Phase 1 DB without policy_domain backfills host/restricted/unknown and fails closed on unknown."""
    bus_dir = tmp_path / "legacy_bus"
    bus_dir.mkdir()
    proj = str(tmp_path / "proj")
    db_file = db.get_db_path(bus_dir)

    sid_host = str(uuid.uuid4())
    sid_rest = str(uuid.uuid4())
    sid_unknown = str(uuid.uuid4())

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
        INSERT INTO tasks (id, runner, prompt, cwd, project_root, session_id, effective_write_policy, status, created_at, started_at)
        VALUES
            ('task_1700000000_00000101', 'agy', 'h', '{proj}', '{proj}', '{sid_host}', 'host', 'done', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00'),
            ('task_1700000000_00000102', 'agy', 'r', '{proj}', '{proj}', '{sid_rest}', 'workspace', 'done', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00');
        INSERT INTO session_bindings (session_id, runner, project_root, created_at)
        VALUES
            ('{sid_host}', 'agy', '{proj}', '2026-01-01T00:00:00+00:00'),
            ('{sid_rest}', 'agy', '{proj}', '2026-01-01T00:00:00+00:00'),
            ('{sid_unknown}', 'agy', '{proj}', '2026-01-01T00:00:00+00:00');
        """
    )
    conn.commit()
    conn.close()

    db.init_db(bus_dir)

    db.validate_session_binding(sid_host, "agy", proj, policy_domain="host", bus_dir=bus_dir)
    db.validate_session_binding(sid_rest, "agy", proj, policy_domain="restricted", bus_dir=bus_dir)
    with pytest.raises(ValueError, match="unknown/ambiguous policy_domain"):
        db.validate_session_binding(sid_unknown, "agy", proj, policy_domain="restricted", bus_dir=bus_dir)
    with pytest.raises(ValueError, match="unknown/ambiguous policy_domain"):
        db.validate_session_binding(sid_unknown, "agy", proj, policy_domain="host", bus_dir=bus_dir)


def test_p1_5_cross_pool_writer_anti_starvation(tmp_path: Path) -> None:
    """P1-5: A pending agent writer on project P blocks a later shell read_only task even when claiming shell pool only."""
    bus_dir = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    db.init_db(bus_dir)

    t_r1, _ = db.enqueue_task(runner="shell", prompt="pwd", cwd=str(proj), read_only=True, bus_dir=bus_dir)
    c_r1 = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir)
    assert c_r1 is not None and c_r1["id"] == t_r1["id"]

    t_w, _ = db.enqueue_task(runner="codex", prompt="edit", cwd=str(proj), mode="workspace", bus_dir=bus_dir)
    t_r2, _ = db.enqueue_task(runner="shell", prompt="ls", cwd=str(proj), read_only=True, bus_dir=bus_dir)

    assert db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir) is None

    db.complete_task(task_id=t_r1["id"], status="done", exit_code=0, summary="ok", bus_dir=bus_dir)
    c_w = db.claim_next_task(allowed_runners=["codex", "shell"], bus_dir=bus_dir)
    assert c_w is not None and c_w["id"] == t_w["id"]
    assert db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir) is None
    db.complete_task(task_id=t_w["id"], status="done", exit_code=0, summary="ok", bus_dir=bus_dir)
    c_r2 = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus_dir)
    assert c_r2 is not None and c_r2["id"] == t_r2["id"]


def test_p1_6_stale_bucket_symlinks_cleaned_when_source_disappears(tmp_path: Path) -> None:
    """P1-6: If auth.json or config.toml is removed from codex_source_dir, bucket symlink is cleaned up."""
    proj_a, _, bus_dir, codex_src, codex_home_root = _make_dirs(tmp_path)
    root = Path(os.path.realpath(str(tmp_path)))
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allow_host_policy=False,
        allowed_project_roots=(str(root),),
    )
    runner = CodexRunner(
        codex_bin="/usr/bin/true",
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    t = TaskSpec(
        task_id="task_1700000000_00000091",
        runner="codex",
        prompt="hi",
        cwd=str(proj_a),
        project_root=str(proj_a),
        mode="read_only",
    )
    p = isolation.resolve_execution_policy(t, iso_cfg)
    tmp_dir = root / "tmp_run"
    tmp_dir.mkdir()
    base_env = dict(os.environ)
    plan1 = runner.plan_preparation(t, p, tmp_dir, base_env)
    runner.prepare_runtime_state(plan1)
    b1 = runner.build_command(t, p, tmp_dir, plan1)
    bucket = Path(b1.env_overrides["CODEX_HOME"])
    assert (bucket / "config.toml").is_symlink()

    (codex_src / "config.toml").unlink()
    plan2 = runner.plan_preparation(t, p, tmp_dir, base_env)
    runner.prepare_runtime_state(plan2)
    runner.build_command(t, p, tmp_dir, plan2)
    assert not (bucket / "config.toml").exists() and not (bucket / "config.toml").is_symlink()


def test_p2_1_classify_failure_prioritizes_structured_error_over_stderr() -> None:
    """P2-1: Structured JSONL error (401 auth) beats stderr noise (rate limit) and normal prose never triggers retry."""
    runner = CodexRunner(codex_bin="/usr/bin/true")
    p = runner.create_stream_parser()
    sid = str(uuid.uuid4())
    p.feed_line(json.dumps({"type": "thread.started", "thread_id": sid}) + "\n", stream="stdout")
    p.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p.feed_line(json.dumps({"type": "turn.failed", "error": {"message": "401 Unauthorized: invalid api key"}}) + "\n", stream="stdout")
    parsed = p.finalize(exit_code=1, aux_files={}, prefer_error=True)
    cls = runner.classify_failure(exit_code=1, parsed=parsed, stderr_tail="WARN: HTTP 429 rate limit retry")
    assert cls.failure_class == "auth_error"
    assert cls.retryable_startup is False

    parsed_prose = ParsedRunResult(
        summary="The server returned connection reset by peer when I tested it.",
        terminal_state="incomplete",
        protocol_valid=False,
        side_effects_started=False,
        structured_error=None,
    )
    cls_prose = runner.classify_failure(exit_code=1, parsed=parsed_prose, stderr_tail="fatal internal bug")
    assert cls_prose.failure_class == "protocol_error"
    assert cls_prose.retryable_startup is False


def test_p2_2_build_command_validates_policy_before_creating_bucket(tmp_path: Path) -> None:
    """P2-2: build_command rejects illegal (mode='read_only', effective_write_policy='host') BEFORE creating bucket dir."""
    proj_a, _, bus_dir, codex_src, _ = _make_dirs(tmp_path)
    fresh_buckets = tmp_path / "fresh_buckets"
    runner = CodexRunner(
        codex_bin="/usr/bin/true",
        codex_home_root=fresh_buckets,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    t = TaskSpec(
        task_id="task_1700000000_00000092",
        runner="codex",
        prompt="bad combo",
        cwd=str(proj_a),
        project_root=str(proj_a),
        mode="read_only",
    )
    bad_policy = ResolvedExecutionPolicy(
        mode="read_only",
        effective_write_policy="host",
        approval_mode="default",
        mutex_exempt=True,
        project_root=proj_a,
        cwd=proj_a,
    )
    with pytest.raises(isolation.IsolationError, match="read_only"):
        runner.plan_preparation(t, bad_policy, tmp_path, dict(os.environ))
    assert not fresh_buckets.exists()


def test_p2_3_build_default_registry_forwards_bus_dir(tmp_path: Path) -> None:
    """P2-3: build_default_registry(bus_dir=...) passes bus_dir through to CodexRunner."""
    custom_bus = tmp_path / "custom_bus"
    reg = build_default_registry(bus_dir=custom_bus)
    codex_r = reg.get("codex")
    assert isinstance(codex_r, CodexRunner)
    assert codex_r._bus_dir() == custom_bus


def test_p2_4_worker_real_concurrent_two_readers_and_side_effect_retry_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2-4: (a) Real Worker runs two read_only tasks on the SAME project concurrently; (b) Worker enforces side_effects_started guard even when runner returns retryable_startup=True."""
    monkeypatch.setattr(isolation, "check_isolation_backend_ready", lambda *a, **kw: None)
    monkeypatch.setattr(isolation, "wrap_command_with_isolation", lambda argv, **kw: (list(argv), ""))
    proj_a, _, bus_dir, _, _ = _make_dirs(tmp_path)
    root = Path(os.path.realpath(str(tmp_path)))
    subprocess.run(["git", "init", "-q"], cwd=str(proj_a), check=True)

    rendezvous_dir = root / "rendezvous"
    rendezvous_dir.mkdir()
    fake_reader = _make_script(
        root / "fake_reader.py",
        f"""
import os, sys, time
tag = sys.stdin.read().strip()
other = "B" if tag == "A" else "A"
rdir = {str(rendezvous_dir)!r}
with open(os.path.join(rdir, tag), "w") as f:
    f.write("here")
deadline = time.monotonic() + 3.0
while time.monotonic() < deadline:
    if os.path.exists(os.path.join(rdir, other)):
        print("OVERLAP_OK_" + tag, flush=True)
        sys.exit(0)
    time.sleep(0.02)
print("NO_OVERLAP_" + tag, file=sys.stderr, flush=True)
sys.exit(1)
""",
    )

    class _ConcurrentReaderRunner:
        name = "reader"
        pool_type: PoolType = "agent"

        def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
            return None

        def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
            return RunnerCapabilities(name=self.name, available=True)

        def sensitive_paths(self, env):
            return ()

        def plan_preparation(self, task: TaskSpec, policy: ResolvedExecutionPolicy, task_tmp_dir: Path, env) -> RunnerPreparationPlan:
            return RunnerPreparationPlan(sandbox_write_spec=SandboxWriteSpec(), sensitive_paths=(), child_env=dict(env))

        def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
            pass

        def build_command(self, task: TaskSpec, policy: ResolvedExecutionPolicy, task_tmp_dir: Path, plan: RunnerPreparationPlan) -> BuiltCommand:
            return BuiltCommand(argv=[str(fake_reader)], stdin_data=task.prompt)

        def create_stream_parser(self) -> ShellStreamParser:
            return ShellStreamParser()

        def classify_failure(self, *, exit_code: int | None, parsed: ParsedRunResult, stderr_tail: str) -> FailureClassification:
            return FailureClassification(failure_class="ok" if exit_code == 0 else "runtime_error")

    retry_counter = root / "retry_guard_count.txt"
    fake_side_effect = _make_script(
        root / "fake_se.py",
        f"""
with open({str(retry_counter)!r}, "a") as f:
    f.write("1\\n")
import sys
sys.exit(1)
""",
    )

    class _AlwaysRetryableSideEffectParser(ShellStreamParser):
        def finalize(self, *, exit_code: int | None, aux_files: dict[str, Path], prefer_error: bool = False) -> ParsedRunResult:
            return ParsedRunResult(
                summary="failed after side effects",
                side_effects_started=True,
                terminal_state="failed",
                protocol_valid=True,
            )

    class _AlwaysRetryableRunner:
        name = "se_guard"
        pool_type: PoolType = "agent"

        def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
            return None

        def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
            return RunnerCapabilities(name=self.name, available=True)

        def sensitive_paths(self, env):
            return ()

        def plan_preparation(self, task: TaskSpec, policy: ResolvedExecutionPolicy, task_tmp_dir: Path, env) -> RunnerPreparationPlan:
            return RunnerPreparationPlan(sandbox_write_spec=SandboxWriteSpec(), sensitive_paths=(), child_env=dict(env))

        def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
            pass

        def build_command(self, task: TaskSpec, policy: ResolvedExecutionPolicy, task_tmp_dir: Path, plan: RunnerPreparationPlan) -> BuiltCommand:
            return BuiltCommand(argv=[str(fake_side_effect)])

        def create_stream_parser(self) -> _AlwaysRetryableSideEffectParser:
            return _AlwaysRetryableSideEffectParser()

        def classify_failure(self, *, exit_code: int | None, parsed: ParsedRunResult, stderr_tail: str) -> FailureClassification:
            return FailureClassification(failure_class="startup_error", retryable_startup=True)

    wcfg = config.WorkerConfig(
        bus_dir=bus_dir,
        wake_mode="auto",
        fallback_scan_seconds=1.0,
        heartbeat_interval=0.2,
        capabilities_interval=60.0,
        max_agent_workers=2,
        max_shell_workers=1,
    )
    icfg = isolation.IsolationConfig(
        default_policy="host",
        max_policy="host",
        allow_host_policy=True,
        allowed_project_roots=(str(root),),
        host_allowed_roots=(str(root),),
    )
    w = worker.GCmcpWorker(
        wcfg,
        isolation_config=icfg,
        registry=RunnerRegistry([ShellRunner(), _ConcurrentReaderRunner(), _AlwaysRetryableRunner()]),
        startup_retry_max=2,
        startup_retry_delay=0.05,
        shutdown_grace_seconds=1.0,
    )
    th = threading.Thread(target=w.run_forever, daemon=True)
    th.start()
    try:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and db.read_capabilities(bus_dir=bus_dir) is None:
            time.sleep(0.02)

        def _wait(tid: str) -> dict:
            dl = time.monotonic() + 6.0
            while time.monotonic() < dl:
                row = db.get_task(tid, bus_dir=bus_dir)
                if row and row["status"] in db.TERMINAL_STATUSES:
                    return row
                time.sleep(0.03)
            raise AssertionError(f"Task {tid} did not finish")

        t_a, _ = db.enqueue_task(runner="reader", prompt="A", cwd=str(proj_a), mode="read_only", bus_dir=bus_dir)
        t_b, _ = db.enqueue_task(runner="reader", prompt="B", cwd=str(proj_a), mode="read_only", bus_dir=bus_dir)
        r_a = _wait(t_a["id"])
        r_b = _wait(t_b["id"])
        assert r_a["status"] == "done" and "OVERLAP_OK_A" in (r_a["summary"] or "")
        assert r_b["status"] == "done" and "OVERLAP_OK_B" in (r_b["summary"] or "")

        t_se, _ = db.enqueue_task(runner="se_guard", prompt="go", cwd=str(proj_a), mode="full", write_policy="host", bus_dir=bus_dir)
        r_se = _wait(t_se["id"])
        assert r_se["status"] == "failed"
        assert len(retry_counter.read_text(encoding="utf-8").splitlines()) == 1
    finally:
        w.stop()
        th.join(timeout=5.0)
