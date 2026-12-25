"""Comprehensive Phase 2 tests for CodexRunner, bucketed CODEX_HOME, RW/session locks, and Worker protocol checks."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import threading
import time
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
    SandboxWriteSpec,
    TaskSpec,
)
from gcmcp.runners.codex import CodexRunner, CodexStreamParser
from gcmcp.runners.shell import ShellRunner, ShellStreamParser


def _can_run_sandbox_exec() -> bool:
    if sys.platform != "darwin":
        return False
    proc = subprocess.run(
        ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def _make_fake_codex_script(path: Path, body: str) -> Path:
    path.write_text(f"#!/usr/bin/env python3\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _make_codex_env_dirs(tmp_path: Path) -> tuple[Path, Path, Path, Path, Path]:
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


# --- T01, T02, T03, T04, T05: Bucketed CODEX_HOME & SBPL / Seatbelt Isolation ---


def test_codex_bucket_isolation_domain_split_and_overlap_rejection(tmp_path: Path) -> None:
    """T01-T05: Verify bucket paths split by (domain, project_root_hash), deny_literals in SBPL, and overlap rejection."""
    proj_a, proj_b, bus_dir, codex_src, codex_home_root = _make_codex_env_dirs(tmp_path)
    root = Path(os.path.realpath(str(tmp_path)))
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="host",
        allow_host_policy=True,
        allow_auto_approval=True,
        allowed_project_roots=(str(root),),
        host_allowed_roots=(str(root),),
    )

    runner = CodexRunner(
        codex_bin="/usr/bin/true",
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )

    t_a_ro = TaskSpec(
        task_id="task_1700000000_00000001",
        runner="codex",
        prompt="audit A",
        cwd=str(proj_a),
        project_root=str(proj_a),
        mode="read_only",
    )
    t_b_ro = TaskSpec(
        task_id="task_1700000000_00000002",
        runner="codex",
        prompt="audit B",
        cwd=str(proj_b),
        project_root=str(proj_b),
        mode="read_only",
    )
    t_a_host = TaskSpec(
        task_id="task_1700000000_00000003",
        runner="codex",
        prompt="edit A",
        cwd=str(proj_a),
        project_root=str(proj_a),
        mode="full",
        write_policy="host",
    )

    p_a_ro = isolation.resolve_execution_policy(t_a_ro, iso_cfg)
    p_b_ro = isolation.resolve_execution_policy(t_b_ro, iso_cfg)
    p_a_host = isolation.resolve_execution_policy(t_a_host, iso_cfg)

    tmp_dir = root / "tmp_run"
    tmp_dir.mkdir()
    base_env = dict(os.environ)
    plan_a_ro = runner.plan_preparation(t_a_ro, p_a_ro, tmp_dir, base_env)
    runner.prepare_runtime_state(plan_a_ro)
    built_a_ro = runner.build_command(t_a_ro, p_a_ro, tmp_dir, plan_a_ro)

    plan_b_ro = runner.plan_preparation(t_b_ro, p_b_ro, tmp_dir, base_env)
    runner.prepare_runtime_state(plan_b_ro)
    built_b_ro = runner.build_command(t_b_ro, p_b_ro, tmp_dir, plan_b_ro)

    plan_a_host = runner.plan_preparation(t_a_host, p_a_host, tmp_dir, base_env)
    runner.prepare_runtime_state(plan_a_host)
    built_a_host = runner.build_command(t_a_host, p_a_host, tmp_dir, plan_a_host)

    bucket_a_ro = Path(built_a_ro.env_overrides["CODEX_HOME"])
    bucket_b_ro = Path(built_b_ro.env_overrides["CODEX_HOME"])
    bucket_a_host = Path(built_a_host.env_overrides["CODEX_HOME"])

    # T03 & T04: Distinct buckets per project and per policy_domain.
    assert bucket_a_ro != bucket_b_ro
    assert bucket_a_ro != bucket_a_host
    assert "/restricted/" in str(bucket_a_ro)
    assert "/host/" in str(bucket_a_host)
    assert (bucket_a_ro / "auth.json").is_symlink()
    assert (bucket_a_ro / "config.toml").is_symlink()

    # T01 & T02: SBPL allows bucket subpath, explicitly denies auth.json & config.toml literals, and never allows ~/.codex.
    protected = isolation.build_protected_paths(
        bus_dir=bus_dir,
        runners=[runner],
        allowed_project_roots=iso_cfg.allowed_project_roots,
    )
    task_tmp, identity = isolation.create_private_task_tmp(bus_dir, t_a_ro.task_id)
    try:
        sbpl = isolation.build_sbpl_profile(
            policy=p_a_ro.effective_write_policy,
            project_root=p_a_ro.project_root,
            task_tmp_dir=task_tmp,
            bus_dir=bus_dir,
            runner_write_spec=plan_a_ro.sandbox_write_spec,
            protected=protected,
        )
        allow_pos = sbpl.index(f'(allow file-write* (subpath "{bucket_a_ro}"))')
        deny_auth_pos = sbpl.index(f'(deny file-write* (literal "{bucket_a_ro / "auth.json"}"))')
        deny_cfg_pos = sbpl.index(f'(deny file-write* (literal "{bucket_a_ro / "config.toml"}"))')
        deny_src_auth_pos = sbpl.index(f'(deny file-write* (literal "{codex_src / "auth.json"}"))')
        deny_src_cfg_pos = sbpl.index(f'(deny file-write* (literal "{codex_src / "config.toml"}"))')
        assert deny_auth_pos > allow_pos
        assert deny_cfg_pos > allow_pos
        assert deny_src_auth_pos > allow_pos
        assert deny_src_cfg_pos > allow_pos
        assert f'(allow file-write* (subpath "{codex_src}"))' not in sbpl
        assert str(bucket_b_ro) not in sbpl
    finally:
        isolation.cleanup_private_task_tmp(bus_dir, t_a_ro.task_id, identity)

    # T05: Overlapping GCMCP_CODEX_HOME with bus_dir, project_root, or ~/.codex MUST fail closed with ZERO writes!
    for bad_root in (bus_dir, bus_dir / "nested", proj_a, codex_src, codex_src / "sub"):
        bad_runner = CodexRunner(
            codex_bin="/usr/bin/true",
            codex_home_root=bad_root,
            codex_source_dir=codex_src,
            bus_dir=bus_dir,
        )
        with pytest.raises(isolation.IsolationError, match="overlapping"):
            bad_runner.plan_preparation(t_a_ro, p_a_ro, tmp_dir, base_env)
        assert not (bad_root / "restricted").exists()

    # P0-2: project_root overlapping codex_source_dir MUST also fail closed with ZERO writes!
    t_overlap_src = TaskSpec(
        task_id="task_1700000000_00000009",
        runner="codex",
        prompt="bad proj",
        cwd=str(codex_src),
        project_root=str(codex_src),
        mode="workspace",
    )
    p_overlap_src = isolation.resolve_execution_policy(t_overlap_src, iso_cfg)
    with pytest.raises(isolation.IsolationError, match="Codex credential source"):
        runner.plan_preparation(t_overlap_src, p_overlap_src, tmp_dir, base_env)


@pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt enforcement requires macOS")
def test_codex_seatbelt_enforces_bucket_and_credential_protection(tmp_path: Path) -> None:
    """T01-T03 (live Seatbelt): Verify OS-level EPERM on ~/.codex, bucket auth.json/config.toml, and project B bucket."""
    if not _can_run_sandbox_exec():
        pytest.skip("nested sandbox-exec is not permitted inside an outer macOS Seatbelt sandbox")
    proj_a, proj_b, bus_dir, codex_src, codex_home_root = _make_codex_env_dirs(tmp_path)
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
    t_a = TaskSpec(
        task_id="task_1700000000_00000011",
        runner="codex",
        prompt="audit A",
        cwd=str(proj_a),
        project_root=str(proj_a),
        mode="read_only",
    )
    t_b = TaskSpec(
        task_id="task_1700000000_00000012",
        runner="codex",
        prompt="audit B",
        cwd=str(proj_b),
        project_root=str(proj_b),
        mode="read_only",
    )
    p_a = isolation.resolve_execution_policy(t_a, iso_cfg)
    p_b = isolation.resolve_execution_policy(t_b, iso_cfg)
    tmp_dir = root / "tmp_run"
    tmp_dir.mkdir()
    base_env = dict(os.environ)
    plan_a = runner.plan_preparation(t_a, p_a, tmp_dir, base_env)
    runner.prepare_runtime_state(plan_a)
    built_a = runner.build_command(t_a, p_a, tmp_dir, plan_a)
    plan_b = runner.plan_preparation(t_b, p_b, tmp_dir, base_env)
    runner.prepare_runtime_state(plan_b)
    built_b = runner.build_command(t_b, p_b, tmp_dir, plan_b)
    bucket_a = Path(built_a.env_overrides["CODEX_HOME"])
    bucket_b = Path(built_b.env_overrides["CODEX_HOME"])
    protected = isolation.build_protected_paths(
        bus_dir=bus_dir,
        runners=[runner],
        allowed_project_roots=iso_cfg.allowed_project_roots,
    )

    task_tmp, identity = isolation.create_private_task_tmp(bus_dir, t_a.task_id)
    try:
        def _run(script: str) -> int:
            cmd, _ = isolation.wrap_command_with_isolation(
                ["/bin/bash", "-lc", script],
                policy=p_a.effective_write_policy,
                project_root=p_a.project_root,
                task_tmp_dir=task_tmp,
                bus_dir=bus_dir,
                config=iso_cfg,
                runner_write_spec=plan_a.sandbox_write_spec,
                protected=protected,
            )
            return subprocess.run(cmd, cwd=str(proj_a), capture_output=True, text=True, timeout=10).returncode

        # T01: ~/.codex/auth.json and config.toml are protected.
        assert _run(f'echo pwn > "{codex_src}/auth.json"') != 0
        assert _run(f'echo pwn > "{codex_src}/config.toml"') != 0
        # T02: Bucket auth.json and config.toml cannot be unlinked/replaced.
        assert _run(f'rm -f "{bucket_a}/auth.json"') != 0
        assert _run(f'rm -f "{bucket_a}/config.toml"') != 0
        # T03: Project B bucket is denied.
        assert _run(f'echo pwn > "{bucket_b}/state.sqlite"') != 0
        # Project A bucket runtime state IS writable.
        assert _run(f'echo ok > "{bucket_a}/state_5.sqlite"') == 0
    finally:
        isolation.cleanup_private_task_tmp(bus_dir, t_a.task_id, identity)


# --- T08: CLI Flag Scopes & Stdin Prompt ---


def test_codex_cli_flag_scopes_and_stdin_prompt(tmp_path: Path) -> None:
    """T08: Global flags precede `exec`, subcommand flags follow `exec`/`exec resume`, prompt travels via stdin `-`."""
    proj_a, _, bus_dir, codex_src, codex_home_root = _make_codex_env_dirs(tmp_path)
    root = Path(os.path.realpath(str(tmp_path)))
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="host",
        allow_host_policy=True,
        allow_auto_approval=True,
        allowed_project_roots=(str(root),),
        host_allowed_roots=(str(root),),
    )
    runner = CodexRunner(
        codex_bin="/usr/local/bin/codex",
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    tmp_dir = root / "tmp_run"
    tmp_dir.mkdir()

    # 1. Restricted new session
    secret_prompt = "SUPER_SECRET_PROMPT_PAYLOAD_12345"
    t_new = TaskSpec(
        task_id="task_1700000000_00000021",
        runner="codex",
        prompt=secret_prompt,
        cwd=str(proj_a),
        project_root=str(proj_a),
        mode="read_only",
        model="gpt-6.3-astra",
        effort="medium",
    )
    p_new = isolation.resolve_execution_policy(t_new, iso_cfg)
    runner.validate_task(t_new, p_new)
    plan_new = runner.plan_preparation(t_new, p_new, tmp_dir, dict(os.environ))
    runner.prepare_runtime_state(plan_new)
    b_new = runner.build_command(t_new, p_new, tmp_dir, plan_new)
    exec_idx = b_new.argv.index("exec")
    assert b_new.argv[:exec_idx] == ["/usr/local/bin/codex", "-a", "never", "-s", "danger-full-access", "-C", str(proj_a)]
    assert "--json" in b_new.argv[exec_idx:]
    assert "--skip-git-repo-check" in b_new.argv[exec_idx:]
    assert "-m" in b_new.argv[exec_idx:] and "gpt-6.3-astra" in b_new.argv[exec_idx:]
    assert "--effort" in b_new.argv[exec_idx:] and "medium" in b_new.argv[exec_idx:]
    assert b_new.argv[-1] == "-"
    assert secret_prompt not in " ".join(b_new.argv)
    assert secret_prompt not in " ".join(b_new.redacted_argv or [])
    assert b_new.stdin_data == secret_prompt
    assert b_new.aux_files == {}
    assert "-o" not in b_new.argv

    # 2. Resume session (valid UUID)
    sid = str(uuid.uuid4())
    t_res = TaskSpec(
        task_id="task_1700000000_00000022",
        runner="codex",
        prompt="continue",
        cwd=str(proj_a),
        project_root=str(proj_a),
        mode="full",
        write_policy="host",
        approval_mode="auto",
        session_id=sid,
    )
    p_res = isolation.resolve_execution_policy(t_res, iso_cfg)
    runner.validate_task(t_res, p_res)
    plan_res = runner.plan_preparation(t_res, p_res, tmp_dir, dict(os.environ))
    runner.prepare_runtime_state(plan_res)
    b_res = runner.build_command(t_res, p_res, tmp_dir, plan_res)
    exec_idx2 = b_res.argv.index("exec")
    assert b_res.argv[exec_idx2 : exec_idx2 + 2] == ["exec", "resume"]
    assert "--dangerously-bypass-approvals-and-sandbox" in b_res.argv[exec_idx2:]
    assert b_res.argv[-2:] == [sid, "-"]

    # 3. Non-UUID session_id (e.g. thread name) rejected in validate_task (T12)
    t_bad_sid = TaskSpec(
        task_id="task_1700000000_00000023",
        runner="codex",
        prompt="continue",
        cwd=str(proj_a),
        project_root=str(proj_a),
        mode="read_only",
        session_id="my-thread-name",
    )
    with pytest.raises(ValueError, match="canonical UUID"):
        runner.validate_task(t_bad_sid, p_new)


# --- T09, T10, T11, T13: Project RW Lock, Session Lock & Cross-Domain Resume ---


def test_db_project_rw_lock_session_lock_and_policy_domain_binding(tmp_path: Path) -> None:
    """T09, T10, T11, T13: Shared read lock for read_only agents, exclusive write lock + anti-starvation, session lock, domain binding."""
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(proj), check=True)
    db.init_db(bus)
    proj_root = db.resolve_project_root(str(proj))

    # T09: Two read_only agent tasks on the SAME project can be claimed concurrently!
    t_ro1, _ = db.enqueue_task(runner="agy", prompt="review 1", cwd=str(proj), mode="read_only", bus_dir=bus)
    t_ro2, _ = db.enqueue_task(runner="codex", prompt="review 2", cwd=str(proj), mode="read_only", bus_dir=bus)
    c1 = db.claim_next_task(allowed_runners=["agy", "codex"], bus_dir=bus)
    c2 = db.claim_next_task(allowed_runners=["agy", "codex"], bus_dir=bus)
    assert c1 is not None and c1["id"] == t_ro1["id"]
    assert c2 is not None and c2["id"] == t_ro2["id"]

    # T10: Writer on the same project MUST wait while readers are running, AND blocks later readers (anti-starvation)!
    t_w1, _ = db.enqueue_task(runner="agy", prompt="edit", cwd=str(proj), mode="workspace", bus_dir=bus)
    t_ro3, _ = db.enqueue_task(runner="codex", prompt="review 3", cwd=str(proj), mode="read_only", bus_dir=bus)
    assert db.claim_next_task(allowed_runners=["agy", "codex"], bus_dir=bus) is None

    # Finish both readers -> writer claims first!
    db.complete_task(task_id=c1["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
    db.complete_task(task_id=c2["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
    cw = db.claim_next_task(allowed_runners=["agy", "codex"], bus_dir=bus)
    assert cw is not None and cw["id"] == t_w1["id"]
    # While writer is running, t_ro3 cannot claim.
    assert db.claim_next_task(allowed_runners=["agy", "codex"], bus_dir=bus) is None
    db.complete_task(task_id=cw["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
    c3 = db.claim_next_task(allowed_runners=["agy", "codex"], bus_dir=bus)
    assert c3 is not None and c3["id"] == t_ro3["id"]
    db.complete_task(task_id=c3["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)

    # T11: Concurrent resume of the SAME session_id is serialized by session exclusive lock (even for read_only tasks)!
    sid = str(uuid.uuid4())
    db.register_session_binding(sid, "codex", proj_root, policy_domain="restricted", bus_dir=bus)
    ts1, _ = db.enqueue_task(runner="codex", prompt="r1", cwd=str(proj), mode="read_only", session_id=sid, bus_dir=bus)
    ts2, _ = db.enqueue_task(runner="codex", prompt="r2", cwd=str(proj), mode="read_only", session_id=sid, bus_dir=bus)
    cs1 = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus)
    assert cs1 is not None and cs1["id"] == ts1["id"]
    # Second task with same session_id MUST NOT claim while first is running!
    assert db.claim_next_task(allowed_runners=["codex"], bus_dir=bus) is None
    db.complete_task(task_id=cs1["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
    cs2 = db.claim_next_task(allowed_runners=["codex"], bus_dir=bus)
    assert cs2 is not None and cs2["id"] == ts2["id"]
    db.complete_task(task_id=cs2["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)

    # T13: Cross-policy-domain session resume (restricted -> host) MUST fail closed!
    with pytest.raises(ValueError, match="Cross-policy-domain session resume refused"):
        db.enqueue_task(
            runner="codex",
            prompt="escalate to host",
            cwd=str(proj),
            mode="full",
            write_policy="host",
            session_id=sid,
            bus_dir=bus,
        )

    # Binding conflict MUST raise ValueError (not silently ignore).
    with pytest.raises(ValueError, match="Session binding conflict"):
        db.register_session_binding(sid, "codex", proj_root, policy_domain="host", bus_dir=bus)


# --- T15, T16, T17: Pure JSONL State Machine, Usage & Failure Classification ---


def test_codex_stream_parser_usage_terminal_states_and_classification(tmp_path: Path) -> None:
    """T15, T16, T17: Verify token usage, terminal_state, protocol_valid, side_effects_started, and failure classification."""
    runner = CodexRunner(codex_bin="/usr/bin/true")

    # 1. Normal completion with commentary + final_answer + cached_input_tokens
    sid = str(uuid.uuid4())
    p = runner.create_stream_parser()
    u0 = p.feed_line(json.dumps({"type": "thread.started", "thread_id": sid}) + "\n", stream="stdout")
    assert u0.session_id == sid
    p.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p.feed_line(json.dumps({"type": "error", "message": "transient warning"}) + "\n", stream="stdout")
    p.feed_line(
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "phase": "commentary", "text": "checking..."}}) + "\n",
        stream="stdout",
    )
    p.feed_line(
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "phase": "final_answer", "text": "All good."}}) + "\n",
        stream="stdout",
    )
    p.feed_line(
        json.dumps(
            {
                "type": "turn.completed",
                "usage": {
                    "input_tokens": 337257,
                    "cached_input_tokens": 311715,
                    "cache_write_input_tokens": 0,
                    "output_tokens": 8903,
                    "reasoning_output_tokens": 38,
                },
            }
        )
        + "\n",
        stream="stdout",
    )
    res = p.finalize(exit_code=0, aux_files={})
    assert res.terminal_state == "completed"
    assert res.protocol_valid is True
    assert res.side_effects_started is True
    assert res.summary == "All good."
    assert res.token_usage == {
        "input_tokens": 337257,
        "output_tokens": 8903,
        "cache_read_tokens": 311715,
        "total_tokens": 337257 + 8903,
    }
    assert runner.classify_failure(exit_code=0, parsed=res, stderr_tail="").failure_class == "ok"

    # 2. T15: Exit 0 with turn.failed (quota exhausted) -> failed + quota_exhausted + invalidate_capabilities
    p2 = runner.create_stream_parser()
    p2.feed_line(json.dumps({"type": "thread.started", "thread_id": sid}) + "\n", stream="stdout")
    p2.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    p2.feed_line(
        json.dumps({"type": "turn.failed", "error": {"message": "You've hit your usage limit for Codex."}}) + "\n",
        stream="stdout",
    )
    res2 = p2.finalize(exit_code=0, aux_files={})
    assert res2.terminal_state == "failed"
    assert res2.protocol_valid is True
    cls2 = runner.classify_failure(exit_code=0, parsed=res2, stderr_tail="")
    assert cls2.failure_class == "quota_exhausted"
    assert cls2.invalidate_capabilities is True
    assert cls2.retryable_startup is False

    # 3. T17: Rate limited vs quota exhausted
    p3 = runner.create_stream_parser()
    p3.feed_line(json.dumps({"type": "turn.failed", "error": {"message": "HTTP 429 Too Many Requests: rate limit"}}) + "\n", stream="stdout")
    res3 = p3.finalize(exit_code=1, aux_files={}, prefer_error=True)
    cls3 = runner.classify_failure(exit_code=1, parsed=res3, stderr_tail="")
    assert cls3.failure_class == "rate_limited"
    assert cls3.invalidate_capabilities is True

    # 4. T15: Exit 0 with truncated stream (no turn.completed) -> incomplete + protocol_valid=False
    p4 = runner.create_stream_parser()
    p4.feed_line(json.dumps({"type": "thread.started", "thread_id": sid}) + "\n", stream="stdout")
    p4.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    res4 = p4.finalize(exit_code=0, aux_files={})
    assert res4.terminal_state == "incomplete"
    assert res4.protocol_valid is False
    assert runner.classify_failure(exit_code=0, parsed=res4, stderr_tail="").failure_class == "protocol_error"

    # 5. T16: Transient startup error BEFORE turn.started IS retryable, AFTER turn.started is NOT!
    p5_pre = runner.create_stream_parser()
    res5_pre = p5_pre.finalize(exit_code=1, aux_files={}, prefer_error=True)
    cls5_pre = runner.classify_failure(exit_code=1, parsed=res5_pre, stderr_tail="connection reset by peer")
    assert cls5_pre.failure_class == "startup_error"
    assert cls5_pre.retryable_startup is True

    p5_post = runner.create_stream_parser()
    p5_post.feed_line(json.dumps({"type": "turn.started"}) + "\n", stream="stdout")
    res5_post = p5_post.finalize(exit_code=1, aux_files={}, prefer_error=True)
    cls5_post = runner.classify_failure(exit_code=1, parsed=res5_post, stderr_tail="connection reset by peer")
    assert cls5_post.retryable_startup is False


# --- T12, T14, T15, T16 E2E with Worker + Fake Codex CLI ---


def test_worker_codex_e2e_protocol_mismatch_oversized_line_and_no_side_effect_retry(tmp_path: Path) -> None:
    """T12, T14, T15, T16 E2E: Worker enforces exit-0 protocol failure, resume thread_id match, bounded 2MiB line, and no post-turn retry."""
    proj_a, _, bus_dir, codex_src, codex_home_root = _make_codex_env_dirs(tmp_path)
    root = Path(os.path.realpath(str(tmp_path)))
    subprocess.run(["git", "init", "-q"], cwd=str(proj_a), check=True)
    counter_file = root / "attempts.txt"

    fake_codex = _make_fake_codex_script(
        root / "fake_codex.py",
        f"""
import json, sys, os
prompt = sys.stdin.read().strip()
with open({str(counter_file)!r}, "a") as f:
    f.write(prompt + "\\n")

if prompt == "SUCCESS_HUGE_LINE":
    print(json.dumps({{"type": "thread.started", "thread_id": "11111111-1111-1111-1111-111111111111"}}), flush=True)
    print(json.dumps({{"type": "turn.started"}}), flush=True)
    # Emit a >2.2 MiB line to test bounded stream reading (T14)
    sys.stdout.write("J" * (2300 * 1024) + "\\n")
    sys.stdout.flush()
    print(json.dumps({{"type": "item.completed", "item": {{"type": "agent_message", "phase": "final_answer", "text": "done after huge line"}}}}), flush=True)
    print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 10, "cached_input_tokens": 4, "output_tokens": 5}}}}), flush=True)
    sys.exit(0)

if prompt == "EXIT0_TURN_FAILED":
    print(json.dumps({{"type": "thread.started", "thread_id": "22222222-2222-2222-2222-222222222222"}}), flush=True)
    print(json.dumps({{"type": "turn.started"}}), flush=True)
    print(json.dumps({{"type": "turn.failed", "error": {{"message": "You've hit your usage limit"}}}}), flush=True)
    sys.exit(0)

if prompt == "RESUME_MISMATCH":
    print(json.dumps({{"type": "thread.started", "thread_id": "99999999-9999-9999-9999-999999999999"}}), flush=True)
    print(json.dumps({{"type": "turn.started"}}), flush=True)
    print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 1, "output_tokens": 1}}}}), flush=True)
    sys.exit(0)

if prompt == "SIDE_EFFECT_FAIL":
    print(json.dumps({{"type": "thread.started", "thread_id": "33333333-3333-3333-3333-333333333333"}}), flush=True)
    print(json.dumps({{"type": "turn.started"}}), flush=True)
    sys.stderr.write("connection reset by peer\\n")
    sys.stderr.flush()
    sys.exit(1)
""",
    )

    codex_runner = CodexRunner(
        codex_bin=str(fake_codex),
        codex_home_root=codex_home_root,
        codex_source_dir=codex_src,
        bus_dir=bus_dir,
    )
    wcfg = config.WorkerConfig(
        bus_dir=bus_dir,
        wake_mode="auto",
        fallback_scan_seconds=2.0,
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
        registry=RunnerRegistry([ShellRunner(), codex_runner]),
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
            dl = time.monotonic() + 5.0
            while time.monotonic() < dl:
                row = db.get_task(tid, bus_dir=bus_dir)
                if row and row["status"] in db.TERMINAL_STATUSES:
                    return row
                time.sleep(0.03)
            raise AssertionError(f"Task {tid} did not finish")

        # 1. T14: >2MiB line handled safely, prompt not in log header, session bound under host domain
        t1, _ = db.enqueue_task(runner="codex", prompt="SUCCESS_HUGE_LINE", cwd=str(proj_a), mode="full", write_policy="host", bus_dir=bus_dir)
        r1 = _wait(t1["id"])
        assert r1["status"] == "done"
        assert r1["summary"] == "done after huge line"
        assert r1["session_id"] == "11111111-1111-1111-1111-111111111111"
        assert r1["token_usage"]["total_tokens"] == 15
        log_head = Path(r1["log_path"]).read_text(encoding="utf-8")[:500]
        assert "SUCCESS_HUGE_LINE" not in log_head

        # 2. T15: Exit 0 + turn.failed MUST be marked failed (not done)
        t2, _ = db.enqueue_task(runner="codex", prompt="EXIT0_TURN_FAILED", cwd=str(proj_a), mode="full", write_policy="host", bus_dir=bus_dir)
        r2 = _wait(t2["id"])
        assert r2["status"] == "failed"
        assert r2["failure_class"] == "quota_exhausted"

        # 3. T12: Resume emitting mismatched thread_id MUST fail and NOT pollute session_bindings!
        t3, _ = db.enqueue_task(
            runner="codex",
            prompt="RESUME_MISMATCH",
            cwd=str(proj_a),
            mode="full",
            write_policy="host",
            session_id="11111111-1111-1111-1111-111111111111",
            bus_dir=bus_dir,
        )
        r3 = _wait(t3["id"])
        assert r3["status"] == "failed"
        assert r3["failure_class"] == "protocol_error"
        assert "mismatch" in (r3["summary"] or "").lower()
        with pytest.raises(ValueError, match="Unknown or unbound"):
            db.validate_session_binding(
                "99999999-9999-9999-9999-999999999999",
                "codex",
                str(proj_a),
                bus_dir=bus_dir,
            )

        # 4. T16: Failure after turn.started MUST NOT retry (attempts == 1)
        t4, _ = db.enqueue_task(runner="codex", prompt="SIDE_EFFECT_FAIL", cwd=str(proj_a), mode="full", write_policy="host", bus_dir=bus_dir)
        r4 = _wait(t4["id"])
        assert r4["status"] == "failed"
        attempts = [ln for ln in counter_file.read_text(encoding="utf-8").splitlines() if ln == "SIDE_EFFECT_FAIL"]
        assert len(attempts) == 1
    finally:
        w.stop()
        th.join(timeout=5.0)


# --- T18: Real Codex Capabilities Probe & Models Cache Degradation ---


def test_codex_probe_capabilities_reads_models_cache_and_degrades_cleanly(tmp_path: Path) -> None:
    """T18: probe_capabilities parses visible models from models_cache.json and degrades cleanly when missing/corrupt."""
    fake_ver = _make_fake_codex_script(tmp_path / "fake_codex_ver.py", 'print("codex-cli 0.180.0")')
    codex_src = tmp_path / "dot_codex"
    codex_src.mkdir()
    (codex_src / "models_cache.json").write_text(
        json.dumps(
            {
                "models": [
                    {
                        "slug": "gpt-6.3-astra",
                        "display_name": "gpt-6.3-astra",
                        "visibility": "list",
                        "supported_reasoning_levels": [{"effort": "low"}, {"effort": "medium"}, {"effort": "high"}],
                    },
                    {
                        "slug": "internal-hidden",
                        "display_name": "hidden",
                        "visibility": "hide",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    r1 = CodexRunner(codex_bin=str(fake_ver), codex_source_dir=codex_src)
    caps = r1.probe_capabilities()
    assert caps.available is True
    assert caps.version == "codex-cli 0.180.0"
    assert len(caps.models) == 1
    assert caps.models[0]["id"] == "gpt-6.3-astra"
    assert caps.models[0]["efforts"] == ["low", "medium", "high"]

    # Corrupt models_cache.json degrades to empty models list without marking runner unavailable.
    (codex_src / "models_cache.json").write_text("{corrupt json", encoding="utf-8")
    caps2 = r1.probe_capabilities()
    assert caps2.available is True
    assert caps2.models == []
