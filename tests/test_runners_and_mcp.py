"""Tests for ShellRunner allowlist, AgyRunner contract & stream parser, and GCmcp v1 async MCP tools."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from gcmcp import isolation, mcp_server
from gcmcp.runners.agy import AgyRunner
from gcmcp.runners.base import TaskSpec
from gcmcp.runners.shell import ShellRunner, verify_readonly_shell_command


def test_shell_readonly_allowlist_and_p0_1_bypasses(tmp_path: Path) -> None:
    assert verify_readonly_shell_command("git status")[0] is True
    assert verify_readonly_shell_command("git -C /tmp/repo diff --stat")[0] is True
    assert verify_readonly_shell_command("git branch --list")[0] is True
    assert verify_readonly_shell_command("git tag -l")[0] is True
    assert verify_readonly_shell_command("git remote -v")[0] is True
    assert verify_readonly_shell_command("find . -name '*.py'")[0] is True

    # Trusted wait_pr_ci.sh path (in repo scripts/) is allowed; untrusted ./wait_pr_ci.sh is rejected!
    repo_script = Path(__file__).resolve().parents[1] / "scripts" / "wait_pr_ci.sh"
    assert verify_readonly_shell_command(f"{repo_script} 42 --delay 5")[0] is True
    assert verify_readonly_shell_command("./wait_pr_ci.sh 42")[0] is False

    # P0-1 bypass vectors MUST ALL be rejected!
    bypasses = [
        "env rm -rf /tmp/x",
        "./ls",
        "/tmp/ls",
        "git -c core.fsmonitor='touch /tmp/pwn' status",
        "git -ccore.pager=sh status",
        "git diff --output=/tmp/pwn",
        "git diff --ext-diff",
        "git branch new-branch",
        "git branch -d main",
        "git tag v1.0",
        "git remote add origin https://evil.example/repo.git",
        "find . -delete",
        "find . -fprint0 /tmp/out",
        "find . -exec rm {} +",
        "rg --pre=sh pattern .",
        "rg --pre sh pattern .",
        "git status && rm -rf /tmp/x",
        "git status | head",
        "git commit -m 'hi'",
        "codex --version",
        # P0-R2-1: Bash ANSI-C quoting / brace expansion / git flag parser bypasses
        "find . $'\\x2dexec' echo pwn",
        "find . {-exec,echo} pwn",
        "rg {--pre=sh,x} pat .",
        "git diff {--output=/tmp/x,--stat}",
        "git remote -v add evil https://evil.example/repo.git",
        "git remote --verbose rm origin",
        "git tag -l -d v1.0",
        "git branch -l --unset-upstream",
        "git branch --merged --unset-upstream",
        "git branch --sort --unset-upstream",
        "git grep -O sh pat",
        "git grep --open-files-in-pager=sh pat",
    ]
    for cmd in bypasses:
        ok, reason = verify_readonly_shell_command(cmd)
        assert ok is False, f"Bypass should have been rejected: {cmd!r} (reason={reason})"

    # Worker-side re-verification inside resolve_execution_policy MUST reject spoofed read_only=True.
    proj = tmp_path / "proj"
    proj.mkdir()
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allow_host_policy=False,
        allowed_project_roots=(str(tmp_path),),
    )
    spoofed = TaskSpec(
        task_id="task_1700000000_10101010",
        runner="shell",
        prompt="env touch pwn",
        cwd=str(proj),
        project_root=str(proj),
        mode="workspace",
        read_only=True,
        read_only_downgraded=False,
    )
    with pytest.raises(isolation.IsolationError, match="read-only verification failed"):
        isolation.resolve_execution_policy(spoofed, iso_cfg)

    # ShellRunner.validate_task also rejects spoofed mutex_exempt shell commands directly.
    policy_exempt = isolation.resolve_execution_policy(
        TaskSpec(
            task_id="task_1700000000_10101011",
            runner="shell",
            prompt="git status",
            cwd=str(proj),
            project_root=str(proj),
            mode="workspace",
            read_only=True,
            read_only_downgraded=False,
        ),
        iso_cfg,
    )
    assert policy_exempt.mutex_exempt is True
    with pytest.raises(PermissionError, match="Worker re-verification rejected"):
        ShellRunner().validate_task(spoofed, policy_exempt)

    # P0-R2-1: Legitimate read-only git patterns still pass, and mutex_exempt executes direct argv (no bash -lc).
    assert verify_readonly_shell_command("git branch -l 'feature/*'")[0] is True
    assert verify_readonly_shell_command("git tag -l 'v*'")[0] is True
    assert verify_readonly_shell_command("git remote -v show origin")[0] is True
    assert verify_readonly_shell_command("git branch --merged main")[0] is True

    runner = ShellRunner()
    t_ro = TaskSpec(
        task_id="task_1700000000_10101012",
        runner="shell",
        prompt="git status",
        cwd=str(proj),
        project_root=str(proj),
        mode="workspace",
        read_only=True,
        read_only_downgraded=False,
    )
    plan_ro = runner.plan_preparation(t_ro, policy_exempt, tmp_path, {})
    built_ro = runner.build_command(t_ro, policy_exempt, tmp_path, plan_ro)
    assert built_ro.argv == ["git", "status"], f"Expected direct argv without bash -lc, got {built_ro.argv!r}"

    t_rw = TaskSpec(
        task_id="task_1700000000_10101013",
        runner="shell",
        prompt="echo hi",
        cwd=str(proj),
        project_root=str(proj),
        mode="workspace",
    )
    policy_rw = isolation.resolve_execution_policy(t_rw, iso_cfg)
    plan_rw = runner.plan_preparation(t_rw, policy_rw, tmp_path, {})
    built_rw = runner.build_command(t_rw, policy_rw, tmp_path, plan_rw)
    assert built_rw.argv[1:3] == ["-lc", "echo hi"]


def test_shell_stream_parser_ssh_controlmaster_hint(tmp_path: Path, monkeypatch) -> None:
    from gcmcp import config as cfg_mod, db, worker as worker_mod
    from gcmcp.runners.shell import MAX_SHELL_SUMMARY_CHARS, _SSH_CONTROLMASTER_HINT

    runner = ShellRunner()
    expected_suffix = f"\n{_SSH_CONTROLMASTER_HINT}"
    trunc_marker = "...[truncated; showing tail; see log_path for full output]\n"
    ssh_err = "unix_listener: cannot bind to path /Users/me/.ssh/cm-git@github.com:22.abc: Operation not permitted\n"

    # 1. Non-zero exit with oversized stderr -> preserves full hint within 4000 chars.
    p1 = runner.create_stream_parser()
    p1.feed_line("x" * 5000 + "\n", stream="stderr")
    p1.feed_line(ssh_err, stream="stderr")
    res1 = p1.finalize(exit_code=255, aux_files={}, prefer_error=True)
    assert res1.summary.endswith(expected_suffix)
    assert res1.summary.startswith(trunc_marker)
    assert len(res1.summary) <= MAX_SHELL_SUMMARY_CHARS

    # 2. Exact budget boundary: body == max_body -> no truncation; body == max_body + 1 -> truncated + full hint.
    max_body = MAX_SHELL_SUMMARY_CHARS - len(expected_suffix)
    p_exact = runner.create_stream_parser()
    pad_exact = "a" * (max_body - len(ssh_err.strip()) - 1)
    p_exact.feed_line(pad_exact + "\n", stream="stderr")
    p_exact.feed_line(ssh_err, stream="stderr")
    res_exact = p_exact.finalize(exit_code=255, aux_files={}, prefer_error=True)
    assert res_exact.summary.endswith(expected_suffix)
    assert not res_exact.summary.startswith(trunc_marker)
    assert len(res_exact.summary) == MAX_SHELL_SUMMARY_CHARS

    p_over = runner.create_stream_parser()
    p_over.feed_line(pad_exact + "b\n", stream="stderr")
    p_over.feed_line(ssh_err, stream="stderr")
    res_over = p_over.finalize(exit_code=255, aux_files={}, prefer_error=True)
    assert res_over.summary.endswith(expected_suffix)
    assert res_over.summary.startswith(trunc_marker)
    assert len(res_over.summary) <= MAX_SHELL_SUMMARY_CHARS

    # 3. Git over SSH (exit 128) -> appends full hint.
    p_git = runner.create_stream_parser()
    p_git.feed_line(ssh_err, stream="stderr")
    p_git.feed_line("fatal: Could not read from remote repository.\n", stream="stderr")
    res_git = p_git.finalize(exit_code=128, aux_files={}, prefer_error=True)
    assert res_git.summary.endswith(expected_suffix)

    # 4. Early SSH error evicted from 32 KiB stderr ring buffer (> 65536 chars later) -> still appends full hint (P2-2).
    p_evict = runner.create_stream_parser()
    p_evict.feed_line(ssh_err, stream="stderr")
    for _ in range(100):
        p_evict.feed_line("z" * 700 + "\n", stream="stderr")
    res_evict = p_evict.finalize(exit_code=255, aux_files={}, prefer_error=True)
    assert res_evict.summary.endswith(expected_suffix)
    assert len(res_evict.summary) <= MAX_SHELL_SUMMARY_CHARS

    # 5. Both stdout and stderr oversized -> preserves tail and full hint within 4000 chars.
    p_both = runner.create_stream_parser()
    p_both.feed_line("o" * 3000 + "\n", stream="stdout")
    p_both.feed_line("e" * 3000 + "\n", stream="stderr")
    p_both.feed_line(ssh_err, stream="stderr")
    res_both = p_both.finalize(exit_code=255, aux_files={}, prefer_error=True)
    assert res_both.summary.endswith(expected_suffix)
    assert len(res_both.summary) <= MAX_SHELL_SUMMARY_CHARS

    # 6. Negative cases: exit 0, exit None, stdout-only, single token, cross-line split (P2-1), unrelated error.
    for lines, rc in (
        ([(ssh_err, "stderr")], 0),
        ([(ssh_err, "stderr")], None),
        ([(ssh_err, "stdout")], 255),
        ([("unix_listener: cannot bind to path /tmp/cm: Address already in use\n", "stderr")], 255),
        ([("chmod: Operation not permitted\n", "stderr")], 1),
        (
            [
                ("unix_listener: cannot bind to path /tmp/cm: Address already in use\n", "stderr"),
                ("chmod: Operation not permitted\n", "stderr"),
            ],
            255,
        ),
        ([("fatal: repository not found\n", "stderr")], 128),
    ):
        p_neg = runner.create_stream_parser()
        for ln, st in lines:
            p_neg.feed_line(ln, stream=st)  # type: ignore[arg-type]
        res_neg = p_neg.finalize(exit_code=rc, aux_files={}, prefer_error=(rc not in (None, 0)))
        assert "[hint]" not in res_neg.summary

    # 7. P1-1 E2E regression: Worker exit prefix + DB persistence preserves full hint within 4000 chars.
    composed = worker_mod._format_bounded_summary("shell exited with code 255.\n", res1.summary)
    assert composed.startswith("shell exited with code 255.\n")
    assert composed.endswith(expected_suffix)
    assert composed.count(trunc_marker) == 1
    assert len(composed) <= 4000

    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    monkeypatch.setenv("GCMCP_BUS_DIR", str(bus))
    db.init_db(bus)
    import os
    import shlex
    import sys

    py_quoted = shlex.quote(sys.executable)
    task_row, _ = db.enqueue_task(
        runner="shell",
        prompt=(
            f"{py_quoted} -c 'import sys; "
            "sys.stderr.write(\"x\"*5000 + \"\\n\"); "
            "sys.stderr.write(\"unix_listener: cannot bind to path /tmp/cm: Operation not permitted\\n\"); "
            "sys.exit(255)'"
        ),
        cwd=str(proj),
        mode="full",
        write_policy="host",
        bus_dir=bus,
    )
    claimed = db.claim_next_task(
        busy_read_cwds=set(),
        busy_write_cwds=set(),
        busy_sessions=set(),
        allowed_runners=["shell"],
        worker_pid=os.getpid(),
        bus_dir=bus,
    )
    assert claimed is not None and claimed["id"] == task_row["id"]
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="host",
        allow_host_policy=True,
        allowed_project_roots=(str(tmp_path),),
        host_allowed_roots=(str(tmp_path),),
    )
    w = worker_mod.GCmcpWorker(
        worker_config=cfg_mod.WorkerConfig(bus_dir=bus),
        isolation_config=iso_cfg,
        register_signals=False,
    )
    w.execute_task(claimed)
    done = db.get_task(task_row["id"], bus_dir=bus)
    assert done is not None
    assert done["status"] == "failed"
    assert done["exit_code"] == 255
    assert done["summary"].startswith("shell exited with code 255.\n")
    assert done["summary"].endswith(expected_suffix)
    assert len(done["summary"]) <= 4000

    # Timeout branch (exit 124) also preserves full hint within 4000 chars (P2-1).
    timeout_row, _ = db.enqueue_task(
        runner="shell",
        prompt=(
            f"{py_quoted} -c 'import sys, time; "
            "sys.stderr.write(\"y\"*5000 + \"\\n\"); "
            "sys.stderr.write(\"unix_listener: cannot bind to path /tmp/cm: Operation not permitted\\n\"); "
            "sys.stderr.flush(); time.sleep(10)'"
        ),
        cwd=str(proj),
        mode="full",
        write_policy="host",
        timeout_seconds=1,
        bus_dir=bus,
    )
    claimed_to = db.claim_next_task(
        busy_read_cwds=set(),
        busy_write_cwds=set(),
        busy_sessions=set(),
        allowed_runners=["shell"],
        worker_pid=os.getpid(),
        bus_dir=bus,
    )
    assert claimed_to is not None and claimed_to["id"] == timeout_row["id"]
    w.execute_task(claimed_to)
    done_to = db.get_task(timeout_row["id"], bus_dir=bus)
    assert done_to is not None
    assert done_to["status"] == "failed"
    assert done_to["exit_code"] == 124
    assert done_to["summary"].startswith("Task timed out or stalled.\n")
    assert done_to["summary"].endswith(expected_suffix)
    assert len(done_to["summary"]) <= 4000


def test_agy_runner_command_contract_no_nested_sandbox_and_stream_parser(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    task_tmp = tmp_path / "task_tmp"
    task_tmp.mkdir()
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="host",
        allow_host_policy=True,
        allow_auto_approval=True,
        allowed_project_roots=(str(tmp_path),),
        host_allowed_roots=(str(tmp_path),),
    )
    runner = AgyRunner(agy_bin="/opt/homebrew/bin/agy", agy_state_root=tmp_path / "agy_state")

    # 1. Under workspace/readonly (Seatbelt active), P0-3 requires NO nested --sandbox flag,
    #    and P0-2 requires NO --dangerously-skip-permissions unless mode=="full" and approval_mode=="auto".
    t_ws = TaskSpec(
        task_id="task_1700000000_66666665",
        runner="agy",
        prompt="edit file",
        cwd=str(proj),
        project_root=str(proj),
        mode="workspace",
        approval_mode="auto",
        write_policy="workspace",
    )
    p_ws = isolation.resolve_execution_policy(t_ws, iso_cfg)
    runner.validate_task(t_ws, p_ws)
    plan_ws = runner.plan_preparation(t_ws, p_ws, task_tmp, {})
    built_ws = runner.build_command(t_ws, p_ws, task_tmp, plan_ws)
    assert "--sandbox" not in built_ws.argv
    assert "--dangerously-skip-permissions" not in built_ws.argv

    # 2. mode="full" + approval_mode="auto" + host policy -> `--mode auto` + `--dangerously-skip-permissions`.
    task = TaskSpec(
        task_id="task_1700000000_66666666",
        runner="agy",
        prompt="audit repo",
        cwd=str(proj),
        project_root=str(proj),
        mode="full",
        approval_mode="auto",
        write_policy="host",
        model="claude-opus-5-5-medium",
        effort="xhigh",
        session_id="conv-123",
    )
    policy = isolation.resolve_execution_policy(task, iso_cfg)
    runner.validate_task(task, policy)
    plan = runner.plan_preparation(task, policy, task_tmp, {})
    built = runner.build_command(task, policy, task_tmp, plan)
    assert "--mode" in built.argv and built.argv[built.argv.index("--mode") + 1] == "auto"
    assert "--effort" in built.argv and built.argv[built.argv.index("--effort") + 1] == "xhigh"
    assert "--resume" in built.argv and built.argv[built.argv.index("--resume") + 1] == "conv-123"
    assert "--log-file" in built.argv and str(task_tmp / "agy.log") in built.argv
    assert "--dangerously-skip-permissions" in built.argv

    # 3. Invalid CLI option injection in model/session_id is rejected.
    bad_model_task = TaskSpec(
        task_id="task_1700000000_66666667",
        runner="agy",
        prompt="audit",
        cwd=str(proj),
        project_root=str(proj),
        mode="read_only",
        model="--dangerously-skip-permissions",
    )
    p_ro = isolation.resolve_execution_policy(bad_model_task, iso_cfg)
    with pytest.raises(ValueError, match="Invalid model="):
        runner.validate_task(bad_model_task, p_ro)

    # 4. P0-6: Stream parser accumulates text_delta, ignores malformed non-dict step_update,
    #    caps buffers, and classifies 429 quota errors.
    parser = runner.create_stream_parser()
    u1 = parser.feed_line(json.dumps({"event": "init", "conversation_id": "conv-999"}) + "\n", stream="stdout")
    assert u1.session_id == "conv-999"
    # Malformed non-dict step_update must NOT crash parser.
    parser.feed_line(json.dumps({"event": "step_update", "step_update": "not-a-dict"}) + "\n", stream="stdout")
    parser.feed_line(json.dumps({"event": "step_update", "step_update": {"text_delta": "Hello "}}) + "\n", stream="stdout")
    parser.feed_line(json.dumps({"event": "step_update", "step_update": {"text_delta": "world!"}}) + "\n", stream="stdout")
    parser.feed_line(
        json.dumps(
            {
                "event": "step_update",
                "step_update": {
                    "state": "DONE",
                    "step_type": "tool",
                    "tool_name": "read_file",
                    "usage": {"input_tokens": 100, "output_tokens": 20, "cache_read_tokens": 50, "total_tokens": 120},
                },
            }
        )
        + "\n",
        stream="stdout",
    )
    # Without a final result text, accumulated text_delta should populate summary_text.
    parsed_ok = parser.finalize(exit_code=0, aux_files={}, prefer_error=False)
    assert parsed_ok.summary == "Hello world!"
    assert parsed_ok.token_usage and parsed_ok.token_usage["total_tokens"] == 120

    parser.feed_line(
        json.dumps(
            {
                "event": "result",
                "result": {
                    "status": "error",
                    "error": "RESOURCE_EXHAUSTED: code 429 quota reached",
                    "denied_actions": [{"action": "command"}],
                },
            }
        )
        + "\n",
        stream="stdout",
    )
    parsed = parser.finalize(exit_code=1, aux_files={}, prefer_error=True)
    assert parsed.session_id == "conv-999"
    assert parsed.denied_actions == ["command"]
    cls = runner.classify_failure(exit_code=1, parsed=parsed, stderr_tail="")
    assert cls.failure_class == "quota_exhausted"
    assert cls.invalidate_capabilities is True


def test_mcp_tools_v1_async_contract_and_validation(tmp_path: Path, monkeypatch) -> None:
    """P1-1 & P1-3: All MCP tools are async def and validate runner/status/timeout strictly."""
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    monkeypatch.setenv("GCMCP_BUS_DIR", str(bus))

    async def _run() -> None:
        # Unknown runner and non-agent runner ('shell') rejected cleanly in enqueue_task.
        with pytest.raises(ValueError, match="Invalid agent runner"):
            await mcp_server.enqueue_task(prompt="hi", cwd=str(proj), runner="nonexistent")
        with pytest.raises(ValueError, match="Invalid agent runner"):
            await mcp_server.enqueue_task(prompt="echo hi", cwd=str(proj), runner="shell")

        # Invalid status in list_tasks rejected cleanly.
        with pytest.raises(ValueError, match="Invalid status"):
            await mcp_server.list_tasks(status="bogus")

        # Codex runner is registered and accepted by enqueue_task.
        res_codex = await mcp_server.enqueue_task(
            prompt="audit diff",
            cwd=str(proj),
            runner="codex",
            mode="read_only",
            model="gpt-6.3-astra",
            effort="medium",
            group_id="grp-codex",
        )
        assert res_codex["found"] is True
        assert res_codex["runner"] == "codex"
        await mcp_server.cancel_task(res_codex["task_id"])

        res1 = await mcp_server.enqueue_task(
            prompt="review plan",
            cwd=str(proj),
            runner="agy",
            mode="read_only",
            effort="high",
            group_id="grp-1",
            client_request_id="idem-1",
        )
        assert res1["found"] is True
        assert res1["runner"] == "agy"
        assert res1["group_id"] == "grp-1"

        # Idempotent retry returns same task_id.
        res1_dup = await mcp_server.enqueue_task(
            prompt="review plan",
            cwd=str(proj),
            runner="agy",
            mode="read_only",
            client_request_id="idem-1",
        )
        assert res1_dup["task_id"] == res1["task_id"]
        assert res1_dup.get("deduplicated") is True

        listed = await mcp_server.list_tasks(group_id="grp-1", runner="agy")
        assert listed["count"] == 1
        assert listed["tasks"][0]["task_id"] == res1["task_id"]

        cancelled = await mcp_server.cancel_task(res1["task_id"])
        assert cancelled["cancelled"] is True
        status = await mcp_server.get_task_status(res1["task_id"])
        assert status["status"] == "cancelled"

        caps = await mcp_server.get_capabilities()
        assert caps["worker_alive"] is False

    asyncio.run(_run())
