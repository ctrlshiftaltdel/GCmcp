"""GCmcp v1 stdio MCP Server — minimal 6-tool orthogonal async interface for Gemini Desktop App."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
from pathlib import Path
import time
from typing import Any

from mcp.server.fastmcp import FastMCP

from gcmcp import db, isolation
from gcmcp.runners import build_default_registry
from gcmcp.runners.shell import verify_readonly_shell_command

logger = logging.getLogger("gcmcp.mcp_server")

MAX_WAIT_SECONDS = 15
DEFAULT_WAIT_SECONDS = 10
WORKER_STALE_SECONDS = 60.0
KNOWN_RUNNERS = frozenset(build_default_registry().names())
AGENT_RUNNERS = frozenset(build_default_registry().names(pool_type="agent"))

mcp = FastMCP(
    "gcmcp",
    instructions=(
        "GCmcp is a local host task bus for Gemini Desktop App. "
        "Use `run_host_command` for deterministic shell commands (0 LLM tokens). "
        "Use `enqueue_task` to delegate async multi-agent planning, implementation, or independent blind review "
        "(runner='agy' or runner='codex'; read_only tasks on the same project run in parallel). "
        "Keep `wait_seconds <= 15` to avoid MCP client timeouts."
    ),
)


def compute_worker_liveness(caps: dict[str, Any] | None) -> tuple[bool, float | None]:
    if not caps or not isinstance(caps, dict):
        return False, None
    hb = caps.get("heartbeat_at")
    if not isinstance(hb, str) or not hb.strip():
        return False, None
    try:
        dt = datetime.fromisoformat(hb)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        age = max(0.0, (datetime.now(timezone.utc) - dt).total_seconds())
        return age <= WORKER_STALE_SECONDS, round(age, 1)
    except ValueError:
        return False, None


def compute_elapsed_seconds(task: dict[str, Any]) -> float | None:
    start = task.get("started_at")
    if not start:
        return None
    end = task.get("finished_at") or db.utc_now_iso()
    try:
        s_dt = datetime.fromisoformat(start)
        e_dt = datetime.fromisoformat(end)
        if s_dt.tzinfo is None:
            s_dt = s_dt.replace(tzinfo=timezone.utc)
        if e_dt.tzinfo is None:
            e_dt = e_dt.replace(tzinfo=timezone.utc)
        return round(max(0.0, (e_dt - s_dt).total_seconds()), 2)
    except ValueError:
        return None


async def _wait_for_task_async(
    task_id: str,
    wait_seconds: int,
    *,
    bus_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Non-blocking async wait so FastMCP's event loop stays responsive to concurrent tool calls (P1-1)."""
    clamped = max(0, min(int(wait_seconds), MAX_WAIT_SECONDS))
    deadline = time.monotonic() + clamped
    task = await asyncio.to_thread(db.get_task, task_id, bus_dir=bus_dir)
    while task is not None and task["status"] not in db.TERMINAL_STATUSES and time.monotonic() < deadline:
        await asyncio.sleep(min(0.15, max(0.02, deadline - time.monotonic())))
        task = await asyncio.to_thread(db.get_task, task_id, bus_dir=bus_dir)
    return task


def _validate_common_inputs(
    *,
    prompt: str,
    cwd: str,
    write_policy: str,
    timeout_seconds: int,
) -> None:
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("prompt/command must be a non-empty string")
    if not isinstance(cwd, str) or not cwd.strip():
        raise ValueError("cwd must be a non-empty directory path")
    wp = (write_policy or "").strip().lower()
    if wp and wp not in isolation.VALID_WRITE_POLICIES:
        raise ValueError(f"Invalid write_policy={write_policy!r}; must be one of {isolation.VALID_WRITE_POLICIES}")
    if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or timeout_seconds < 1:
        raise ValueError(f"timeout_seconds must be a positive integer (>= 1), got {timeout_seconds!r}")


def _format_task_response(
    task: dict[str, Any],
    *,
    deduplicated: bool = False,
    include_log_tail: bool = False,
    tail_lines: int = 80,
    log_start_line: int | None = None,
    log_limit_lines: int = 120,
    bus_dir: Path | None = None,
) -> dict[str, Any]:
    res: dict[str, Any] = {
        "found": True,
        "task_id": task["id"],
        "runner": task["runner"],
        "status": task["status"],
        "mode": task["mode"],
        "approval_mode": task["approval_mode"],
        "cwd": task["cwd"],
        "project_root": task["project_root"],
        "group_id": task.get("group_id"),
        "parent_task_id": task.get("parent_task_id"),
        "session_id": task.get("session_id"),
        "effective_write_policy": task.get("effective_write_policy"),
        "read_only": task.get("read_only"),
        "read_only_downgraded": task.get("read_only_downgraded"),
        "read_only_reason": task.get("read_only_reason"),
        "exit_code": task.get("exit_code"),
        "failure_class": task.get("failure_class"),
        "elapsed_seconds": compute_elapsed_seconds(task),
        "live_activity": task.get("live_activity"),
        "summary": task.get("summary"),
        "git_diff_stat": task.get("git_diff_stat"),
        "token_usage": task.get("token_usage"),
        "denied_actions": task.get("denied_actions"),
        "log_path": task.get("log_path"),
        "created_at": task.get("created_at"),
        "started_at": task.get("started_at"),
        "finished_at": task.get("finished_at"),
    }
    if deduplicated:
        res["deduplicated"] = True

    if log_start_line is not None:
        try:
            res["log_slice"] = db.read_trusted_log_slice(
                task["id"],
                start_line=log_start_line,
                limit_lines=log_limit_lines,
                bus_dir=bus_dir,
            )
        except (FileNotFoundError, PermissionError, OSError) as exc:
            res["log_slice_error"] = str(exc)
    elif include_log_tail:
        try:
            res["log_tail"] = db.read_trusted_log_slice(
                task["id"],
                tail_lines=tail_lines,
                bus_dir=bus_dir,
            )
        except (FileNotFoundError, PermissionError, OSError) as exc:
            res["log_tail_error"] = str(exc)

    return res


@mcp.tool(
    description=(
        "Run a deterministic shell command directly on the host Worker (0 LLM tokens, ~1-5s). "
        "Prefer this for pytest/builds/linters/git/gh CLI. Only single-line commands verified by the "
        "read-only allowlist bypass same-project serialization (and enforce OS readonly write policy); "
        "unverified commands serialize safely."
    )
)
async def run_host_command(
    command: str,
    cwd: str,
    read_only: bool = False,
    write_policy: str = "",
    timeout_seconds: int = 120,
    wait_seconds: int = DEFAULT_WAIT_SECONDS,
    client_request_id: str | None = None,
) -> dict[str, Any]:
    _validate_common_inputs(
        prompt=command,
        cwd=cwd,
        write_policy=write_policy,
        timeout_seconds=timeout_seconds,
    )
    ro_downgraded = False
    ro_reason: str | None = None
    clean_wp = write_policy.strip().lower()
    effective_mode = "workspace"
    if read_only:
        ok, reason = verify_readonly_shell_command(command)
        if ok:
            effective_mode = "read_only"
        else:
            ro_downgraded = True
            ro_reason = reason
    elif clean_wp == "host":
        effective_mode = "full"

    task, dedup = await asyncio.to_thread(
        db.enqueue_task,
        runner="shell",
        prompt=command,
        cwd=cwd,
        mode=effective_mode,
        read_only=read_only,
        read_only_downgraded=ro_downgraded,
        read_only_reason=ro_reason,
        write_policy=clean_wp,
        timeout_seconds=timeout_seconds,
        client_request_id=client_request_id,
    )
    waited = await _wait_for_task_async(task["id"], wait_seconds)
    return _format_task_response(waited or task, deduplicated=dedup)


@mcp.tool(
    description=(
        "Enqueue an asynchronous AI agent task on the host Worker (read_only tasks share a project read lock and "
        "run concurrently; write tasks serialize per project). Supports runner='agy' and runner='codex'."
    )
)
async def enqueue_task(
    prompt: str,
    cwd: str,
    runner: str = "agy",
    mode: str = "workspace",
    write_policy: str = "",
    approval_mode: str = "default",
    model: str | None = None,
    effort: str | None = None,
    session_id: str | None = None,
    group_id: str | None = None,
    parent_task_id: str | None = None,
    timeout_seconds: int = 1800,
    client_request_id: str | None = None,
) -> dict[str, Any]:
    clean_runner = (runner or "").strip().lower()
    if clean_runner not in AGENT_RUNNERS:
        raise ValueError(
            f"Invalid agent runner={runner!r}; registered agent runners: {sorted(AGENT_RUNNERS)} "
            "(use run_host_command for shell commands)"
        )
    if mode not in db.VALID_MODES:
        raise ValueError(f"Invalid mode={mode!r}; must be one of {db.VALID_MODES}")
    if approval_mode not in db.VALID_APPROVAL_MODES:
        raise ValueError(f"Invalid approval_mode={approval_mode!r}; must be one of {db.VALID_APPROVAL_MODES}")
    _validate_common_inputs(
        prompt=prompt,
        cwd=cwd,
        write_policy=write_policy,
        timeout_seconds=timeout_seconds,
    )
    task, dedup = await asyncio.to_thread(
        db.enqueue_task,
        runner=clean_runner,
        prompt=prompt,
        cwd=cwd,
        mode=mode,
        approval_mode=approval_mode,
        model=model,
        effort=effort,
        session_id=session_id,
        group_id=group_id,
        parent_task_id=parent_task_id,
        write_policy=write_policy.strip().lower(),
        timeout_seconds=timeout_seconds,
        client_request_id=client_request_id,
    )
    return _format_task_response(task, deduplicated=dedup)


@mcp.tool(
    description=(
        "Query task status, elapsed time, live_activity, structured summary, git_diff_stat, "
        "token_usage, session_id, and optional paginated log slices (log_start_line / log_limit_lines)."
    )
)
async def get_task_status(
    task_id: str,
    wait_seconds: int = 0,
    include_log_tail: bool = False,
    tail_lines: int = 80,
    log_start_line: int | None = None,
    log_limit_lines: int = 120,
) -> dict[str, Any]:
    task = (
        await _wait_for_task_async(task_id, wait_seconds)
        if wait_seconds > 0
        else await asyncio.to_thread(db.get_task, task_id)
    )
    if task is None:
        return {"found": False, "task_id": task_id, "error": f"Task not found: {task_id}"}
    return await asyncio.to_thread(
        _format_task_response,
        task,
        include_log_tail=include_log_tail,
        tail_lines=tail_lines,
        log_start_line=log_start_line,
        log_limit_lines=log_limit_lines,
    )


@mcp.tool(description="List recent tasks with optional filtering by status, runner, or group_id.")
async def list_tasks(
    limit: int = 20,
    status: str | None = None,
    runner: str | None = None,
    group_id: str | None = None,
) -> dict[str, Any]:
    clean_status = (status or "").strip().lower() or None
    if clean_status and clean_status not in db.VALID_STATUSES:
        raise ValueError(f"Invalid status={status!r}; must be one of {db.VALID_STATUSES}")
    rows = await asyncio.to_thread(
        db.list_tasks,
        limit=limit,
        status=clean_status,
        runner=(runner or "").strip().lower() or None,
        group_id=group_id or None,
    )
    items = [
        {
            "task_id": r["id"],
            "runner": r["runner"],
            "status": r["status"],
            "mode": r["mode"],
            "cwd": r["cwd"],
            "group_id": r.get("group_id"),
            "exit_code": r.get("exit_code"),
            "elapsed_seconds": compute_elapsed_seconds(r),
            "prompt_preview": (r["prompt"] or "")[:120],
            "created_at": r.get("created_at"),
        }
        for r in rows
    ]
    return {"count": len(items), "tasks": items}


@mcp.tool(description="Cancel a pending or running task (running tasks terminate cleanly via fast wake).")
async def cancel_task(task_id: str) -> dict[str, Any]:
    return await asyncio.to_thread(db.cancel_task, task_id)


@mcp.tool(
    description=(
        "Inspect background Worker heartbeat, wake_mode, isolation policy, and all registered "
        "Runner capabilities (versions, models, quota usage)."
    )
)
async def get_capabilities() -> dict[str, Any]:
    caps = await asyncio.to_thread(db.read_capabilities)
    alive, hb_age = compute_worker_liveness(caps)
    return {
        "worker_alive": alive,
        "heartbeat_age_seconds": hb_age,
        "bus_dir": str(db.get_bus_dir()),
        "capabilities": caps,
    }


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
