"""GCmcp stdio MCP Server — 9-tool orthogonal async interface (7 core + 2 controlled file tools)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
from pathlib import Path
import re
import time
from typing import Any, Callable, Coroutine, Sequence

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ContentBlock, Tool as MCPTool
from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt, StrictStr, ValidationError

from gcmcp import config, db, file_ops, isolation, routing
from gcmcp.runners import build_default_registry
from gcmcp.runners.shell import verify_readonly_shell_command

logger = logging.getLogger("gcmcp.mcp_server")

MAX_WAIT_SECONDS = 15
DEFAULT_WAIT_SECONDS = 10
WORKER_STALE_SECONDS = 60.0
KNOWN_RUNNERS = frozenset(build_default_registry().names())
AGENT_RUNNERS = frozenset(build_default_registry().names(pool_type="agent"))
_ZERO_PERCENT_RE = re.compile(r"^0+(?:\.0+)?%$")


# --- Strict Pydantic v2 Schemas for Controlled File Tools (bypass FastMCP pre_parse_json) ---

class FileEditSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    old_text: StrictStr
    new_text: StrictStr
    expected_occurrences: StrictInt = 1


class ReadFileSliceArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    path: StrictStr
    start_line: StrictInt | None = None
    max_lines: StrictInt = 200
    max_bytes: StrictInt = 65536
    cursor: StrictStr | None = None
    timeout_seconds: StrictInt = 30
    wait_seconds: StrictInt = 10
    client_request_id: StrictStr | None = None


class PatchFileAtomicArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    path: StrictStr
    expected_sha256: StrictStr
    edits: list[FileEditSpec]
    dry_run: StrictBool = False
    max_file_bytes: StrictInt = 2097152
    timeout_seconds: StrictInt = 30
    wait_seconds: StrictInt = 10
    client_request_id: StrictStr | None = None


_STRICT_FILE_TOOL_MODELS: dict[str, type[BaseModel]] = {
    "read_file_slice": ReadFileSliceArgs,
    "patch_file_atomic": PatchFileAtomicArgs,
}
_STRICT_FILE_TOOL_DISPATCH: dict[str, Callable[[Any], Coroutine[Any, Any, dict[str, Any]]]] = {}


class GCmcpFastMCP(FastMCP):
    """FastMCP subclass bypassing `pre_parse_json` for controlled file tools with strict Pydantic v2 validation."""

    async def list_tools(self) -> list[MCPTool]:
        tools = await super().list_tools()
        for tool in tools:
            model_cls = _STRICT_FILE_TOOL_MODELS.get(tool.name)
            if model_cls is not None:
                tool.inputSchema = model_cls.model_json_schema()
        return tools

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Sequence[ContentBlock] | dict[str, Any]:
        model_cls = _STRICT_FILE_TOOL_MODELS.get(name)
        handler = _STRICT_FILE_TOOL_DISPATCH.get(name)
        if model_cls is not None and handler is not None:
            if not isinstance(arguments, dict):
                raise ToolError(f"Error executing tool {name}: arguments must be a JSON object")
            try:
                validated = model_cls.model_validate(arguments)
            except ValidationError as exc:
                raise ToolError(f"Error validating arguments for {name}: {exc}") from exc
            try:
                result = await handler(validated)
            except Exception as exc:
                raise ToolError(f"Error executing tool {name}: {exc}") from exc
            tool = self._tool_manager.get_tool(name)
            if tool is not None:
                return tool.fn_metadata.convert_result(result)
            return result
        return await super().call_tool(name, arguments)


mcp = GCmcpFastMCP(
    "gcmcp",
    instructions=(
        "GCmcp is a local host task bus for Gemini Desktop App. "
        "Prefer native Connected Folders tools for already-connected directories; use `read_file_slice` and "
        "`patch_file_atomic` for controlled cross-project text slicing and expected_sha256 atomic patching "
        "within allowed_project_roots. Use `run_host_command` for deterministic shell commands (0 LLM tokens), "
        "and `enqueue_task` for async multi-agent delegation (runner='agy' or runner='codex'). "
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


def _iso_diff_seconds(start_iso: str | None, end_iso: str | None) -> float | None:
    if not start_iso or not end_iso:
        return None
    try:
        s_dt = datetime.fromisoformat(start_iso)
        e_dt = datetime.fromisoformat(end_iso)
        if s_dt.tzinfo is None:
            s_dt = s_dt.replace(tzinfo=timezone.utc)
        if e_dt.tzinfo is None:
            e_dt = e_dt.replace(tzinfo=timezone.utc)
        return round(max(0.0, (e_dt - s_dt).total_seconds()), 2)
    except ValueError:
        return None


def compute_queue_wait_seconds(task: dict[str, Any]) -> float | None:
    created = task.get("created_at")
    if not created:
        return None
    end = task.get("started_at")
    if not end:
        if task.get("status") in db.TERMINAL_STATUSES:
            end = task.get("finished_at")
        else:
            end = db.utc_now_iso()
    return _iso_diff_seconds(created, end)


def compute_elapsed_seconds(task: dict[str, Any]) -> float | None:
    start = task.get("started_at")
    if not start:
        return None
    end = task.get("finished_at") or db.utc_now_iso()
    return _iso_diff_seconds(start, end)


def compute_run_seconds(task: dict[str, Any]) -> float | None:
    return compute_elapsed_seconds(task)


async def _wait_for_task_async(
    task_id: str,
    wait_seconds: int,
    *,
    bus_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Non-blocking async wait using single-snapshot `get_task_with_file_result`."""
    clamped = max(0, min(int(wait_seconds), MAX_WAIT_SECONDS))
    deadline = time.monotonic() + clamped
    task = await asyncio.to_thread(db.get_task_with_file_result, task_id, bus_dir=bus_dir)
    while task is not None and task["status"] not in db.TERMINAL_STATUSES and time.monotonic() < deadline:
        await asyncio.sleep(min(0.15, max(0.02, deadline - time.monotonic())))
        task = await asyncio.to_thread(db.get_task_with_file_result, task_id, bus_dir=bus_dir)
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


def _normalize_model_key(value: str) -> str:
    return re.sub(r"[\s_-]+", " ", value.strip().lower()).strip()


def _match_model_usage_group(model: str, group: str) -> bool:
    norm_m = _normalize_model_key(model)
    norm_g = _normalize_model_key(group)
    if not norm_m or not norm_g:
        return False
    if norm_m == norm_g:
        return True
    is_claude = "claude" in norm_m
    is_gpt = "gpt" in norm_m or bool(re.match(r"^o[134](?:\b|$)", norm_m))
    is_gemini = "gemini" in norm_m
    if norm_g in ("claude and gpt models", "claude & gpt models", "claude and gpt", "claude & gpt"):
        return is_claude or is_gpt
    if norm_g in ("gemini models", "gemini"):
        return is_gemini
    if norm_g in ("claude models", "claude"):
        return is_claude
    if norm_g in ("gpt models", "gpt", "openai models"):
        return is_gpt
    return False


def check_cached_model_quota_warning(
    runner: str,
    model: str | None,
    *,
    bus_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Return a non-blocking soft warning if cached capabilities report 0% remaining for target model.

    Strictly read-only against cached capabilities.json; NEVER invokes runner CLIs synchronously.
    """
    if not model or not isinstance(model, str) or not model.strip():
        return None
    caps = db.read_capabilities(bus_dir=bus_dir)
    if not isinstance(caps, dict):
        return None
    runners_map = caps.get("runners")
    if not isinstance(runners_map, dict):
        return None
    runner_info = runners_map.get(runner)
    if not isinstance(runner_info, dict):
        return None
    usage_rows = runner_info.get("usage")
    if not isinstance(usage_rows, list):
        return None

    clean_model = model.strip()
    snapshot_at = caps.get("capabilities_refreshed_at") or caps.get("heartbeat_at")
    for entry in usage_rows:
        if not isinstance(entry, dict):
            continue
        group = str(entry.get("group") or "").strip()
        remaining = str(entry.get("remaining") or "").strip()
        if not group or not _ZERO_PERCENT_RE.fullmatch(remaining):
            continue
        if not _match_model_usage_group(clean_model, group):
            continue
        metric = str(entry.get("metric") or "").strip() or None
        reset_at = str(entry.get("reset_at") or "").strip() or None
        detail_parts = [f"group={group!r}"]
        if metric:
            detail_parts.append(f"metric={metric!r}")
        if reset_at:
            detail_parts.append(f"reset_at={reset_at}")
        return {
            "runner": runner,
            "model": clean_model,
            "group": group,
            "metric": metric,
            "remaining": remaining,
            "reset_at": reset_at,
            "snapshot_at": snapshot_at,
            "message": (
                f"Cached quota snapshot indicates {remaining} remaining for {runner} model {clean_model!r} "
                f"({', '.join(detail_parts)}). Task was enqueued without blocking or switching models."
            ),
        }
    return None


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
    is_file = task.get("runner") == "file"
    blocked_reason: str | None = None
    blocking_task_id: str | None = None
    blocked_snapshot_at: str | None = None
    if task.get("status") == "pending":
        block_info = db.inspect_pending_task_block_details(task["id"], bus_dir=bus_dir)
        blocked_reason = block_info["blocked_reason"]
        blocking_task_id = block_info["blocking_task_id"]
        blocked_snapshot_at = block_info["blocked_snapshot_at"]
    run_secs = compute_run_seconds(task)
    res: dict[str, Any] = {
        "found": True,
        "task_id": task["id"],
        "runner": task["runner"],
        "model": task.get("model"),
        "effort": task.get("effort"),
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
        "timeout_reason": task.get("timeout_reason"),
        "elapsed_seconds": run_secs,
        "queue_wait_seconds": compute_queue_wait_seconds(task),
        "run_seconds": run_secs,
        "blocked_reason": blocked_reason,
        "blocking_task_id": blocking_task_id,
        "blocked_snapshot_at": blocked_snapshot_at,
        "live_activity": task.get("live_activity"),
        "summary": task.get("summary"),
        "git_diff_stat": task.get("git_diff_stat"),
        "token_usage": task.get("token_usage"),
        "denied_actions": task.get("denied_actions"),
        "routing_decision": task.get("routing_decision"),
        "log_path": None if is_file else task.get("log_path"),
        "created_at": task.get("created_at"),
        "started_at": task.get("started_at"),
        "finished_at": task.get("finished_at"),
    }
    if is_file:
        res["file_result"] = task.get("file_result")
    if deduplicated:
        res["deduplicated"] = True

    if not is_file:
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


async def _handle_read_file_slice(args: ReadFileSliceArgs) -> dict[str, Any]:
    clean_path = config.validate_lexical_path(args.path)
    if args.start_line is not None and args.cursor is not None:
        raise ValueError("start_line and cursor are mutually exclusive")
    if args.start_line is not None and args.start_line < 1:
        raise ValueError("start_line must be >= 1")
    clamped_max_lines = max(1, min(int(args.max_lines), 500))
    clamped_max_bytes = max(256, min(int(args.max_bytes), 262144))
    clamped_timeout = max(5, min(int(args.timeout_seconds), 120))
    clamped_wait = max(0, min(int(args.wait_seconds), MAX_WAIT_SECONDS))
    req_id = args.client_request_id.strip() if isinstance(args.client_request_id, str) and args.client_request_id.strip() else None

    request_payload: dict[str, Any] = {
        "op": "read",
        "path": clean_path,
        "start_line": args.start_line,
        "max_lines": clamped_max_lines,
        "max_bytes": clamped_max_bytes,
        "cursor": args.cursor,
        "timeout_seconds": clamped_timeout,
    }
    task, dedup = await asyncio.to_thread(
        db.enqueue_file_task,
        op="read",
        target_path=clean_path,
        request_payload=request_payload,
        dry_run=False,
        expected_sha256=None,
        timeout_seconds=clamped_timeout,
        client_request_id=req_id,
    )
    waited = await _wait_for_task_async(task["id"], clamped_wait)
    return await asyncio.to_thread(_format_task_response, waited or task, deduplicated=dedup)


async def _handle_patch_file_atomic(args: PatchFileAtomicArgs) -> dict[str, Any]:
    clean_path = config.validate_lexical_path(args.path)
    if not file_ops.HEX64_RE.fullmatch(args.expected_sha256):
        raise ValueError("expected_sha256 must be a 64-character lowercase hexadecimal SHA-256 string")
    edits_list = [e.model_dump() for e in args.edits]
    file_ops.validate_patch_edits(edits_list)
    clamped_max_file_bytes = max(1024, min(int(args.max_file_bytes), 4194304))
    clamped_timeout = max(5, min(int(args.timeout_seconds), 120))
    clamped_wait = max(0, min(int(args.wait_seconds), MAX_WAIT_SECONDS))
    req_id = args.client_request_id.strip() if isinstance(args.client_request_id, str) and args.client_request_id.strip() else None

    request_payload: dict[str, Any] = {
        "op": "patch",
        "path": clean_path,
        "expected_sha256": args.expected_sha256,
        "edits": edits_list,
        "dry_run": bool(args.dry_run),
        "max_file_bytes": clamped_max_file_bytes,
        "timeout_seconds": clamped_timeout,
    }
    task, dedup = await asyncio.to_thread(
        db.enqueue_file_task,
        op="patch",
        target_path=clean_path,
        request_payload=request_payload,
        dry_run=bool(args.dry_run),
        expected_sha256=args.expected_sha256,
        timeout_seconds=clamped_timeout,
        client_request_id=req_id,
    )
    waited = await _wait_for_task_async(task["id"], clamped_wait)
    return await asyncio.to_thread(_format_task_response, waited or task, deduplicated=dedup)


_STRICT_FILE_TOOL_DISPATCH["read_file_slice"] = _handle_read_file_slice
_STRICT_FILE_TOOL_DISPATCH["patch_file_atomic"] = _handle_patch_file_atomic


@mcp.tool(
    description=(
        "Read a controlled UTF-8 text file slice within allowed_project_roots by start_line or continuation cursor "
        "(0 LLM tokens, no subprocess). Returns content, full-file sha256, eof, and next_cursor. "
        "Prefer native Connected Folders tools when the directory is already connected."
    )
)
async def read_file_slice(
    path: str,
    start_line: int | None = None,
    max_lines: int = 200,
    max_bytes: int = 65536,
    cursor: str | None = None,
    timeout_seconds: int = 30,
    wait_seconds: int = DEFAULT_WAIT_SECONDS,
    client_request_id: str | None = None,
) -> dict[str, Any]:
    validated = ReadFileSliceArgs.model_validate(
        {
            "path": path,
            "start_line": start_line,
            "max_lines": max_lines,
            "max_bytes": max_bytes,
            "cursor": cursor,
            "timeout_seconds": timeout_seconds,
            "wait_seconds": wait_seconds,
            "client_request_id": client_request_id,
        }
    )
    return await _handle_read_file_slice(validated)


@mcp.tool(
    description=(
        "Atomically patch a controlled UTF-8 text file within allowed_project_roots using expected_sha256 conditional "
        "verification and exact multi-span replacements (supports dry_run preview). Serializes safely with same-project "
        "Agent/Shell write tasks. Prefer native Connected Folders tools when the directory is already connected."
    )
)
async def patch_file_atomic(
    path: str,
    expected_sha256: str,
    edits: list[dict[str, Any]],
    dry_run: bool = False,
    max_file_bytes: int = 2097152,
    timeout_seconds: int = 30,
    wait_seconds: int = DEFAULT_WAIT_SECONDS,
    client_request_id: str | None = None,
) -> dict[str, Any]:
    validated = PatchFileAtomicArgs.model_validate(
        {
            "path": path,
            "expected_sha256": expected_sha256,
            "edits": edits,
            "dry_run": dry_run,
            "max_file_bytes": max_file_bytes,
            "timeout_seconds": timeout_seconds,
            "wait_seconds": wait_seconds,
            "client_request_id": client_request_id,
        }
    )
    return await _handle_patch_file_atomic(validated)


@mcp.tool(
    description=(
        "Run a deterministic shell command directly on the host Worker (0 LLM tokens, ~1-5s). "
        "Prefer this for pytest/builds/linters/git/gh CLI. Only single-line commands verified by the "
        "read-only allowlist bypass same-project serialization (and enforce OS readonly write policy); "
        "unverified commands serialize safely unless strict_read_only=True (which fails closed without enqueuing)."
    )
)
async def run_host_command(
    command: str,
    cwd: str,
    read_only: bool = False,
    strict_read_only: bool = False,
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
    effective_read_only = bool(read_only) or bool(strict_read_only)
    ro_downgraded = False
    ro_reason: str | None = None
    clean_wp = write_policy.strip().lower()
    if strict_read_only and clean_wp in ("workspace", "host"):
        raise ValueError(
            f"strict_read_only=True conflicts with write_policy={clean_wp!r}; "
            "omit write_policy or use 'readonly'"
        )
    effective_mode = "workspace"
    if effective_read_only:
        ok, reason = verify_readonly_shell_command(command)
        if ok:
            effective_mode = "read_only"
        else:
            if strict_read_only:
                raise ValueError(f"strict_read_only rejected command: {reason}")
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
        read_only=effective_read_only,
        read_only_downgraded=ro_downgraded,
        read_only_reason=ro_reason,
        write_policy=clean_wp,
        timeout_seconds=timeout_seconds,
        client_request_id=client_request_id,
    )
    waited = await _wait_for_task_async(task["id"], wait_seconds)
    return await asyncio.to_thread(_format_task_response, waited or task, deduplicated=dedup)


def _resolve_authoritative_routing_config(caps: dict[str, Any] | None) -> routing.RoutingConfig:
    """Prefer Worker-published routing_config in capabilities.json over local MCP env."""
    if isinstance(caps, dict):
        raw_cfg = caps.get("routing_config")
        if isinstance(raw_cfg, dict):
            try:
                return routing.RoutingConfig.from_dict(raw_cfg)
            except Exception as exc:
                logger.debug("Invalid routing_config in capabilities.json, falling back to env: %s", exc)
    return routing.load_routing_config()


@mcp.tool(
    description=(
        "Read-only quota-aware route recommendation for a task_profile (e.g. 'code_review'). "
        "Does not accept prompt, create tasks, reserve quota, or invoke external CLIs. "
        "Returns the recommended candidate, all candidate scores/exclusions, snapshot timestamp, and refresh_required."
    )
)
async def recommend_route(
    task_profile: str = "code_review",
    cwd: str | None = None,
    mode: str = "workspace",
) -> dict[str, Any]:
    del cwd  # Accepted for caller context; routing config is NEVER loaded from target repositories.
    clean_profile = (task_profile or "").strip()
    if not clean_profile:
        raise ValueError("task_profile must be a non-empty string")
    if mode not in db.VALID_MODES:
        raise ValueError(f"Invalid mode={mode!r}; must be one of {db.VALID_MODES}")

    caps = await asyncio.to_thread(db.read_capabilities)
    routing_cfg = await asyncio.to_thread(_resolve_authoritative_routing_config, caps)
    alive, _hb_age = compute_worker_liveness(caps)
    snapshots, reservations, cooldowns, inflight_by_bucket = await asyncio.to_thread(
        db.get_routing_state,
        read_only_conn=True,
    )
    evaluation = routing.evaluate_route(
        now=datetime.now(timezone.utc),
        task_profile=clean_profile,
        routing_config=routing_cfg,
        capabilities=caps,
        snapshots=snapshots,
        reservations=reservations,
        cooldowns=cooldowns,
        inflight_by_bucket=inflight_by_bucket,
        worker_alive=alive,
    )
    snapshot_times = [s.observed_at for s in snapshots.values() if s.observed_at]
    snapshot_at = max(snapshot_times) if snapshot_times else (
        caps.get("capabilities_refreshed_at") if isinstance(caps, dict) else None
    )
    return {
        "profile": evaluation.profile,
        "routing_enabled": routing_cfg.enabled,
        "worker_alive": alive,
        "recommended": evaluation.selected.to_dict() if evaluation.selected is not None else None,
        "candidates": [c.to_dict() for c in evaluation.candidates],
        "refresh_required": evaluation.refresh_required,
        "retry_at": evaluation.retry_at,
        "reasons": list(evaluation.reasons),
        "snapshot_at": snapshot_at,
        "evaluated_at": evaluation.evaluated_at,
    }


@mcp.tool(
    description=(
        "Enqueue an asynchronous AI agent task on the host Worker (read_only tasks share a project read lock and "
        "run concurrently; write tasks serialize per project). Supports runner='agy', runner='codex', or "
        "opt-in quota-aware routing with runner='auto' and task_profile='code_review'."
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
    task_profile: str | None = None,
    group_id: str | None = None,
    parent_task_id: str | None = None,
    timeout_seconds: int = 1800,
    client_request_id: str | None = None,
) -> dict[str, Any]:
    clean_runner = (runner or "").strip().lower()
    clean_profile = task_profile.strip() if isinstance(task_profile, str) and task_profile.strip() else None

    if clean_runner != "auto" and clean_profile is not None:
        raise ValueError(
            f"task_profile={clean_profile!r} is only valid when runner='auto' (got runner={runner!r})"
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

    if clean_runner == "auto":
        has_explicit_model = isinstance(model, str) and bool(model.strip())
        has_explicit_effort = isinstance(effort, str) and bool(effort.strip())
        has_explicit_session = isinstance(session_id, str) and bool(session_id.strip())
        if has_explicit_model or has_explicit_effort or has_explicit_session:
            raise ValueError(
                "runner='auto' cannot be combined with explicit model, effort, or session_id"
            )
        caps = await asyncio.to_thread(db.read_capabilities)
        routing_cfg = await asyncio.to_thread(_resolve_authoritative_routing_config, caps)
        if not routing_cfg.enabled:
            raise ValueError("Auto-routing is disabled by host configuration (GCMCP_ROUTING_ENABLED=0)")
        effective_profile = clean_profile or "code_review"
        alive, _hb_age = compute_worker_liveness(caps)
        task, dedup, evaluation = await asyncio.to_thread(
            db.enqueue_auto_routed_task,
            task_profile=effective_profile,
            prompt=prompt,
            cwd=cwd,
            mode=mode,
            approval_mode=approval_mode,
            group_id=group_id,
            parent_task_id=parent_task_id,
            client_request_id=client_request_id,
            write_policy=write_policy.strip().lower(),
            timeout_seconds=timeout_seconds,
            routing_config=routing_cfg,
            capabilities=caps,
            worker_alive=alive,
        )
        if task is None:
            assert evaluation is not None
            return evaluation.to_fail_closed_dict()
        return await asyncio.to_thread(_format_task_response, task, deduplicated=dedup)

    if clean_runner not in AGENT_RUNNERS:
        raise ValueError(
            f"Invalid agent runner={runner!r}; registered agent runners: {sorted(AGENT_RUNNERS)} "
            "(or runner='auto'; use run_host_command for shell commands)"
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
    resp = await asyncio.to_thread(_format_task_response, task, deduplicated=dedup)
    quota_warning = await asyncio.to_thread(check_cached_model_quota_warning, clean_runner, model)
    if quota_warning is not None:
        resp["quota_warning"] = quota_warning
    return resp


@mcp.tool(
    description=(
        "Query task status, elapsed time, live_activity, structured summary, git_diff_stat, "
        "token_usage, session_id, file_result (for file tasks), and optional paginated log slices."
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
        else await asyncio.to_thread(db.get_task_with_file_result, task_id)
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
        "Inspect background Worker heartbeat, wake_mode, isolation policy, file_tools status, "
        "and all registered Runner capabilities (versions, models, quota usage)."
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
    config.adopt_maintenance_lock_fd()
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
