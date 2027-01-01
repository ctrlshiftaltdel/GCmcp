"""OpenAI Codex CLI (`codex`) Runner plugin with bucketed CODEX_HOME isolation and strict JSONL state machine."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import stat
from typing import Any, Literal, Mapping

from gcmcp import config as cfg_mod, isolation
from gcmcp.quota import parse_retry_after_seconds
from gcmcp.runners.base import (
    BuiltCommand,
    FailureClassification,
    ParsedRunResult,
    PoolType,
    ResolvedExecutionPolicy,
    RunnerCapabilities,
    RunnerPreparationPlan,
    SandboxWriteSpec,
    StreamUpdate,
    SymlinkOp,
    TaskSpec,
    TerminalState,
    build_sanitized_child_env,
)

USAGE_KEYS = ("input_tokens", "output_tokens", "cache_read_tokens", "total_tokens")
VALID_CODEX_EFFORTS = frozenset({"none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra", "persistent"})
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
MAX_SUMMARY_CHARS = 4000
MAX_STREAM_BUFFER_CHARS = 32768
MAX_MODELS_CACHE_BYTES = 2 * 1024 * 1024
MAX_REASONABLE_TOKEN_COUNT = 10**12

_BUCKET_LOCKS_GUARD = threading.Lock()
_BUCKET_LOCKS: dict[str, threading.Lock] = {}


def _get_bucket_lock(bucket_key: str) -> threading.Lock:
    with _BUCKET_LOCKS_GUARD:
        lock = _BUCKET_LOCKS.get(bucket_key)
        if lock is None:
            lock = threading.Lock()
            _BUCKET_LOCKS[bucket_key] = lock
        return lock


def default_codex_bin() -> str:
    env_bin = os.environ.get("GCMCP_CODEX_BIN") or os.environ.get("CODEX_BIN")
    if env_bin and env_bin.strip():
        return env_bin.strip()
    found = shutil.which("codex")
    if found:
        return found
    for candidate in (
        Path.home() / ".local" / "bin" / "codex",
        Path("/opt/homebrew/bin/codex"),
        Path("/usr/local/bin/codex"),
    ):
        if candidate.exists():
            return str(candidate)
    return "codex"


def default_codex_home_root() -> Path:
    env_root = os.environ.get("GCMCP_CODEX_HOME")
    if env_root and env_root.strip():
        return Path(os.path.expanduser(env_root.strip()))
    return Path.home() / ".cache" / "gcmcp" / "codex-home"


def default_codex_source_dir() -> Path:
    return Path.home() / ".codex"


def _parse_bounded_token_int(raw_usage: dict[str, Any], key: str) -> int | None:
    if key not in raw_usage:
        return 0
    value = raw_usage[key]
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 0 or value > MAX_REASONABLE_TOKEN_COUNT:
        return None
    return value


def _append_bounded(buf: list[str], current_len: int, text: str, max_chars: int = MAX_STREAM_BUFFER_CHARS) -> int:
    if not text:
        return current_len
    buf.append(text)
    current_len += len(text)
    if current_len > max_chars * 2:
        joined = "".join(buf)
        trimmed = joined[-max_chars:]
        buf.clear()
        buf.append(trimmed)
        return len(trimmed)
    return current_len


def _truncate_tail(text: str, max_chars: int = MAX_SUMMARY_CHARS) -> str:
    cleaned = text.strip()
    if len(cleaned) <= max_chars:
        return cleaned
    prefix = "...[truncated; showing tail; see log_path for full output]\n"
    return prefix + cleaned[-(max_chars - len(prefix)) :].lstrip()


def _truncate_head(text: str, max_chars: int = MAX_SUMMARY_CHARS) -> str:
    cleaned = text.strip()
    if len(cleaned) <= max_chars:
        return cleaned
    suffix = "\n...[truncated; see log_path for full output]"
    return cleaned[: max_chars - len(suffix)].rstrip() + suffix


def _validate_cli_token(name: str, value: str) -> None:
    if value.startswith("-"):
        raise ValueError(f"Invalid {name}={value!r}: must not start with '-'")
    if any(ch in value for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"Invalid {name}: contains control characters")


def _paths_overlap(a: Path, b: Path) -> bool:
    return cfg_mod.paths_overlap(a, b)


def _validate_codex_home_root(
    codex_home_root: Path,
    *,
    project_root: Path,
    bus_dir: Path,
    codex_source_dir: Path,
) -> Path:
    """Fail-closed validation of `GCMCP_CODEX_HOME` root & credential source overlap before bucket creation."""
    isolation.assert_no_symlink_components(codex_home_root)
    isolation.assert_no_symlink_components(codex_source_dir)
    if _paths_overlap(project_root, codex_source_dir):
        raise isolation.IsolationError(
            f"Refusing project_root ({project_root}) overlapping Codex credential source ({codex_source_dir})"
        )
    resolved = cfg_mod.canonicalize_path(codex_home_root)
    home_real = cfg_mod.canonicalize_path(Path.home())
    broad_forbidden = {
        cfg_mod.path_comparison_key("/"),
        cfg_mod.path_comparison_key(home_real),
        cfg_mod.path_comparison_key(home_real / ".cache"),
        cfg_mod.path_comparison_key("/tmp"),
        cfg_mod.path_comparison_key("/var"),
        cfg_mod.path_comparison_key("/Users") if Path("/Users").exists() else cfg_mod.path_comparison_key("/"),
    }
    if cfg_mod.path_comparison_key(resolved) in broad_forbidden:
        raise isolation.IsolationError(
            f"Refusing overly broad GCMCP_CODEX_HOME root: {resolved}"
        )
    for label, forbidden in (
        ("bus_dir", bus_dir),
        ("project_root", project_root),
        ("codex_source_dir (~/.codex)", codex_source_dir),
    ):
        if _paths_overlap(resolved, forbidden):
            raise isolation.IsolationError(
                f"Refusing GCMCP_CODEX_HOME ({resolved}) overlapping {label} ({forbidden})"
            )
    return resolved


def _extract_item_activity(item: dict[str, Any], phase: str) -> str | None:
    itype = str(item.get("type") or "").strip()
    if itype == "command_execution":
        cmd = str(item.get("command") or "").strip()
        short = " ".join(cmd.split())[:80]
        return f"cmd({phase}): {short}" if short else f"cmd({phase})"
    if itype == "file_change":
        changes = item.get("changes")
        if isinstance(changes, list) and changes:
            first = changes[0]
            if isinstance(first, dict) and first.get("path"):
                return f"file_change({phase}): {Path(str(first['path'])).name}"
        return f"file_change({phase})"
    if itype == "mcp_tool_call":
        tool = str(item.get("tool") or item.get("name") or "mcp").strip()
        return f"mcp({phase}): {tool}"
    if itype == "web_search":
        return f"web_search({phase})"
    if itype == "reasoning":
        return "reasoning"
    if itype == "agent_message":
        msg_phase = str(item.get("phase") or "").strip()
        return f"agent_message:{msg_phase}" if msg_phase else "agent_message"
    return None


class CodexStreamParser:
    """Strict finite-state JSONL event parser for `codex exec --json` (no `-o` temp file, bounded buffers).

    Legal transitions:
        INIT -> THREAD_STARTED -> TURN_STARTED -> COMPLETED | FAILED
        (Any out-of-order, duplicate/conflicting thread_id, or post-terminal event -> PROTOCOL_ERROR)
    """

    def __init__(self) -> None:
        self._stdout_lines: list[str] = []
        self._stderr_lines: list[str] = []
        self._stdout_len = 0
        self._stderr_len = 0
        self._final_answer_buf: list[str] = []
        self._final_answer_len = 0
        self._agent_message_buf: list[str] = []
        self._agent_message_len = 0

        self._state: Literal["INIT", "THREAD_STARTED", "TURN_STARTED", "COMPLETED", "FAILED", "PROTOCOL_ERROR"] = "INIT"
        self._implicit_turn: bool = False
        self._turn_started_seen: bool = False
        self._protocol_error_reason: str | None = None
        self._session_id: str | None = None
        self._side_effects_started = False
        self._terminal_error: str | None = None
        self._last_error_event: str | None = None
        self._usage: dict[str, int] | None = None

    def _fail_protocol(self, reason: str) -> None:
        self._state = "PROTOCOL_ERROR"
        if not self._protocol_error_reason:
            self._protocol_error_reason = reason

    def on_line_truncated(self, *, stream: Literal["stdout", "stderr"]) -> None:
        if stream == "stdout":
            self._fail_protocol("Stdout line exceeded stream line limit and was truncated")

    def feed_line(self, line: str, *, stream: Literal["stdout", "stderr"]) -> StreamUpdate:
        if stream == "stderr":
            self._stderr_len = _append_bounded(self._stderr_lines, self._stderr_len, line)
            return StreamUpdate(log_text=f"[stderr] {line}", is_progress=bool(line.strip()))

        self._stdout_len = _append_bounded(self._stdout_lines, self._stdout_len, line)
        line_s = line.strip()
        if not line_s.startswith("{"):
            return StreamUpdate(log_text=line, is_progress=bool(line_s))

        try:
            obj = json.loads(line_s)
        except (json.JSONDecodeError, ValueError, RecursionError):
            if "[line truncated: exceeded stream line limit]" in line_s:
                self._fail_protocol("Structured JSONL event exceeded stream line limit and was truncated")
            else:
                self._fail_protocol("Malformed or truncated JSONL event on stdout")
            return StreamUpdate(
                log_text=f"[protocol_error] {self._protocol_error_reason}\n",
                live_activity="protocol_error",
                is_progress=True,
            )
        if not isinstance(obj, dict):
            return StreamUpdate(log_text=line, is_progress=True)

        ev_type = obj.get("type")
        if not isinstance(ev_type, str):
            return StreamUpdate(log_text=line, is_progress=True)

        if ev_type == "thread.started":
            tid = obj.get("thread_id")
            if not isinstance(tid, str) or not UUID_RE.match(tid.strip()):
                self._fail_protocol(f"Invalid non-UUID thread_id in thread.started: {tid!r}")
                return StreamUpdate(log_text=f"[protocol_error] invalid thread_id={tid!r}\n", is_progress=True)
            clean_tid = tid.strip()
            if self._state == "INIT":
                self._session_id = clean_tid
                self._state = "THREAD_STARTED"
                return StreamUpdate(
                    log_text=f"[thread.started] thread_id={clean_tid}\n",
                    session_id=clean_tid,
                    live_activity="thread_started",
                    is_progress=True,
                )
            if self._session_id != clean_tid:
                self._fail_protocol(f"Conflicting thread_id: {self._session_id!r} vs {clean_tid!r}")
            else:
                self._fail_protocol(f"Duplicate thread.started in state {self._state}")
            return StreamUpdate(log_text=f"[protocol_error] {self._protocol_error_reason}\n", is_progress=True)

        if ev_type == "turn.started":
            self._side_effects_started = True
            if self._state == "THREAD_STARTED":
                self._state = "TURN_STARTED"
                self._turn_started_seen = True
                return StreamUpdate(
                    log_text="[turn.started]\n",
                    live_activity="thinking",
                    is_progress=True,
                )
            if self._state == "TURN_STARTED" and self._implicit_turn and not self._turn_started_seen:
                self._turn_started_seen = True
                self._implicit_turn = False
                return StreamUpdate(
                    log_text="[turn.started]\n",
                    live_activity="thinking",
                    is_progress=True,
                )
            self._fail_protocol(f"Illegal turn.started in state {self._state}")
            return StreamUpdate(log_text=f"[protocol_error] {self._protocol_error_reason}\n", is_progress=True)

        if ev_type in ("item.started", "item.updated", "item.completed"):
            if self._state == "THREAD_STARTED":
                self._state = "TURN_STARTED"
                self._implicit_turn = True
                self._side_effects_started = True
            if self._state != "TURN_STARTED":
                self._fail_protocol(f"Illegal {ev_type} in state {self._state}")
                return StreamUpdate(log_text=f"[protocol_error] {self._protocol_error_reason}\n", is_progress=True)
            item = obj.get("item")
            if not isinstance(item, dict):
                self._fail_protocol(f"Malformed {ev_type}: missing or non-dict item")
                return StreamUpdate(log_text=f"[protocol_error] {self._protocol_error_reason}\n", is_progress=True)
            itype = str(item.get("type") or "")
            if itype in ("command_execution", "file_change", "mcp_tool_call", "web_search"):
                self._side_effects_started = True
            phase = ev_type.split(".", 1)[1]
            activity = _extract_item_activity(item, phase)

            if ev_type == "item.completed" and itype == "agent_message":
                text = str(item.get("text") or "").strip()
                if text:
                    sep = "\n\n" if self._agent_message_buf else ""
                    self._agent_message_len = _append_bounded(
                        self._agent_message_buf,
                        self._agent_message_len,
                        sep + text,
                    )
                    if item.get("phase") == "final_answer":
                        fsep = "\n\n" if self._final_answer_buf else ""
                        self._final_answer_len = _append_bounded(
                            self._final_answer_buf,
                            self._final_answer_len,
                            fsep + text,
                        )
                    return StreamUpdate(
                        log_text=f"[agent_message] {text}\n",
                        live_activity=activity,
                        is_progress=True,
                    )
                return StreamUpdate(log_text="", live_activity=activity, is_progress=True)

            if ev_type == "item.completed" and itype == "command_execution":
                cmd = str(item.get("command") or "").strip()
                rc = item.get("exit_code")
                return StreamUpdate(
                    log_text=f"→ cmd(rc={rc}): {' '.join(cmd.split())[:160]}\n",
                    live_activity=activity,
                    is_progress=True,
                )

            if ev_type == "item.completed" and itype == "file_change":
                return StreamUpdate(
                    log_text=f"→ {activity}\n",
                    live_activity=activity,
                    is_progress=True,
                )

            return StreamUpdate(log_text="", live_activity=activity, is_progress=True)

        if ev_type == "turn.completed":
            if self._state != "TURN_STARTED":
                self._fail_protocol(f"Illegal turn.completed in state {self._state}")
                return StreamUpdate(log_text=f"[protocol_error] {self._protocol_error_reason}\n", is_progress=True)
            raw_usage = obj.get("usage")
            parsed_usage: dict[str, int] | None = None
            if raw_usage is not None:
                if not isinstance(raw_usage, dict):
                    self._usage = None
                    self._fail_protocol("Malformed non-dict usage in turn.completed")
                    return StreamUpdate(
                        log_text=f"[protocol_error] {self._protocol_error_reason}\n",
                        live_activity="protocol_error",
                        is_progress=True,
                    )
                inp = _parse_bounded_token_int(raw_usage, "input_tokens")
                out = _parse_bounded_token_int(raw_usage, "output_tokens")
                cached = _parse_bounded_token_int(raw_usage, "cached_input_tokens")
                if inp is None or out is None or cached is None or (inp + out) > MAX_REASONABLE_TOKEN_COUNT:
                    self._usage = None
                    self._fail_protocol("Invalid or out-of-range token usage values in turn.completed")
                    return StreamUpdate(
                        log_text=f"[protocol_error] {self._protocol_error_reason}\n",
                        live_activity="protocol_error",
                        is_progress=True,
                    )
                parsed_usage = {
                    "input_tokens": inp,
                    "output_tokens": out,
                    "cache_read_tokens": cached,
                    "total_tokens": inp + out,
                }
            self._state = "COMPLETED"
            self._last_error_event = None
            self._usage = parsed_usage
            usage_str = f" tokens={self._usage['total_tokens']}" if self._usage else ""
            return StreamUpdate(
                log_text=f"[turn.completed]{usage_str}\n",
                live_activity="turn_completed",
                session_id=self._session_id,
                is_progress=True,
            )

        if ev_type == "turn.failed":
            err = obj.get("error")
            msg = ""
            if isinstance(err, dict):
                msg = str(err.get("message") or err.get("error") or "").strip()
            elif isinstance(err, str):
                msg = err.strip()
            if msg:
                self._terminal_error = msg
            if self._state in ("INIT", "THREAD_STARTED", "TURN_STARTED"):
                self._state = "FAILED"
            else:
                self._fail_protocol(f"Illegal turn.failed in state {self._state}")
            return StreamUpdate(
                log_text=f"[turn.failed] {msg}\n",
                live_activity="turn_failed",
                is_progress=True,
            )

        if ev_type == "error":
            msg = str(obj.get("message") or obj.get("error") or "").strip()
            if msg:
                self._last_error_event = msg
            if self._state in ("COMPLETED", "FAILED", "PROTOCOL_ERROR"):
                self._fail_protocol(f"Unexpected error event after terminal state {self._state}")
                return StreamUpdate(
                    log_text=f"[protocol_error] {self._protocol_error_reason}\n",
                    live_activity="protocol_error",
                    is_progress=True,
                )
            return StreamUpdate(
                log_text=f"[error] {msg}\n",
                live_activity="error",
                is_progress=True,
            )

        return StreamUpdate(log_text="", is_progress=True)

    def finalize(
        self,
        *,
        exit_code: int | None,
        aux_files: dict[str, Path],
        prefer_error: bool = False,
    ) -> ParsedRunResult:
        del aux_files  # Pure JSONL state machine: never reads task-writable aux files.
        raw_stdout = "".join(self._stdout_lines).strip()
        raw_stderr = "".join(self._stderr_lines).strip()

        terminal_state: TerminalState
        protocol_valid: bool
        error_code: str | None = None
        structured_error: str | None = None

        if self._state == "COMPLETED":
            terminal_state = "completed"
            protocol_valid = True
        elif self._state == "FAILED":
            terminal_state = "failed"
            protocol_valid = True
            error_code = "turn_failed"
            structured_error = self._terminal_error or self._last_error_event
        elif self._state == "PROTOCOL_ERROR":
            terminal_state = "failed"
            protocol_valid = False
            error_code = "protocol_error"
            structured_error = self._protocol_error_reason or self._terminal_error
        elif self._last_error_event:
            terminal_state = "failed"
            protocol_valid = True
            error_code = "error_event"
            structured_error = self._last_error_event
        else:
            terminal_state = "incomplete"
            protocol_valid = False
            error_code = "incomplete_stream"

        final_text = "".join(self._final_answer_buf).strip()
        agent_text = "".join(self._agent_message_buf).strip()
        answer_text = final_text or agent_text

        if prefer_error or not protocol_valid or terminal_state in ("failed", "incomplete"):
            err = (
                structured_error
                or raw_stderr
                or answer_text
                or raw_stdout
                or "(no output)"
            )
            summary = _truncate_head(err, MAX_SUMMARY_CHARS)
        else:
            body = answer_text or raw_stdout or raw_stderr or "(no output)"
            summary = _truncate_tail(body, MAX_SUMMARY_CHARS)

        clean_summary = summary.encode("utf-8", errors="replace").decode("utf-8")
        clean_struct_err = (
            structured_error.encode("utf-8", errors="replace").decode("utf-8")
            if structured_error is not None
            else None
        )

        return ParsedRunResult(
            summary=clean_summary,
            session_id=self._session_id if protocol_valid else None,
            token_usage=self._usage,
            denied_actions=[],
            terminal_state=terminal_state,
            protocol_valid=protocol_valid,
            side_effects_started=self._side_effects_started,
            error_code=error_code,
            structured_error=clean_struct_err,
        )


def _probe_codex_version(codex_bin: str, timeout: float = 5.0) -> str | None:
    try:
        proc = subprocess.run(
            [codex_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        return out if proc.returncode == 0 and out else None
    except Exception:
        return None


def _read_models_cache(codex_source_dir: Path) -> list[dict[str, Any]]:
    """Bounded read-only parse of `~/.codex/models_cache.json`; degrades cleanly to [] on any error."""
    cache_path = codex_source_dir / "models_cache.json"
    try:
        if cache_path.is_symlink() or not cache_path.is_file():
            return []
        if cache_path.stat().st_size > MAX_MODELS_CACHE_BYTES:
            return []
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    raw_models = data.get("models")
    if not isinstance(raw_models, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_models:
        if not isinstance(item, dict):
            continue
        if item.get("visibility") != "list":
            continue
        slug = item.get("slug")
        if not isinstance(slug, str) or not slug.strip():
            continue
        entry: dict[str, Any] = {
            "id": slug.strip(),
            "label": str(item.get("display_name") or slug).strip(),
        }
        levels = item.get("supported_reasoning_levels")
        if isinstance(levels, list):
            efforts = [
                str(lvl["effort"]).strip()
                for lvl in levels
                if isinstance(lvl, dict) and isinstance(lvl.get("effort"), str) and lvl["effort"].strip()
            ]
            if efforts:
                entry["efforts"] = efforts
        out.append(entry)
    return out


def _classify_error_text(text: str, *, from_structured_error: bool = False) -> FailureClassification | None:
    lower = text.lower()
    if any(
        tok in lower
        for tok in (
            "hit your usage limit",
            "usage limit",
            "quota exceeded",
            "insufficient_quota",
            "billing hard limit",
            "credit balance",
        )
    ):
        return FailureClassification(
            failure_class="quota_exhausted",
            retryable_startup=False,
            invalidate_capabilities=True,
            reason="quota_exhausted",
            from_structured_error=from_structured_error,
        )
    if any(
        tok in lower
        for tok in (
            "rate limit",
            "rate_limit",
            "too many requests",
            "http 429",
            "status 429",
            "429 too many",
        )
    ):
        return FailureClassification(
            failure_class="rate_limited",
            retryable_startup=False,
            invalidate_capabilities=True,
            reason="rate_limited",
            from_structured_error=from_structured_error,
            retry_after_seconds=parse_retry_after_seconds(text),
        )
    if any(
        tok in lower
        for tok in (
            "unauthorized",
            "unauthenticated",
            "invalid_api_key",
            "invalid api key",
            "401 unauthorized",
            "login required",
            "authentication failed",
            "not logged in",
        )
    ):
        return FailureClassification(
            failure_class="auth_error",
            retryable_startup=False,
            invalidate_capabilities=True,
            reason="auth_error",
            from_structured_error=from_structured_error,
        )
    return None


class CodexRunner:
    """Runner plugin for OpenAI Codex CLI (`codex-cli 0.180.0+`)."""

    name: str = "codex"
    pool_type: PoolType = "agent"

    def __init__(
        self,
        codex_bin: str | None = None,
        *,
        codex_home_root: Path | None = None,
        codex_source_dir: Path | None = None,
        bus_dir: Path | None = None,
    ) -> None:
        self.codex_bin = codex_bin or default_codex_bin()
        self._explicit_home_root = codex_home_root
        self.codex_source_dir = codex_source_dir or default_codex_source_dir()
        self._explicit_bus_dir = bus_dir

    def _home_root(self, env: Mapping[str, str] | None = None) -> Path:
        if self._explicit_home_root is not None:
            return self._explicit_home_root
        if env is not None:
            env_root = env.get("GCMCP_CODEX_HOME")
            if env_root and env_root.strip():
                return Path(os.path.expanduser(env_root.strip()))
        return default_codex_home_root()

    def _bus_dir(self) -> Path:
        return self._explicit_bus_dir or cfg_mod.get_bus_dir()

    def sensitive_paths(self, env: Mapping[str, str]) -> tuple[Path, ...]:
        return (self.codex_source_dir, self._home_root(env))

    def telemetry_sessions_roots(self, env: Mapping[str, str] | None = None) -> list[Path]:
        """Return validated read-only Codex sessions roots (trusted credential source only)."""
        del env
        from gcmcp import quota as quota_mod

        return quota_mod.discover_codex_sessions_roots(
            codex_source_dir=self.codex_source_dir,
        )

    def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
        isolation.validate_policy_combination(policy.mode, policy.effective_write_policy, policy.approval_mode)
        if not task.prompt.strip():
            raise ValueError("Task prompt cannot be empty")
        if task.effort and task.effort.strip().lower() not in VALID_CODEX_EFFORTS:
            raise ValueError(
                f"Invalid codex effort {task.effort!r}; must be one of {sorted(VALID_CODEX_EFFORTS)}"
            )
        if task.model:
            _validate_cli_token("model", str(task.model).strip())
        if task.session_id:
            sid = str(task.session_id).strip()
            if not UUID_RE.match(sid):
                raise ValueError(
                    f"Invalid codex session_id={sid!r}; must be a canonical UUID (thread names are not permitted)"
                )

    def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
        ver = _probe_codex_version(self.codex_bin, timeout=min(5.0, max(1.0, float(timeout))))
        if not ver:
            return RunnerCapabilities(
                name=self.name,
                available=False,
                binary=self.codex_bin,
                error="codex_not_found_or_probe_failed",
            )
        models = _read_models_cache(self.codex_source_dir)
        return RunnerCapabilities(
            name=self.name,
            available=True,
            binary=self.codex_bin,
            version=ver,
            models=models,
        )

    def _compute_bucket_path(
        self,
        policy: ResolvedExecutionPolicy,
        env: Mapping[str, str] | None = None,
    ) -> Path:
        root = _validate_codex_home_root(
            self._home_root(env),
            project_root=policy.project_root,
            bus_dir=self._bus_dir(),
            codex_source_dir=self.codex_source_dir,
        )
        proj_key = cfg_mod.path_comparison_key(policy.project_root)
        proj_hash = hashlib.sha256(proj_key.encode("utf-8")).hexdigest()[:16]
        return root / policy.policy_domain / proj_hash

    def plan_preparation(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        env: Mapping[str, str],
    ) -> RunnerPreparationPlan:
        """Pure two-phase preparation plan for Codex (zero filesystem writes)."""
        del task
        isolation.validate_policy_combination(policy.mode, policy.effective_write_policy, policy.approval_mode)
        bucket = self._compute_bucket_path(policy, env)
        root = bucket.parents[1]
        lock_file = root / ".bucket.lock"

        symlinks: list[SymlinkOp] = []
        stale_unlinks: list[Path] = []
        for entry_name in ("auth.json", "config.toml"):
            src = self.codex_source_dir / entry_name
            dst = bucket / entry_name
            if src.exists() or src.is_symlink():
                isolation.assert_no_symlink_components(src)
                if src.is_symlink() or not src.is_file():
                    raise isolation.IsolationError(
                        f"Refusing non-regular or symlink Codex source file: {src}"
                    )
                src_st = os.lstat(str(src))
                if not stat.S_ISREG(src_st.st_mode):
                    raise isolation.IsolationError(
                        f"Refusing non-regular Codex source file: {src}"
                    )
                src_real = Path(os.path.realpath(str(src)))
                symlinks.append(
                    SymlinkOp(
                        link_path=dst,
                        target_path=src_real,
                        source_dev=src_st.st_dev,
                        source_ino=src_st.st_ino,
                    )
                )
            else:
                stale_unlinks.append(dst)

        deny_list: list[Path] = [
            bucket / "auth.json",
            bucket / "config.toml",
        ]
        if self.codex_source_dir.is_dir() and not self.codex_source_dir.is_symlink():
            deny_list.extend(
                [
                    self.codex_source_dir / "auth.json",
                    self.codex_source_dir / "config.toml",
                ]
            )

        tmp_str = str(task_tmp_dir)
        overrides: dict[str, str] = {
            "TMPDIR": tmp_str,
            "TEMP": tmp_str,
            "TMP": tmp_str,
            "GOTMPDIR": tmp_str,
            "CODEX_HOME": str(bucket),
        }
        if policy.effective_write_policy == "readonly":
            overrides["GIT_OPTIONAL_LOCKS"] = "0"
        child_env = build_sanitized_child_env(env, overrides)

        return RunnerPreparationPlan(
            prep_mkdir_dirs=(root, bucket),
            prep_chmod_dirs=((bucket, 0o700),),
            prep_lock_files=(lock_file,),
            prep_symlinks=tuple(symlinks),
            prep_stale_unlink_entries=tuple(stale_unlinks),
            sandbox_write_spec=SandboxWriteSpec(
                subpaths=(bucket,),
                deny_literals=tuple(deny_list),
            ),
            sensitive_paths=self.sensitive_paths(env),
            child_env=child_env,
            bucket_path=bucket,
            codex_source_dir=self.codex_source_dir,
        )

    def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
        """Materialize CODEX_HOME bucket with in-bucket-lock re-verification & concurrent idempotency."""
        bucket = plan.bucket_path
        if bucket is None:
            return
        root = bucket.parents[1]
        source_dir = plan.codex_source_dir or self.codex_source_dir
        isolation.ensure_safe_runner_state_dir(root)
        lock = _get_bucket_lock(str(bucket))
        lock_file = plan.prep_lock_files[0] if plan.prep_lock_files else (root / ".bucket.lock")
        with lock:
            lf_fd = os.open(
                str(lock_file),
                os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                0o600,
            )
            try:
                fcntl.flock(lf_fd, fcntl.LOCK_EX)
                for d in plan.prep_mkdir_dirs:
                    isolation.ensure_safe_runner_state_dir(d)
                for d, mode in plan.prep_chmod_dirs:
                    try:
                        os.chmod(d, mode)
                    except OSError as exc:
                        raise isolation.IsolationError(
                            f"Failed setting mode {oct(mode)} on Codex bucket {d}: {exc}"
                        ) from exc

                # In-lock re-verification for planned symlinks (idempotent under concurrency).
                for sym in plan.prep_symlinks:
                    src = source_dir / sym.link_path.name
                    if not (src.exists() or src.is_symlink()):
                        raise isolation.IsolationError(
                            f"Codex source credential vanished between plan and prepare: {src}"
                        )
                    isolation.assert_no_symlink_components(src)
                    src_st = os.lstat(str(src))
                    if stat.S_ISLNK(src_st.st_mode) or not stat.S_ISREG(src_st.st_mode):
                        raise isolation.IsolationError(
                            f"Refusing non-regular or symlink Codex source file: {src}"
                        )
                    if (
                        sym.source_dev is not None
                        and sym.source_ino is not None
                        and (src_st.st_dev, src_st.st_ino) != (sym.source_dev, sym.source_ino)
                    ):
                        raise isolation.IsolationError(
                            f"Codex source credential identity drifted between plan and prepare: {src}"
                        )
                    src_real = Path(os.path.realpath(str(src)))
                    if src_real != sym.target_path:
                        raise isolation.IsolationError(
                            f"Codex source credential target drifted between plan and prepare: {src}"
                        )
                    dst = sym.link_path
                    try:
                        dst_st = os.lstat(str(dst))
                    except FileNotFoundError:
                        dst_st = None
                    if dst_st is not None:
                        if not stat.S_ISLNK(dst_st.st_mode):
                            raise isolation.IsolationError(
                                f"Refusing to overwrite non-symlink entry in Codex bucket: {dst}"
                            )
                        if os.readlink(dst) != str(src_real):
                            dst.unlink()
                            dst.symlink_to(src_real)
                    else:
                        dst.symlink_to(src_real)

                # In-lock re-verification before unlinking stale entries: fail-closed if source
                # reappeared between plan and prepare, and NEVER unlink a non-symlink file.
                for stale in plan.prep_stale_unlink_entries:
                    src = source_dir / stale.name
                    if src.exists() or src.is_symlink():
                        raise isolation.IsolationError(
                            f"Codex source credential appeared between plan and prepare (replan required): {src}"
                        )
                    try:
                        stale_st = os.lstat(str(stale))
                    except FileNotFoundError:
                        stale_st = None
                    if stale_st is not None:
                        if not stat.S_ISLNK(stale_st.st_mode):
                            raise isolation.IsolationError(
                                f"Refusing to unlink non-symlink entry at missing Codex credential: {stale}"
                            )
                        stale.unlink()
            finally:
                try:
                    fcntl.flock(lf_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(lf_fd)

    def build_command(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        plan: RunnerPreparationPlan,
    ) -> BuiltCommand:
        del task_tmp_dir  # Pure JSONL stream; no `-o` output file in task_tmp_dir.
        isolation.validate_policy_combination(policy.mode, policy.effective_write_policy, policy.approval_mode)

        bypass_sandbox = False
        if policy.effective_write_policy in ("readonly", "workspace"):
            # Outer macOS Seatbelt enforces readonly/workspace; disable nested Codex Seatbelt to avoid EPERM.
            global_flags = ["-a", "never", "-s", "danger-full-access", "-C", str(policy.cwd)]
        elif policy.mode == "full" and policy.effective_write_policy == "host":
            if policy.approval_mode == "auto":
                global_flags = ["-C", str(policy.cwd)]
                bypass_sandbox = True
            else:
                global_flags = ["-s", "workspace-write", "-C", str(policy.cwd)]
        else:
            raise isolation.IsolationError(
                f"Illegal Codex policy combination: mode={policy.mode!r}, "
                f"effective_write_policy={policy.effective_write_policy!r}"
            )

        bucket_str = plan.child_env.get("CODEX_HOME") or (str(plan.bucket_path) if plan.bucket_path else "")
        if not bucket_str:
            raise isolation.IsolationError("Missing CODEX_HOME in RunnerPreparationPlan")

        sub_flags = ["--json", "--skip-git-repo-check"]
        if bypass_sandbox:
            sub_flags.append("--dangerously-bypass-approvals-and-sandbox")
        if task.model:
            sub_flags.extend(["-m", str(task.model).strip()])
        if task.effort:
            sub_flags.extend(["--effort", task.effort.strip().lower()])

        if task.session_id:
            argv = [
                self.codex_bin,
                *global_flags,
                "exec",
                "resume",
                *sub_flags,
                str(task.session_id).strip(),
                "-",
            ]
        else:
            argv = [
                self.codex_bin,
                *global_flags,
                "exec",
                *sub_flags,
                "-",
            ]

        return BuiltCommand(
            argv=argv,
            env_overrides={"CODEX_HOME": bucket_str},
            aux_files={},
            text_stream=True,
            stdin_data=task.prompt,
            redacted_argv=list(argv),
        )

    def create_stream_parser(self) -> CodexStreamParser:
        return CodexStreamParser()

    def classify_failure(
        self,
        *,
        exit_code: int | None,
        parsed: ParsedRunResult,
        stderr_tail: str,
    ) -> FailureClassification:
        if parsed.error_code == "protocol_error":
            return FailureClassification(failure_class="protocol_error", retryable_startup=False, reason="protocol_error")
        if exit_code == 0 and parsed.protocol_valid and parsed.terminal_state == "completed":
            return FailureClassification(failure_class="ok")

        transient_tokens = (
            "connection reset by peer",
            "tls handshake timeout",
            "temporary failure in name resolution",
            "dns error",
            "unexpected eof",
            "connection refused",
            "i/o timeout",
            "network is unreachable",
        )
        zero_tokens = parsed.token_usage is None or parsed.token_usage.get("total_tokens", 0) == 0

        # Evaluate ALL structured stream error classes BEFORE exit_code == 124 and stderr.
        # (Genuine Worker-enforced timeouts are handled directly in worker.py before classify_failure.)
        if parsed.structured_error:
            hit = _classify_error_text(parsed.structured_error, from_structured_error=True)
            if hit is not None:
                return hit
            if not parsed.side_effects_started and zero_tokens:
                if any(tok in parsed.structured_error.lower() for tok in transient_tokens):
                    return FailureClassification(
                        failure_class="startup_error",
                        retryable_startup=True,
                        reason="transient_startup_error",
                        from_structured_error=True,
                    )
            if not parsed.protocol_valid or parsed.error_code == "protocol_error":
                return FailureClassification(failure_class="protocol_error", reason=parsed.error_code or "protocol_error")

        if exit_code == 124:
            return FailureClassification(failure_class="timeout")

        if stderr_tail:
            hit = _classify_error_text(stderr_tail, from_structured_error=False)
            if hit is not None:
                return hit
            if not parsed.side_effects_started and zero_tokens:
                if any(tok in stderr_tail.lower() for tok in transient_tokens):
                    return FailureClassification(
                        failure_class="startup_error",
                        retryable_startup=True,
                        reason="transient_startup_error",
                    )

        if not parsed.protocol_valid or (exit_code == 0 and parsed.terminal_state == "incomplete"):
            return FailureClassification(failure_class="protocol_error", reason=parsed.error_code or "incomplete_stream")

        return FailureClassification(failure_class="runtime_error")
