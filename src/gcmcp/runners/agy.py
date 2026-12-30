"""Antigravity CLI (`agy`) Runner plugin with least-privilege Seatbelt state paths and bounded stream-json parser."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import time
from typing import Any, Literal, Mapping

from gcmcp import isolation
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
    TaskSpec,
    build_sanitized_child_env,
)

USAGE_KEYS = ("input_tokens", "output_tokens", "cache_read_tokens", "total_tokens")
VALID_AGY_EFFORTS = frozenset({"none", "low", "medium", "high", "xhigh", "max"})
MAX_SUMMARY_CHARS = 4000
MAX_STREAM_BUFFER_CHARS = 32768


def default_agy_bin() -> str:
    env_bin = os.environ.get("GCMCP_AGY_BIN") or os.environ.get("AGY_BIN")
    if env_bin and env_bin.strip():
        return env_bin.strip()
    found = shutil.which("agy")
    if found:
        return found
    for candidate in (
        Path("/opt/homebrew/bin/agy"),
        Path("/usr/local/bin/agy"),
        Path.home() / ".local" / "bin" / "agy",
    ):
        if candidate.exists():
            return str(candidate)
    return "agy"


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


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


def _short_params(params: Any, limit: int = 120) -> str:
    if not isinstance(params, dict):
        return ""
    text = " ".join(f"{k}={v}" for k, v in params.items())
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _extract_session_id(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    for key in ("conversation_id", "conversationId", "session_id", "sessionId"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for nested_key in ("metadata", "meta", "result", "data", "session"):
        nested = obj.get(nested_key)
        if isinstance(nested, dict):
            found = _extract_session_id(nested)
            if found:
                return found
    return None


def _extract_summary_text(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    for key in ("result", "response", "output", "text", "summary", "message", "content", "error"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
        if isinstance(val, dict):
            nested = _extract_summary_text(val)
            if nested:
                return nested
        if isinstance(val, list):
            parts = [
                p
                for item in val
                if (p := (item.strip() if isinstance(item, str) else _extract_summary_text(item)))
            ]
            if parts:
                return "\n".join(parts)
    return None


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


class AgyStreamParser:
    """Bounded incremental NDJSON stream parser for `agy --output-format stream-json`."""

    def __init__(self) -> None:
        self._stdout_lines: list[str] = []
        self._stderr_lines: list[str] = []
        self._text_deltas: list[str] = []
        self._stdout_len = 0
        self._stderr_len = 0
        self._text_delta_len = 0
        self._session_id: str | None = None
        self._last_text: str | None = None
        self._last_obj: dict[str, Any] | None = None
        self._result_error: str | None = None
        self._stderr_error: str | None = None
        self._step_usage = dict.fromkeys(USAGE_KEYS, 0)
        self._has_steps = False
        self._result_usage: dict[str, int] | None = None
        self._denied_actions: list[str] = []

    def feed_line(self, line: str, *, stream: Literal["stdout", "stderr"]) -> StreamUpdate:
        if stream == "stderr":
            self._stderr_len = _append_bounded(self._stderr_lines, self._stderr_len, line)
            if "AGY_ERROR:" in line:
                raw_json = line.split("AGY_ERROR:", 1)[1].strip()
                try:
                    payload = json.loads(raw_json)
                    if isinstance(payload, dict):
                        for k in ("short_error", "error", "message"):
                            v = payload.get(k)
                            if isinstance(v, str) and v.strip():
                                self._stderr_error = v.strip()
                                break
                except json.JSONDecodeError:
                    pass
            root_idle = "root agent idle; waiting for" in line.lower()
            return StreamUpdate(
                log_text=f"[stderr] {line}",
                root_idle_detected=root_idle,
                is_progress=not root_idle,
            )

        self._stdout_len = _append_bounded(self._stdout_lines, self._stdout_len, line)
        line_s = line.strip()
        if not line_s.startswith("{"):
            return StreamUpdate(log_text=line, is_progress=bool(line_s))

        try:
            obj = json.loads(line_s)
        except json.JSONDecodeError:
            return StreamUpdate(log_text=line, is_progress=True)
        if not isinstance(obj, dict):
            return StreamUpdate(log_text=line, is_progress=True)

        self._last_obj = obj
        found_sid = _extract_session_id(obj)
        if found_sid:
            self._session_id = found_sid
        found_txt = _extract_summary_text(obj)
        if found_txt:
            self._last_text = found_txt

        event = obj.get("event")
        if event == "init":
            return StreamUpdate(
                log_text=f"[init] session_id={self._session_id}\n",
                session_id=self._session_id,
                live_activity="initialized",
                is_progress=True,
            )

        if event == "step_update":
            step = obj.get("step_update")
            if not isinstance(step, dict):
                return StreamUpdate(log_text="", is_progress=True)
            if step.get("state") == "DONE" and isinstance(step.get("usage"), dict):
                self._has_steps = True
                for k in USAGE_KEYS:
                    self._step_usage[k] += _safe_int(step["usage"].get(k), 0)
            delta = step.get("text_delta")
            if delta:
                delta_str = str(delta)
                self._text_delta_len = _append_bounded(self._text_deltas, self._text_delta_len, delta_str)
                return StreamUpdate(log_text=delta_str, is_progress=True)
            if step.get("step_type") == "tool" and step.get("state") in ("DONE", "ERROR"):
                raw_info = step.get("tool_info")
                info = raw_info if isinstance(raw_info, dict) else {}
                name = step.get("tool_name") or info.get("name") or "tool"
                params = _short_params(info.get("parameters"))
                if step.get("state") == "ERROR":
                    err = info.get("error") or {}
                    err_raw = err.get("message") if isinstance(err, dict) else err
                    err_lines = str(err_raw or "").splitlines()
                    msg = (err_lines[0] if err_lines else "")[:200]
                    return StreamUpdate(
                        log_text=f"✗ {name} {params} -> {msg}\n",
                        live_activity=f"tool error: {name}",
                        is_progress=True,
                    )
                return StreamUpdate(
                    log_text=f"→ {name} {params}\n",
                    live_activity=f"tool: {name}",
                    is_progress=True,
                )
            return StreamUpdate(log_text="", is_progress=True)

        if event == "result":
            result = obj.get("result")
            if isinstance(result, dict):
                if isinstance(result.get("usage"), dict):
                    self._result_usage = {k: _safe_int(result["usage"].get(k), 0) for k in USAGE_KEYS}
                for item in result.get("denied_actions") or ():
                    if isinstance(item, dict) and item.get("action"):
                        self._denied_actions.append(str(item["action"]))
                err = result.get("error")
                if isinstance(err, str) and err.strip():
                    self._result_error = err.strip()
                parts = [f"[result] status={result.get('status')}", f"turns={result.get('num_turns')}"]
                if self._result_usage:
                    parts.append(f"conversation_tokens={self._result_usage.get('total_tokens')}")
                if self._denied_actions:
                    parts.append(f"denied_actions={','.join(self._denied_actions)}")
                if self._result_error:
                    parts.append(f"error={self._result_error}")
                return StreamUpdate(
                    log_text=" ".join(parts) + "\n",
                    live_activity=f"result: {result.get('status')}",
                    session_id=self._session_id,
                    is_progress=True,
                )

        if isinstance(obj.get("error"), str) and obj["error"].strip():
            self._result_error = obj["error"].strip()
        return StreamUpdate(log_text=line, is_progress=True)

    def finalize(
        self,
        *,
        exit_code: int | None,
        aux_files: dict[str, Path],
        prefer_error: bool = False,
    ) -> ParsedRunResult:
        usage = self._step_usage if self._has_steps else self._result_usage
        raw_stdout = "".join(self._stdout_lines).strip()
        raw_stderr = "".join(self._stderr_lines).strip()
        delta_text = "".join(self._text_deltas).strip()

        if prefer_error:
            err = (
                self._stderr_error
                or self._result_error
                or raw_stderr
                or self._last_text
                or delta_text
                or raw_stdout
                or "(no output)"
            )
            summary = _truncate_head(err, MAX_SUMMARY_CHARS)
        else:
            body = (
                self._last_text
                or delta_text
                or (json.dumps(self._last_obj, ensure_ascii=False) if self._last_obj else None)
                or raw_stdout
                or raw_stderr
                or "(no output)"
            )
            summary = _truncate_tail(body, MAX_SUMMARY_CHARS)

        return ParsedRunResult(
            summary=summary,
            session_id=self._session_id,
            token_usage=usage,
            denied_actions=list(self._denied_actions),
        )


def _probe_subcmd(agy_bin: str, args: list[str], timeout: float = 8.0) -> str | None:
    try:
        proc = subprocess.run([agy_bin, *args], capture_output=True, text=True, timeout=timeout, check=False)
        out = (proc.stdout or "").strip()
        return out if proc.returncode == 0 and out else None
    except Exception:
        return None


def _parse_models(raw: str | None) -> list[dict[str, str]]:
    if not raw:
        return []
    out: list[dict[str, str]] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        if "\t" in s:
            mid, label = s.split("\t", 1)
            out.append({"id": mid.strip(), "label": label.strip()})
        else:
            out.append({"id": s, "label": s})
    return out


def _parse_agents(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [line.strip().split("\t", 1)[0].strip() for line in raw.splitlines() if line.strip()]


def _parse_usage(raw: str | None) -> list[dict[str, str]]:
    if not raw:
        return []
    rows: list[dict[str, str]] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        parts = [p.strip() for p in s.split("\t")]
        if len(parts) >= 3:
            entry = {"group": parts[0], "metric": parts[1], "remaining": parts[2]}
            if len(parts) >= 4 and parts[3]:
                entry["reset_at"] = parts[3]
            rows.append(entry)
        else:
            rows.append({"raw": s})
    return rows


class AgyRunner:
    """Runner plugin for Antigravity CLI (`agy 1.6.4+`)."""

    name: str = "agy"
    pool_type: PoolType = "agent"

    def __init__(self, agy_bin: str | None = None, *, agy_state_root: Path | None = None) -> None:
        self.agy_bin = agy_bin or default_agy_bin()
        self.agy_state_root = agy_state_root or (Path.home() / ".gemini" / "antigravity-cli")

    def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
        if not task.prompt.strip():
            raise ValueError("Task prompt cannot be empty")
        if task.effort and task.effort.strip().lower() not in VALID_AGY_EFFORTS:
            raise ValueError(
                f"Invalid agy effort {task.effort!r}; must be one of {sorted(VALID_AGY_EFFORTS)}"
            )
        if task.model:
            _validate_cli_token("model", str(task.model).strip())
        if task.session_id:
            _validate_cli_token("session_id", str(task.session_id).strip())

    def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
        deadline = time.monotonic() + max(1.0, float(timeout))
        ver_timeout = min(5.0, max(0.5, deadline - time.monotonic()))
        ver = _probe_subcmd(self.agy_bin, ["--version"], timeout=ver_timeout)
        if not ver:
            return RunnerCapabilities(
                name=self.name,
                available=False,
                binary=self.agy_bin,
                error="agy_not_found_or_probe_failed",
            )
        models_raw: str | None = None
        agents_raw: str | None = None
        usage_raw: str | None = None
        rem = deadline - time.monotonic()
        if rem > 0.2:
            models_raw = _probe_subcmd(self.agy_bin, ["models"], timeout=min(6.0, rem))
        rem = deadline - time.monotonic()
        if rem > 0.2:
            agents_raw = _probe_subcmd(self.agy_bin, ["agents"], timeout=min(6.0, rem))
        rem = deadline - time.monotonic()
        if rem > 0.2:
            usage_raw = _probe_subcmd(self.agy_bin, ["usage"], timeout=min(6.0, rem))
        return RunnerCapabilities(
            name=self.name,
            available=True,
            binary=self.agy_bin,
            version=ver,
            models=_parse_models(models_raw),
            agents=_parse_agents(agents_raw),
            usage=_parse_usage(usage_raw),
        )

    def sensitive_paths(self, env: Mapping[str, str]) -> tuple[Path, ...]:
        del env
        return (self.agy_state_root,)

    def plan_preparation(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        env: Mapping[str, str],
    ) -> RunnerPreparationPlan:
        """Pure two-phase preparation plan for agy 1.6.4 (zero filesystem writes).

        Validates every ancestor component for symlinks without creating any directory.
        Allows ONLY conversations/, brain/, cache/ subdirs and conversation_summaries.db*.
        """
        del task
        root = self.agy_state_root
        subpaths = (
            root / "conversations",
            root / "brain",
            root / "cache",
        )
        for sp in subpaths:
            isolation.assert_no_symlink_components(sp)
        literals = (
            root / "conversation_summaries.db",
            root / "conversation_summaries.db-wal",
            root / "conversation_summaries.db-shm",
            root / "conversation_summaries.db-journal",
        )
        for lit in literals:
            isolation.assert_no_symlink_components(lit)
        deny_literals = (root / "settings.json",)
        tmp_str = str(task_tmp_dir)
        overrides: dict[str, str] = {
            "TMPDIR": tmp_str,
            "TEMP": tmp_str,
            "TMP": tmp_str,
            "GOTMPDIR": tmp_str,
        }
        if policy.effective_write_policy == "readonly":
            overrides["GIT_OPTIONAL_LOCKS"] = "0"
        child_env = build_sanitized_child_env(env, overrides)
        return RunnerPreparationPlan(
            prep_mkdir_dirs=subpaths,
            sandbox_write_spec=SandboxWriteSpec(
                subpaths=subpaths,
                literals=literals,
                deny_literals=deny_literals,
            ),
            sensitive_paths=self.sensitive_paths(env),
            child_env=child_env,
        )

    def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
        for sp in plan.prep_mkdir_dirs:
            isolation.ensure_safe_runner_state_dir(sp)

    def build_command(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        plan: RunnerPreparationPlan,
    ) -> BuiltCommand:
        del plan
        # Verified agy 1.6.4 modes: plan | accept-edits | auto
        mode_map = {
            "read_only": "plan",
            "workspace": "accept-edits",
            "full": "auto",
        }
        agy_mode = mode_map[policy.mode]
        log_file = task_tmp_dir / "agy.log"

        cmd = [
            self.agy_bin,
            "-p",
            task.prompt,
            "--output-format",
            "stream-json",
            "--mode",
            agy_mode,
            "--log-file",
            str(log_file),
        ]
        # NOTE (P0-3): Do NOT append `--sandbox` when outer macOS Seatbelt (`sandbox-exec`) is active,
        # because nested Seatbelt initialization returns EPERM on macOS.
        if task.session_id:
            cmd.extend(["--resume", str(task.session_id).strip()])
        if task.model:
            cmd.extend(["--model", str(task.model).strip()])
        if task.effort:
            cmd.extend(["--effort", task.effort.strip().lower()])
        if task.timeout_seconds > 0:
            cmd.extend(["--print-timeout", f"{int(task.timeout_seconds)}s"])
        # P0-2 / §3.4: ONLY attach --dangerously-skip-permissions under authorized mode='full' + approval_mode='auto'.
        if policy.mode == "full" and policy.approval_mode == "auto":
            cmd.append("--dangerously-skip-permissions")

        return BuiltCommand(
            argv=cmd,
            env_overrides={},
            aux_files={"agy_log": log_file},
            text_stream=True,
        )

    def create_stream_parser(self) -> AgyStreamParser:
        return AgyStreamParser()

    def classify_failure(
        self,
        *,
        exit_code: int | None,
        parsed: ParsedRunResult,
        stderr_tail: str,
    ) -> FailureClassification:
        if exit_code == 0:
            return FailureClassification(failure_class="ok")
        if exit_code == 124:
            return FailureClassification(failure_class="timeout")

        raw_combined = f"{parsed.summary}\n{stderr_tail}"
        combined = raw_combined.lower()
        if any(
            tok in combined
            for tok in (
                "quota reached",
                "quota exceeded",
                "quota exhausted",
                "insufficient_quota",
                "weekly limit",
                "five hour limit",
                "five-hour limit",
                "usage limit",
                "limit exhausted",
                "out of quota",
            )
        ):
            return FailureClassification(
                failure_class="quota_exhausted",
                retryable_startup=False,
                invalidate_capabilities=True,
                reason="quota_exhausted",
            )
        if any(
            tok in combined
            for tok in (
                "resource_exhausted",
                "code 429",
                '"error_code":429',
                '"error_code": 429',
                "too many requests",
                "rate limit",
                "rate_limit",
                "http 429",
                "status 429",
                "retry-after",
                "retry after",
            )
        ):
            return FailureClassification(
                failure_class="rate_limited",
                retryable_startup=False,
                invalidate_capabilities=True,
                reason="rate_limited",
                retry_after_seconds=parse_retry_after_seconds(raw_combined),
            )
        if any(tok in combined for tok in ("unauthenticated", "unauthorized", "invalid api key", "login required")):
            return FailureClassification(
                failure_class="auth_error",
                invalidate_capabilities=True,
                reason="auth_error",
            )

        zero_tokens = parsed.token_usage is None or parsed.token_usage.get("total_tokens", 0) == 0
        if zero_tokens and "invalid_argument" not in combined and any(
            tok in combined
            for tok in (
                "eligibility check failed",
                "unexpected eof",
                ": eof",
                "connection reset by peer",
                "tls handshake timeout",
                "i/o timeout",
                "temporary failure in name resolution",
                "dial tcp",
            )
        ):
            return FailureClassification(
                failure_class="startup_error",
                retryable_startup=True,
                reason="transient_startup_error",
            )
        return FailureClassification(failure_class="runtime_error")
