"""Core protocols and data structures for GCmcp Runner plugins."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, Mapping, Protocol, runtime_checkable

PoolType = Literal["shell", "agent"]
ExecutionMode = Literal["read_only", "workspace", "full"]
ApprovalMode = Literal["default", "auto"]
WritePolicy = Literal["readonly", "workspace", "host"]
PolicyDomain = Literal["restricted", "host"]
TerminalState = Literal["completed", "failed", "incomplete"]

_STRIPPED_CHILD_ENV_KEYS = frozenset({"GCMCP_MAINT_LOCK_FD"})


def build_sanitized_child_env(
    base_env: Mapping[str, str],
    overrides: Mapping[str, str],
) -> dict[str, str]:
    """Copy trusted base environment while stripping internal control-plane vars, then apply overrides."""
    merged = {k: v for k, v in base_env.items() if k not in _STRIPPED_CHILD_ENV_KEYS}
    merged.update(overrides)
    return merged


@dataclass(frozen=True)
class SandboxWriteSpec:
    """Minimal declarative writable paths required by a Runner's own runtime state.

    NEVER includes global config files (e.g. settings.json, config.toml) or auth credentials.
    `deny_literals` are emitted AFTER `subpaths` in SBPL to explicitly lock specific files
    (e.g. bucketed auth.json / config.toml) inside an otherwise writable runner state directory.
    """

    subpaths: tuple[Path, ...] = ()
    literals: tuple[Path, ...] = ()
    deny_literals: tuple[Path, ...] = ()


@dataclass(frozen=True)
class SymlinkOp:
    """Declarative symlink creation/re-verification operation inside runner state preparation."""

    link_path: Path
    target_path: Path
    source_dev: int | None = None
    source_ino: int | None = None


@dataclass(frozen=True)
class RunnerPreparationPlan:
    """Immutable two-phase preparation plan computed before any filesystem writes."""

    prep_mkdir_dirs: tuple[Path, ...] = ()
    prep_chmod_dirs: tuple[tuple[Path, int], ...] = ()
    prep_lock_files: tuple[Path, ...] = ()
    prep_write_files: tuple[Path, ...] = ()
    prep_symlinks: tuple[SymlinkOp, ...] = ()
    prep_stale_unlink_entries: tuple[Path, ...] = ()
    sandbox_write_spec: SandboxWriteSpec = field(default_factory=SandboxWriteSpec)
    sensitive_paths: tuple[Path, ...] = ()
    child_env: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    bucket_path: Path | None = None
    codex_source_dir: Path | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.child_env, MappingProxyType):
            object.__setattr__(self, "child_env", MappingProxyType(dict(self.child_env)))


@dataclass(frozen=True)
class ResolvedExecutionPolicy:
    """Single authoritative policy decision produced by isolation.resolve_execution_policy."""

    mode: ExecutionMode
    effective_write_policy: WritePolicy
    approval_mode: ApprovalMode
    mutex_exempt: bool
    project_root: Path
    cwd: Path

    @property
    def policy_domain(self) -> PolicyDomain:
        return "host" if self.effective_write_policy == "host" else "restricted"


@dataclass(frozen=True)
class TaskSpec:
    task_id: str
    runner: str
    prompt: str
    cwd: str
    project_root: str
    mode: ExecutionMode = "workspace"
    approval_mode: ApprovalMode = "default"
    model: str | None = None
    effort: str | None = None
    session_id: str | None = None
    read_only: bool = False
    read_only_downgraded: bool = False
    write_policy: str = ""
    timeout_seconds: int = 1800

    @classmethod
    def from_row(cls, row: dict[str, Any], default_timeout: int = 1800) -> "TaskSpec":
        raw_mode = str(row.get("mode") or "workspace")
        mode: ExecutionMode = raw_mode if raw_mode in ("read_only", "workspace", "full") else "workspace"  # type: ignore[assignment]
        raw_app = str(row.get("approval_mode") or "default")
        approval_mode: ApprovalMode = raw_app if raw_app in ("default", "auto") else "default"  # type: ignore[assignment]
        raw_timeout = row.get("timeout_seconds")
        timeout_val = default_timeout if raw_timeout is None else int(raw_timeout)
        if timeout_val <= 0:
            timeout_val = default_timeout
        return cls(
            task_id=str(row["id"]),
            runner=str(row["runner"]),
            prompt=str(row["prompt"]),
            cwd=str(row["cwd"]),
            project_root=str(row["project_root"]),
            mode=mode,
            approval_mode=approval_mode,
            model=row.get("model"),
            effort=row.get("effort"),
            session_id=row.get("session_id"),
            read_only=bool(row.get("read_only")),
            read_only_downgraded=bool(row.get("read_only_downgraded")),
            write_policy=str(row.get("write_policy") or ""),
            timeout_seconds=timeout_val,
        )


@dataclass(frozen=True)
class BuiltCommand:
    argv: list[str]
    env_overrides: dict[str, str] = field(default_factory=dict)
    aux_files: dict[str, Path] = field(default_factory=dict)
    text_stream: bool = True
    stdin_data: str | None = None
    redacted_argv: list[str] | None = None


@dataclass(frozen=True)
class StreamUpdate:
    log_text: str = ""
    live_activity: str | None = None
    session_id: str | None = None
    is_progress: bool = False
    root_idle_detected: bool = False


@dataclass(frozen=True)
class ParsedRunResult:
    summary: str
    session_id: str | None = None
    token_usage: dict[str, int] | None = None
    denied_actions: list[str] = field(default_factory=list)
    terminal_state: TerminalState | None = None
    protocol_valid: bool = True
    side_effects_started: bool = False
    error_code: str | None = None
    structured_error: str | None = None


@dataclass(frozen=True)
class FailureClassification:
    failure_class: str  # quota_exhausted | rate_limited | auth_error | startup_error | timeout | policy_denied | runtime_error | ok
    retryable_startup: bool = False
    invalidate_capabilities: bool = False
    reason: str | None = None
    from_structured_error: bool = False
    retry_after_seconds: float | None = None


@dataclass(frozen=True)
class RunnerCapabilities:
    name: str
    available: bool
    binary: str | None = None
    version: str | None = None
    models: list[dict[str, str]] = field(default_factory=list)
    agents: list[str] = field(default_factory=list)
    usage: list[dict[str, str]] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "available": self.available,
            "binary": self.binary,
            "version": self.version,
            "models": self.models,
            "agents": self.agents,
            "usage": self.usage,
            "error": self.error,
        }


class StreamEventParser(Protocol):
    def feed_line(self, line: str, *, stream: Literal["stdout", "stderr"]) -> StreamUpdate:
        """Incrementally parse one line from stdout/stderr."""

    def finalize(
        self,
        *,
        exit_code: int | None,
        aux_files: dict[str, Path],
        prefer_error: bool = False,
    ) -> ParsedRunResult:
        """Produce final structured summary, usage, session_id, and denied_actions."""


@runtime_checkable
class RunnerAdapter(Protocol):
    name: str
    pool_type: PoolType

    def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
        """Probe binary availability, version, and models (must not raise)."""

    def create_stream_parser(self) -> StreamEventParser:
        """Create an isolated per-task incremental stream parser."""

    def classify_failure(
        self,
        *,
        exit_code: int | None,
        parsed: ParsedRunResult,
        stderr_tail: str,
    ) -> FailureClassification:
        """Classify failure type for retryability and capability invalidation."""

    def sensitive_paths(self, env: Mapping[str, str]) -> tuple[Path, ...]:
        """Return runner-owned control/state/credential roots that must be protected."""

    def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
        """Validate runner-specific parameters before launch."""

    def plan_preparation(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        env: Mapping[str, str],
    ) -> RunnerPreparationPlan:
        """Compute immutable preparation plan, sandbox write spec, and child env without side effects."""

    def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
        """Materialize runtime state directories/symlinks described by `plan` (fail-closed)."""

    def build_command(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        plan: RunnerPreparationPlan,
    ) -> BuiltCommand:
        """Build subprocess argv, env overrides, and auxiliary output files."""
