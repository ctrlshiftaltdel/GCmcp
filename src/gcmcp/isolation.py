"""macOS OS-level write isolation (Seatbelt) and single authoritative execution policy resolver."""

from __future__ import annotations

from dataclasses import dataclass
import logging
import os
from pathlib import Path
import shutil
import stat
import sys
from typing import Any

from gcmcp import config as cfg_mod, db
from gcmcp.runners.base import (
    ApprovalMode,
    ExecutionMode,
    ResolvedExecutionPolicy,
    SandboxWriteSpec,
    TaskSpec,
    WritePolicy,
)
from gcmcp.runners.shell import verify_readonly_shell_command

logger = logging.getLogger("gcmcp.isolation")

VALID_WRITE_POLICIES = ("readonly", "workspace", "host")
POLICY_RANK: dict[str, int] = {
    "readonly": 0,
    "workspace": 1,
    "host": 2,
}
DEFAULT_SANDBOX_EXEC_BIN = "/usr/bin/sandbox-exec"


class IsolationError(RuntimeError):
    """Raised when execution policy or write isolation fails authorization/enforcement (fail-closed)."""


def _parse_path_list(raw: str | None) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return ()
    roots: list[str] = []
    for entry in raw.split(os.pathsep):
        cleaned = entry.strip()
        if not cleaned:
            continue
        roots.append(str(cfg_mod.canonicalize_path(cleaned)))
    return tuple(dict.fromkeys(roots))


def _parse_env_bool_strict(name: str) -> tuple[bool | None, str | None]:
    raw = os.environ.get(name)
    if raw is None:
        return None, None
    cleaned = raw.strip().lower()
    if cleaned in ("1", "true", "yes", "on"):
        return True, None
    if cleaned in ("0", "false", "no", "off"):
        return False, None
    return None, f"Invalid {name}={raw!r}; expected boolean (1/0/true/false/yes/no/on/off)"


def _broad_forbidden_roots() -> set[Path]:
    candidates = [
        "/",
        "/Users",
        "/home",
        "/var",
        "/private",
        "/private/var",
        "/tmp",
        "/private/tmp",
        "/etc",
        "/private/etc",
        "/usr",
        "/System",
        "/Library",
        "/Applications",
        os.path.expanduser("~"),
    ]
    roots: set[Path] = set()
    for item in candidates:
        if not item:
            continue
        try:
            roots.add(Path(os.path.realpath(item)))
        except OSError:
            continue
    return roots


def is_overly_broad_root(path: str | Path) -> bool:
    try:
        resolved = cfg_mod.canonicalize_path(path)
    except OSError:
        return True
    return resolved in _broad_forbidden_roots()


def _is_within_root(target: Path, root: Path) -> bool:
    try:
        t = Path(cfg_mod.path_comparison_key(target))
        r = Path(cfg_mod.path_comparison_key(root))
    except (OSError, RuntimeError):
        return False
    return t == r or r in t.parents


def _sbpl_escape(path: str) -> str:
    if "\x00" in path or "\n" in path or "\r" in path:
        raise IsolationError(f"Path contains unsafe control character for SBPL policy: {path!r}")
    return path.replace("\\", "\\\\").replace('"', '\\"')


@dataclass(frozen=True)
class IsolationConfig:
    default_policy: str = "workspace"
    max_policy: str | None = None
    allow_host_policy: bool = False
    allow_auto_approval: bool = False
    allowed_project_roots: tuple[str, ...] = ()
    host_allowed_roots: tuple[str, ...] = ()
    sandbox_exec_bin: str = DEFAULT_SANDBOX_EXEC_BIN
    config_error: str | None = None

    def effective_max_policy(self) -> str:
        if self.max_policy is not None:
            return self.max_policy
        if self.allow_host_policy:
            return "host"
        if self.default_policy in VALID_WRITE_POLICIES and self.default_policy != "host":
            return self.default_policy
        return "workspace"

    @classmethod
    def from_env(cls) -> "IsolationConfig":
        errors: list[str] = []

        raw_default_env = os.environ.get("GCMCP_DEFAULT_WRITE_POLICY")
        if raw_default_env is None:
            default_policy = "workspace"
        else:
            cleaned = raw_default_env.strip().lower()
            if cleaned in VALID_WRITE_POLICIES:
                default_policy = cleaned
            else:
                default_policy = raw_default_env
                errors.append(
                    f"Invalid GCMCP_DEFAULT_WRITE_POLICY={raw_default_env!r}; must be one of {VALID_WRITE_POLICIES}"
                )

        explicit_allow_host, allow_host_err = _parse_env_bool_strict("GCMCP_ALLOW_HOST_POLICY")
        if allow_host_err:
            errors.append(allow_host_err)

        explicit_auto_app, auto_app_err = _parse_env_bool_strict("GCMCP_ALLOW_AUTO_APPROVAL")
        if auto_app_err:
            errors.append(auto_app_err)

        raw_max_env = os.environ.get("GCMCP_MAX_WRITE_POLICY")
        explicit_max: str | None = None
        if raw_max_env is not None:
            cleaned_max = raw_max_env.strip().lower()
            if cleaned_max in VALID_WRITE_POLICIES:
                explicit_max = cleaned_max
            else:
                errors.append(
                    f"Invalid GCMCP_MAX_WRITE_POLICY={raw_max_env!r}; must be one of {VALID_WRITE_POLICIES}"
                )

        sandbox_bin = (os.environ.get("GCMCP_SANDBOX_EXEC_BIN") or DEFAULT_SANDBOX_EXEC_BIN).strip() or DEFAULT_SANDBOX_EXEC_BIN
        allowed_roots = _parse_path_list(os.environ.get("GCMCP_ALLOWED_PROJECT_ROOTS"))
        host_roots = _parse_path_list(os.environ.get("GCMCP_HOST_ALLOWED_ROOTS"))

        if errors:
            return cls(
                default_policy=default_policy,
                max_policy="readonly",
                allow_host_policy=False,
                allow_auto_approval=False,
                allowed_project_roots=allowed_roots,
                host_allowed_roots=host_roots,
                sandbox_exec_bin=sandbox_bin,
                config_error="; ".join(errors),
            )

        allow_host = False if explicit_allow_host is None else explicit_allow_host
        if explicit_max is not None:
            max_policy = explicit_max
            if max_policy == "host" and not allow_host:
                errors.append("Conflicting config: GCMCP_MAX_WRITE_POLICY='host' requires GCMCP_ALLOW_HOST_POLICY=1")
            elif max_policy != "host":
                allow_host = False
        else:
            max_policy = "host" if allow_host else default_policy

        if default_policy == "host" and not allow_host:
            errors.append("Conflicting config: GCMCP_DEFAULT_WRITE_POLICY='host' requires GCMCP_ALLOW_HOST_POLICY=1")
        if default_policy in POLICY_RANK and max_policy in POLICY_RANK:
            if POLICY_RANK[default_policy] > POLICY_RANK[max_policy]:
                errors.append(
                    f"Conflicting config: GCMCP_DEFAULT_WRITE_POLICY={default_policy!r} exceeds max_policy={max_policy!r}"
                )

        if errors:
            return cls(
                default_policy=default_policy,
                max_policy="readonly",
                allow_host_policy=False,
                allow_auto_approval=False,
                allowed_project_roots=allowed_roots,
                host_allowed_roots=host_roots,
                sandbox_exec_bin=sandbox_bin,
                config_error="; ".join(errors),
            )

        return cls(
            default_policy=default_policy,
            max_policy=max_policy,
            allow_host_policy=allow_host,
            allow_auto_approval=False if explicit_auto_app is None else explicit_auto_app,
            allowed_project_roots=allowed_roots,
            host_allowed_roots=host_roots,
            sandbox_exec_bin=sandbox_bin,
            config_error=None,
        )


def validate_config(config: IsolationConfig) -> None:
    if config.config_error:
        raise IsolationError(f"Invalid isolation configuration: {config.config_error}")
    if config.default_policy not in VALID_WRITE_POLICIES:
        raise IsolationError(f"Invalid default_policy={config.default_policy!r}")
    if config.default_policy == "host" and not config.allow_host_policy:
        raise IsolationError("Conflicting config: default_policy='host' with allow_host_policy=False")
    max_pol = config.effective_max_policy()
    if max_pol not in VALID_WRITE_POLICIES:
        raise IsolationError(f"Invalid max_policy={max_pol!r}")
    if max_pol == "host" and not config.allow_host_policy:
        raise IsolationError("Conflicting config: max_policy='host' with allow_host_policy=False")
    if POLICY_RANK[config.default_policy] > POLICY_RANK[max_pol]:
        raise IsolationError(f"default_policy={config.default_policy!r} exceeds max_policy={max_pol!r}")
    for root_entry in config.allowed_project_roots:
        if is_overly_broad_root(root_entry):
            raise IsolationError(f"Refusing overly broad authorized root in GCMCP_ALLOWED_PROJECT_ROOTS: {root_entry}")
    for root_entry in config.host_allowed_roots:
        if is_overly_broad_root(root_entry):
            raise IsolationError(f"Refusing overly broad authorized root in GCMCP_HOST_ALLOWED_ROOTS: {root_entry}")


def validate_policy_combination(
    mode: str,
    effective_write_policy: str,
    approval_mode: str,
) -> None:
    """Authoritative check of the converged (mode, effective_write_policy, approval_mode) matrix."""
    if mode not in ("read_only", "workspace", "full"):
        raise IsolationError(f"Unsupported execution mode: {mode!r}")
    if effective_write_policy not in VALID_WRITE_POLICIES:
        raise IsolationError(f"Unsupported effective_write_policy: {effective_write_policy!r}")
    if approval_mode not in ("default", "auto"):
        raise IsolationError(f"Unsupported approval_mode: {approval_mode!r}")
    if mode == "read_only" and effective_write_policy != "readonly":
        raise IsolationError(
            f"Policy conflict: mode='read_only' requires effective_write_policy='readonly', got {effective_write_policy!r}"
        )
    if mode == "workspace" and effective_write_policy == "host":
        raise IsolationError("Policy conflict: mode='workspace' cannot use effective_write_policy='host'")
    if mode == "full" and effective_write_policy != "host":
        raise IsolationError(
            f"Policy conflict: mode='full' requires effective_write_policy='host', got {effective_write_policy!r}"
        )
    if effective_write_policy == "readonly" and approval_mode == "auto":
        raise IsolationError("Policy conflict: approval_mode='auto' is not allowed with effective_write_policy='readonly'")


def resolve_execution_policy(
    task: TaskSpec,
    config: IsolationConfig,
) -> ResolvedExecutionPolicy:
    """Single authoritative policy decision function (P0-2 fail-closed).

    Enforces:
    - mode='read_only' MUST map to effective_write_policy='readonly'; conflicts with workspace/host
      or approval_mode='auto' fail closed.
    - Verified read-only shell mutex-exempt tasks MUST re-verify against the allowlist on Worker
      and enforce OS 'readonly' policy.
    - mode='full' ALWAYS requires explicit host authorization (allow_host_policy=True) and cannot
      bypass host authorization via write_policy='workspace'.
    - effective_write_policy='host' ALWAYS requires allow_host_policy=True AND non-empty
      host_allowed_roots matching project_root (fail-closed).
    - approval_mode='auto' is gated by config.allow_auto_approval (default False) and disallowed in read_only.
    """
    validate_config(config)

    canonical_root = cfg_mod.canonicalize_path(task.project_root)
    if not canonical_root.is_dir():
        raise IsolationError(f"Project root does not exist: {task.project_root}")

    canonical_cwd = cfg_mod.canonicalize_path(task.cwd)
    if not canonical_cwd.is_dir():
        raise IsolationError(f"Working directory does not exist: {task.cwd}")
    if not _is_within_root(canonical_cwd, canonical_root):
        raise IsolationError(f"Working directory {canonical_cwd} resolves outside project root {canonical_root}")

    mode: ExecutionMode = task.mode
    if mode not in ("read_only", "workspace", "full"):
        raise IsolationError(f"Unsupported execution mode: {mode!r}")

    approval_mode: ApprovalMode = task.approval_mode
    if approval_mode not in ("default", "auto"):
        raise IsolationError(f"Unsupported approval_mode: {approval_mode!r}")
    if approval_mode == "auto":
        if not config.allow_auto_approval:
            raise IsolationError("approval_mode='auto' is disabled on this Worker (GCMCP_ALLOW_AUTO_APPROVAL=0)")
        if mode == "read_only":
            raise IsolationError("Policy conflict: approval_mode='auto' is not allowed with mode='read_only'")

    requested_wp = (task.write_policy or "").strip().lower()
    if requested_wp and requested_wp not in VALID_WRITE_POLICIES:
        raise IsolationError(f"Unsupported write_policy {requested_wp!r}; must be one of {VALID_WRITE_POLICIES}")

    # Mutex exemption: ONLY verified read-only shell tasks (not downgraded), re-verified authoritatively on Worker.
    mutex_exempt = task.runner == "shell" and task.read_only and not task.read_only_downgraded
    if mutex_exempt:
        ok_ro, ro_reason = verify_readonly_shell_command(task.prompt)
        if not ok_ro:
            raise IsolationError(
                f"Worker authoritative read-only verification failed for mutex-exempt shell task: {ro_reason}"
            )

    # Resolve conflicts between mode, mutex_exempt, and requested write_policy.
    if mode == "read_only":
        if requested_wp in ("workspace", "host"):
            raise IsolationError(
                f"Policy conflict: mode='read_only' cannot be combined with write_policy={requested_wp!r}"
            )
        effective_wp: WritePolicy = "readonly"
    elif mutex_exempt:
        if requested_wp in ("workspace", "host"):
            raise IsolationError(
                f"Policy conflict: mutex-exempt read-only shell task cannot use write_policy={requested_wp!r}"
            )
        effective_wp = "readonly"
    elif mode == "full":
        if not config.allow_host_policy:
            raise IsolationError(
                "mode='full' requires explicit host authorization (GCMCP_ALLOW_HOST_POLICY=1)"
            )
        if requested_wp in ("readonly", "workspace"):
            raise IsolationError(
                f"Policy conflict: mode='full' requires write_policy='host' (or default), got {requested_wp!r}"
            )
        effective_wp = "host"
    else:
        # mode == "workspace"
        if requested_wp == "host":
            raise IsolationError("Policy conflict: write_policy='host' requires mode='full'")
        if not requested_wp and config.default_policy == "host":
            raise IsolationError("Policy conflict: default_policy='host' requires mode='full'")
        effective_wp = (requested_wp or config.default_policy)  # type: ignore[assignment]

    validate_policy_combination(mode, effective_wp, approval_mode)

    max_pol = config.effective_max_policy()
    if POLICY_RANK[effective_wp] > POLICY_RANK[max_pol]:
        raise IsolationError(
            f"Resolved write_policy {effective_wp!r} exceeds Worker max_policy {max_pol!r}"
        )

    if is_overly_broad_root(canonical_root):
        raise IsolationError(
            f"Refusing overly broad project root for policy {effective_wp!r}: {canonical_root}"
        )

    if config.allowed_project_roots:
        if not any(_is_within_root(canonical_root, Path(r)) for r in config.allowed_project_roots):
            raise IsolationError(
                f"Project root {canonical_root} is outside Worker authorized roots (GCMCP_ALLOWED_PROJECT_ROOTS)"
            )
    elif effective_wp in ("readonly", "workspace"):
        raise IsolationError(
            f"Restricted write policy {effective_wp!r} requires non-empty GCMCP_ALLOWED_PROJECT_ROOTS on Worker"
        )

    if effective_wp == "host" or mode == "full":
        if not config.allow_host_policy:
            raise IsolationError("Host write policy / mode='full' is disabled on this Worker (GCMCP_ALLOW_HOST_POLICY=0)")
        if not config.host_allowed_roots:
            raise IsolationError(
                "Host write policy / mode='full' requires non-empty GCMCP_HOST_ALLOWED_ROOTS on Worker (fail-closed)"
            )
        if not any(_is_within_root(canonical_root, Path(r)) for r in config.host_allowed_roots):
            raise IsolationError(
                f"Project root {canonical_root} is not authorized for host write policy / mode='full' (GCMCP_HOST_ALLOWED_ROOTS)"
            )

    return ResolvedExecutionPolicy(
        mode=mode,
        effective_write_policy=effective_wp,
        approval_mode=approval_mode,
        mutex_exempt=mutex_exempt,
        project_root=canonical_root,
        cwd=canonical_cwd,
    )


def check_isolation_backend_ready(policy: str, config: IsolationConfig) -> Path | None:
    if policy == "host":
        return None
    if sys.platform != "darwin":
        raise IsolationError(
            f"Write isolation policy '{policy}' requires macOS sandbox-exec (current platform: {sys.platform})"
        )
    sandbox_bin = Path(config.sandbox_exec_bin)
    if not sandbox_bin.is_file() or not os.access(str(sandbox_bin), os.X_OK):
        raise IsolationError(f"Isolation backend unavailable or not executable: {config.sandbox_exec_bin}")
    return sandbox_bin


def open_trusted_task_tmp_parent_fd(bus_dir: str | Path, *, create: bool) -> tuple[int, Path]:
    bus_real = Path(os.path.realpath(str(bus_dir)))
    parent = bus_real / "task_tmp"
    if create:
        bus_real.mkdir(parents=True, exist_ok=True)
        if parent.is_symlink():
            raise IsolationError(f"Refusing symlink task_tmp parent directory: {parent}")
        parent.mkdir(exist_ok=True)
    elif parent.is_symlink():
        raise IsolationError(f"Refusing symlink task_tmp parent directory: {parent}")

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        parent_fd = os.open(str(parent), flags)
    except OSError as exc:
        raise IsolationError(f"Refusing untrusted task_tmp parent directory {parent}: {exc}") from exc
    try:
        st = os.fstat(parent_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise IsolationError(f"task_tmp parent is not a directory: {parent}")
    except Exception:
        os.close(parent_fd)
        raise
    return parent_fd, parent


def create_private_task_tmp(bus_dir: str | Path, task_id: str) -> tuple[Path, tuple[int, int]]:
    if not db.is_valid_task_id(task_id):
        raise IsolationError(f"Refusing invalid task_id for private task_tmp: {task_id!r}")
    parent_fd, parent = open_trusted_task_tmp_parent_fd(bus_dir, create=True)
    try:
        try:
            os.mkdir(task_id, 0o700, dir_fd=parent_fd)
        except FileExistsError as exc:
            raise IsolationError(f"Refusing to reuse pre-existing task_tmp directory: {parent / task_id}") from exc
        except OSError as exc:
            raise IsolationError(f"Failed to create private task_tmp directory {parent / task_id}: {exc}") from exc
        st = os.lstat(task_id, dir_fd=parent_fd)
        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise IsolationError(f"Created task_tmp entry is not a real directory: {parent / task_id}")
        return parent / task_id, (st.st_dev, st.st_ino)
    finally:
        os.close(parent_fd)


def cleanup_private_task_tmp(
    bus_dir: str | Path,
    task_id: str,
    expected_identity: tuple[int, int] | None,
) -> bool:
    if expected_identity is None or not db.is_valid_task_id(task_id):
        return False
    try:
        parent_fd, parent = open_trusted_task_tmp_parent_fd(bus_dir, create=False)
    except (IsolationError, OSError):
        return False
    try:
        try:
            st = os.lstat(task_id, dir_fd=parent_fd)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False
        if (st.st_dev, st.st_ino) != expected_identity:
            return False
        target = parent / task_id
        try:
            shutil.rmtree(target)
        except OSError as exc:
            logger.warning("Failed to clean up private task_tmp %s: %s", target, exc)
            return False
        return not target.exists()
    finally:
        os.close(parent_fd)


def assert_no_symlink_components(path: Path, *, anchor: Path | None = None) -> None:
    """Walk every path component from anchor (default: HOME if under HOME, else '/') and reject symlinks or '..'."""
    raw = Path(os.path.expanduser(str(path)))
    if not raw.is_absolute():
        raise IsolationError(f"Runner state path must be absolute: {raw}")
    if ".." in raw.parts:
        raise IsolationError(f"Refusing parent traversal '..' in runner state path: {raw}")

    if anchor is not None:
        base = Path(os.path.realpath(str(anchor)))
        try:
            rel = raw.relative_to(anchor)
        except ValueError:
            rel = raw.relative_to(raw.anchor)
            base = Path(raw.anchor)
    else:
        home_raw = Path.home()
        home_real = Path(os.path.realpath(str(home_raw)))
        if raw == home_raw or home_raw in raw.parents:
            base = home_real
            rel = raw.relative_to(home_raw)
        elif raw == home_real or home_real in raw.parents:
            base = home_real
            rel = raw.relative_to(home_real)
        else:
            # For paths outside HOME (e.g. pytest tmp_path under /private/var/...), start from the
            # deepest existing realpath ancestor? No: check raw's own tail components above /private or /var.
            # On macOS, /var -> /private/var and /tmp -> /private/tmp are standard OS symlinks;
            # resolve only the OS prefix (/var, /tmp) if present, then check all remaining components.
            parts = raw.parts
            if len(parts) >= 2 and parts[0] == "/" and parts[1] in ("var", "tmp", "etc"):
                base = Path("/private") / parts[1]
                rel = Path(*parts[2:]) if len(parts) > 2 else Path(".")
            else:
                base = Path(raw.anchor)
                rel = raw.relative_to(raw.anchor)

    cur = base
    for part in rel.parts:
        if part in ("", "."):
            continue
        cur = cur / part
        if cur.is_symlink():
            raise IsolationError(f"Refusing symlink component in runner state path: {cur} (from {raw})")


def ensure_safe_runner_state_dir(path: Path) -> None:
    """Validate all components for symlinks BEFORE safely creating any missing directory."""
    assert_no_symlink_components(path)
    raw = Path(os.path.expanduser(str(path)))
    # Create missing components one by one, re-checking no symlinks at each step.
    home_raw = Path.home()
    home_real = Path(os.path.realpath(str(home_raw)))
    if raw == home_raw or home_raw in raw.parents:
        cur = home_real
        rel = raw.relative_to(home_raw)
    elif raw == home_real or home_real in raw.parents:
        cur = home_real
        rel = raw.relative_to(home_real)
    else:
        parts = raw.parts
        if len(parts) >= 2 and parts[0] == "/" and parts[1] in ("var", "tmp", "etc"):
            cur = Path("/private") / parts[1]
            rel = Path(*parts[2:]) if len(parts) > 2 else Path(".")
        else:
            cur = Path(raw.anchor)
            rel = raw.relative_to(raw.anchor)

    for part in rel.parts:
        if part in ("", "."):
            continue
        nxt = cur / part
        if nxt.is_symlink():
            raise IsolationError(f"Refusing symlink component while creating runner state dir: {nxt}")
        if not nxt.exists():
            try:
                nxt.mkdir(mode=0o700, exist_ok=True)
            except OSError as exc:
                raise IsolationError(f"Failed creating runner state directory {nxt}: {exc}") from exc
        if nxt.is_symlink() or not nxt.is_dir():
            raise IsolationError(f"Runner state component is not a real directory: {nxt}")
        cur = nxt


def _validate_runner_state_path(path: Path, real_bus: Path, *, is_literal: bool) -> str:
    raw = Path(os.path.expanduser(str(path)))
    assert_no_symlink_components(raw)
    resolved = Path(os.path.realpath(str(raw)))
    if is_overly_broad_root(resolved):
        raise IsolationError(f"Refusing overly broad runner state path: {resolved}")
    if _is_within_root(resolved, real_bus):
        raise IsolationError(f"Refusing runner state path inside Worker bus_dir: {resolved}")
    if not is_literal and resolved.exists() and not resolved.is_dir():
        raise IsolationError(f"Runner state subpath exists and is not a directory: {resolved}")
    return str(resolved)


def build_sbpl_profile(
    *,
    policy: str,
    project_root: str | Path,
    task_tmp_dir: str | Path,
    bus_dir: str | Path,
    runner_write_spec: SandboxWriteSpec | None = None,
    writable_cache_dirs: tuple[str | Path, ...] = (),
    extra_deny_dirs: tuple[str | Path, ...] = (),
) -> str:
    """Generate a least-privilege macOS Seatbelt SBPL profile."""
    if policy not in ("readonly", "workspace"):
        raise IsolationError(f"SBPL profile only applies to restricted policies, got: {policy!r}")

    real_project = os.path.realpath(str(project_root))
    real_task_tmp = os.path.realpath(str(task_tmp_dir))
    real_bus = os.path.realpath(str(bus_dir))
    real_bus_path = Path(real_bus)

    lines: list[str] = [
        "(version 1)",
        "(allow default)",
        "(deny file-write*)",
        '(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty") (literal "/dev/dtracehelper"))',
    ]

    validated_cache_dirs: list[str] = []
    if policy == "workspace" and writable_cache_dirs:
        bus_cache_base = real_bus_path / "cache"
        if bus_cache_base.is_symlink():
            raise IsolationError(f"Refusing symlink bus cache root: {bus_cache_base}")
        real_bus_cache = os.path.realpath(str(bus_cache_base))
        for cache_dir in writable_cache_dirs:
            raw_cache = Path(os.path.expanduser(str(cache_dir)))
            if raw_cache.is_symlink():
                raise IsolationError(f"Refusing symlink writable cache directory: {raw_cache}")
            real_cache = os.path.realpath(str(raw_cache))
            if real_cache in (real_bus, real_bus_cache):
                raise IsolationError(f"Refusing overly broad cache directory: {real_cache}")
            in_project = _is_within_root(Path(real_cache), Path(real_project))
            in_bus_cache = _is_within_root(Path(real_cache), Path(real_bus_cache)) and _is_within_root(
                Path(real_cache), real_bus_path
            )
            if not (in_project or in_bus_cache):
                raise IsolationError(
                    f"Writable cache directory resolves outside project and trusted bus cache: {real_cache}"
                )
            validated_cache_dirs.append(real_cache)

    if policy == "workspace":
        lines.append(f'(allow file-write* (subpath "{_sbpl_escape(real_project)}"))')
        for real_cache in validated_cache_dirs:
            lines.append(f'(allow file-write* (subpath "{_sbpl_escape(real_cache)}"))')

    if runner_write_spec is not None:
        for sp in runner_write_spec.subpaths:
            safe_sp = _validate_runner_state_path(sp, real_bus_path, is_literal=False)
            lines.append(f'(allow file-write* (subpath "{_sbpl_escape(safe_sp)}"))')
        for lit in runner_write_spec.literals:
            safe_lit = _validate_runner_state_path(lit, real_bus_path, is_literal=True)
            lines.append(f'(allow file-write* (literal "{_sbpl_escape(safe_lit)}"))')
        for dlit in runner_write_spec.deny_literals:
            raw_dlit = Path(os.path.expanduser(str(dlit)))
            if not raw_dlit.is_absolute() or ".." in raw_dlit.parts or not raw_dlit.name:
                raise IsolationError(f"Invalid runner deny_literal path: {dlit}")
            safe_parent = _validate_runner_state_path(raw_dlit.parent, real_bus_path, is_literal=False)
            deny_entry = os.path.join(safe_parent, raw_dlit.name)
            lines.append(f'(deny file-write* (literal "{_sbpl_escape(deny_entry)}"))')

    # Protect Worker control plane unconditionally.
    lines.append(f'(deny file-write* (subpath "{_sbpl_escape(real_bus)}"))')

    for deny_dir in extra_deny_dirs:
        real_deny = os.path.realpath(str(deny_dir))
        if real_deny != real_project and not _is_within_root(Path(real_project), Path(real_deny)):
            lines.append(f'(deny file-write* (subpath "{_sbpl_escape(real_deny)}"))')

    if policy == "workspace":
        for real_cache in validated_cache_dirs:
            if _is_within_root(Path(real_cache), real_bus_path) and real_cache != real_bus:
                lines.append(f'(allow file-write* (subpath "{_sbpl_escape(real_cache)}"))')

    # Private per-task temp directory is always writable in both readonly and workspace.
    lines.append(f'(allow file-write* (subpath "{_sbpl_escape(real_task_tmp)}"))')
    return "\n".join(lines)


def wrap_command_with_isolation(
    cmd: list[str],
    *,
    policy: str,
    project_root: str | Path,
    task_tmp_dir: str | Path,
    bus_dir: str | Path,
    config: IsolationConfig,
    runner_write_spec: SandboxWriteSpec | None = None,
    writable_cache_dirs: tuple[str | Path, ...] = (),
    extra_deny_dirs: tuple[str | Path, ...] = (),
) -> tuple[list[str], str | None]:
    if policy == "host":
        return list(cmd), None
    sandbox_bin = check_isolation_backend_ready(policy, config)
    assert sandbox_bin is not None
    profile = build_sbpl_profile(
        policy=policy,
        project_root=project_root,
        task_tmp_dir=task_tmp_dir,
        bus_dir=bus_dir,
        runner_write_spec=runner_write_spec,
        writable_cache_dirs=writable_cache_dirs,
        extra_deny_dirs=extra_deny_dirs,
    )
    return [str(sandbox_bin), "-p", profile, *cmd], profile


def probe_isolation_backend(config: IsolationConfig) -> dict[str, Any]:
    is_macos = sys.platform == "darwin"
    sandbox_bin = Path(config.sandbox_exec_bin)
    available = is_macos and sandbox_bin.is_file() and os.access(str(sandbox_bin), os.X_OK)
    max_pol = config.effective_max_policy()
    err_msg = config.config_error
    valid = True
    try:
        validate_config(config)
    except IsolationError as exc:
        valid = False
        err_msg = str(exc)
    return {
        "backend": "macos-sandbox-exec" if is_macos else "none",
        "sandbox_exec_bin": config.sandbox_exec_bin,
        "available": available,
        "deprecated_api": is_macos,
        "valid": valid,
        "config_error": err_msg,
        "default_policy": config.default_policy,
        "max_policy": max_pol,
        "allow_host_policy": config.allow_host_policy,
        "allow_auto_approval": config.allow_auto_approval,
        "enforced_by_default": valid and config.default_policy in ("readonly", "workspace"),
        "allowed_project_roots_count": len(config.allowed_project_roots),
        "host_allowed_roots_count": len(config.host_allowed_roots),
    }
