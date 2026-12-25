"""macOS OS-level write isolation (5-stage Seatbelt SBPL), ProtectedPaths closure, and authoritative policy resolver."""

from __future__ import annotations

from dataclasses import dataclass
import logging
import os
from pathlib import Path
import shutil
import stat
import sys
from typing import Any, Iterable, Mapping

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


def _parse_raw_path_list(raw: str | None) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return ()
    roots: list[str] = []
    for entry in raw.split(os.pathsep):
        cleaned = entry.strip()
        if not cleaned:
            continue
        roots.append(os.path.expanduser(cleaned))
    return tuple(dict.fromkeys(roots))


def _parse_path_list(raw: str | None) -> tuple[str, ...]:
    raw_entries = _parse_raw_path_list(raw)
    if not raw_entries:
        return ()
    roots: list[str] = []
    for cleaned in raw_entries:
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


def _broad_forbidden_root_keys() -> set[str]:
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
    keys: set[str] = set()
    for item in candidates:
        if not item:
            continue
        try:
            keys.add(cfg_mod.path_comparison_key(item))
        except (OSError, RuntimeError):
            continue
    return keys


def _broad_shared_install_root_keys() -> set[str]:
    home = os.path.expanduser("~")
    candidates = [
        "/opt",
        "/opt/homebrew",
        "/opt/homebrew/bin",
        "/usr/local",
        "/usr/local/bin",
        os.path.join(home, "Library"),
        os.path.join(home, ".local"),
        os.path.join(home, ".local", "share"),
        os.path.join(home, ".local", "bin"),
        os.path.join(home, ".config"),
        os.path.join(home, ".cache"),
        os.path.join(home, ".ssh"),
        os.path.join(home, ".codex"),
        os.path.join(home, ".gemini"),
        os.path.join(home, ".gemini", "antigravity-cli"),
        os.path.join(home, "Projects"),
        os.path.join(home, "Documents"),
        os.path.join(home, "Desktop"),
        os.path.join(home, "Downloads"),
    ]
    keys = _broad_forbidden_root_keys()
    for item in candidates:
        if not item:
            continue
        try:
            keys.add(cfg_mod.path_comparison_key(item))
        except (OSError, RuntimeError):
            continue
    return keys


def _sensitive_install_overlap_keys() -> tuple[str, ...]:
    home = os.path.expanduser("~")
    candidates = [
        os.path.join(home, ".ssh"),
        os.path.join(home, ".codex"),
        os.path.join(home, ".gemini"),
        os.path.join(home, ".gemini", "antigravity-cli"),
    ]
    out: list[str] = []
    for item in candidates:
        try:
            out.append(cfg_mod.path_comparison_key(item))
        except (OSError, RuntimeError):
            continue
    return tuple(dict.fromkeys(out))


def is_overly_broad_root(path: str | Path) -> bool:
    try:
        key = cfg_mod.path_comparison_key(path)
    except (OSError, RuntimeError):
        return True
    return key in _broad_forbidden_root_keys()


def is_overly_broad_install_root(path: str | Path) -> bool:
    """Reject overly broad system/home/shared parent dirs or credential roots as a release install_root."""
    try:
        key = cfg_mod.path_comparison_key(path)
    except (OSError, RuntimeError):
        return True
    if key in _broad_shared_install_root_keys():
        return True
    for sens_key in _sensitive_install_overlap_keys():
        if cfg_mod.paths_overlap_keys(key, sens_key):
            return True
    return False


def _is_within_key(target_key: str, root_key: str) -> bool:
    tk = target_key.rstrip("/") or "/"
    rk = root_key.rstrip("/") or "/"
    if rk == "/":
        return True
    return tk == rk or tk.startswith(rk + "/")


def _is_within_root(target: Path, root: Path) -> bool:
    try:
        tk = cfg_mod.path_comparison_key(target)
        rk = cfg_mod.path_comparison_key(root)
    except (OSError, RuntimeError):
        return False
    return _is_within_key(tk, rk)


def _sbpl_escape(path: str) -> str:
    if "\x00" in path or "\n" in path or "\r" in path:
        raise IsolationError(f"Path contains unsafe control character for SBPL policy: {path!r}")
    return path.replace("\\", "\\\\").replace('"', '\\"')


@dataclass(frozen=True)
class ProtectedPaths:
    """Immutable control-plane execution closure frozen once at Worker startup."""

    install_root: Path
    bus_and_runner_roots: tuple[Path, ...]
    bus_and_runner_root_keys: tuple[str, ...]
    protected_runtime_subtrees: tuple[Path, ...]
    protected_runtime_subtree_keys: tuple[str, ...]
    protected_exact_files: tuple[Path, ...]
    protected_exact_file_keys: tuple[str, ...]
    source_credential_files: tuple[Path, ...]
    source_credential_file_keys: tuple[str, ...]
    runner_binary_paths: tuple[Path, ...]
    runner_binary_keys: tuple[str, ...] = ()

    def overlaps_bus_and_runner_roots_key(self, target_key: str) -> bool:
        return any(cfg_mod.paths_overlap_keys(target_key, rk) for rk in self.bus_and_runner_root_keys)

    def is_protected_dir_for_file_key(self, dir_key: str) -> tuple[bool, str | None]:
        """Check whether a parent directory itself sits inside a protected root/subtree or exact file."""
        for rk in self.bus_and_runner_root_keys:
            if _is_within_key(dir_key, rk):
                return True, f"Directory lies inside protected bus/runner root ({rk})"
        for sk in self.protected_runtime_subtree_keys:
            if _is_within_key(dir_key, sk):
                return True, f"Directory lies inside protected runtime subtree ({sk})"
        for fk in self.protected_exact_file_keys:
            if _is_within_key(dir_key, fk):
                return True, f"Directory overlaps protected control-plane file ({fk})"
        for ck in self.source_credential_file_keys:
            if _is_within_key(dir_key, ck):
                return True, f"Directory overlaps protected credential file ({ck})"
        return False, None

    def is_protected_for_file_key(self, target_key: str) -> tuple[bool, str | None]:
        for rk in self.bus_and_runner_root_keys:
            if cfg_mod.paths_overlap_keys(target_key, rk):
                return True, f"Path overlaps protected bus/runner root ({rk})"
        for sk in self.protected_runtime_subtree_keys:
            if cfg_mod.paths_overlap_keys(target_key, sk):
                return True, f"Path overlaps protected runtime subtree ({sk})"
        for fk in self.protected_exact_file_keys:
            if cfg_mod.paths_overlap_keys(target_key, fk):
                return True, f"Path overlaps protected control-plane file ({fk})"
        for ck in self.source_credential_file_keys:
            if cfg_mod.paths_overlap_keys(target_key, ck):
                return True, f"Path overlaps protected credential file ({ck})"
        for bk in self.runner_binary_keys:
            if cfg_mod.paths_overlap_keys(target_key, bk):
                return True, f"Path overlaps protected runner binary ({bk})"
        return False, None


def _dedup_paths_and_keys(paths: Iterable[Path]) -> tuple[tuple[Path, ...], tuple[str, ...]]:
    out_paths: list[Path] = []
    out_keys: list[str] = []
    seen_keys: set[str] = set()
    for p in paths:
        try:
            canon = cfg_mod.canonicalize_path(p)
            key = cfg_mod.path_comparison_key(canon)
        except (OSError, RuntimeError):
            continue
        if key not in seen_keys:
            seen_keys.add(key)
            out_paths.append(canon)
            out_keys.append(key)
    return tuple(out_paths), tuple(out_keys)


def _dedup_exact_paths_and_keys(paths: Iterable[Path]) -> tuple[tuple[Path, ...], tuple[str, ...]]:
    """Preserve BOTH lexical entry path (canonical parent + leaf) and resolved canonical target path."""
    out_paths: list[Path] = []
    out_keys: list[str] = []
    seen_keys: set[str] = set()
    for p in paths:
        raw_p = Path(os.path.expanduser(str(p)))
        # 1. Lexical entry path (preserves symlink path like ~/.local/bin/gcmcp before realpath dereference).
        if raw_p.name:
            try:
                parent_canon = cfg_mod.canonicalize_path(raw_p.parent)
                entry_path = parent_canon / raw_p.name
                parent_key = cfg_mod.path_comparison_key(parent_canon)
                cs = cfg_mod.is_path_case_sensitive(parent_canon)
                entry_name = raw_p.name if cs else raw_p.name.lower()
                entry_key = f"{parent_key.rstrip('/')}/{entry_name}"
                if entry_key not in seen_keys:
                    seen_keys.add(entry_key)
                    out_paths.append(entry_path)
                    out_keys.append(entry_key)
            except (OSError, RuntimeError):
                pass
        # 2. Resolved canonical target path.
        try:
            canon = cfg_mod.canonicalize_path(raw_p)
            key = cfg_mod.path_comparison_key(canon)
            if key not in seen_keys:
                seen_keys.add(key)
                out_paths.append(canon)
                out_keys.append(key)
        except (OSError, RuntimeError):
            pass
    return tuple(out_paths), tuple(out_keys)


def _audit_sys_path_and_pth(
    install_root: Path,
    allowed_roots: tuple[str, ...],
    *,
    runtime_root: Path | None = None,
) -> list[Path]:
    """Audit sys.path and .pth files in .venv for any runtime import dirs inside install_root or allowed_roots."""
    discovered: list[Path] = []
    scope_roots: list[str] = []
    for base in (install_root, runtime_root):
        if base is None:
            continue
        try:
            scope_roots.append(cfg_mod.path_comparison_key(base))
        except (OSError, RuntimeError):
            pass
    for r in allowed_roots:
        try:
            if not is_overly_broad_root(r):
                scope_roots.append(cfg_mod.path_comparison_key(r))
        except (OSError, RuntimeError):
            continue

    def _in_scope(p: Path) -> bool:
        try:
            canon = cfg_mod.canonicalize_path(p)
            if is_overly_broad_root(canon):
                return False
            pk = cfg_mod.path_comparison_key(canon)
        except (OSError, RuntimeError):
            return False
        for sr in scope_roots:
            if _is_within_key(pk, sr):
                return True
        return False

    for entry in sys.path:
        if not entry:
            continue
        p = Path(entry)
        if _in_scope(p):
            discovered.append(p)

    venv_lib_candidates: list[Path] = []
    if runtime_root is not None:
        venv_lib_candidates.append(runtime_root / ".venv" / "lib")
    if sys.prefix != sys.base_prefix:
        venv_lib_candidates.append(Path(sys.prefix).resolve() / "lib")
    venv_lib_candidates.append(install_root / ".venv" / "lib")

    seen_libs: set[str] = set()
    for venv_lib in venv_lib_candidates:
        if not venv_lib.is_dir() or venv_lib.is_symlink():
            continue
        try:
            lib_key = cfg_mod.path_comparison_key(venv_lib)
        except (OSError, RuntimeError):
            continue
        if lib_key in seen_libs:
            continue
        seen_libs.add(lib_key)
        try:
            for pth_file in venv_lib.glob("python*/site-packages/*.pth"):
                if pth_file.is_symlink() or not pth_file.is_file():
                    continue
                try:
                    for line in pth_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                        stripped = line.strip()
                        if not stripped or stripped.startswith("#") or stripped.startswith("import "):
                            continue
                        cand = Path(stripped)
                        if not cand.is_absolute():
                            cand = (pth_file.parent / cand).resolve()
                        if _in_scope(cand):
                            discovered.append(cand)
                except OSError:
                    continue
        except OSError:
            pass
    return discovered


def _collect_runner_binaries(
    runners: Mapping[str, Any] | Iterable[Any] | None,
    env: Mapping[str, str],
) -> tuple[tuple[Path, ...], tuple[str, ...]]:
    raw_bins: list[str] = []
    runner_objs: list[Any] = []
    if isinstance(runners, Mapping):
        runner_objs = list(runners.values())
    elif runners is not None:
        runner_objs = list(runners)
    for r in runner_objs:
        for attr in ("agy_bin", "codex_bin"):
            val = getattr(r, attr, None)
            if isinstance(val, str) and val.strip():
                raw_bins.append(val.strip())
    for env_key in ("GCMCP_AGY_BIN", "AGY_BIN", "GCMCP_CODEX_BIN", "CODEX_BIN"):
        val = env.get(env_key)
        if val and val.strip():
            raw_bins.append(val.strip())

    cand_paths: list[Path] = []
    for raw in raw_bins:
        expanded = os.path.expanduser(raw)
        resolved_str = expanded if os.path.isabs(expanded) else shutil.which(expanded)
        if not resolved_str:
            continue
        cand_paths.append(Path(resolved_str))
    return _dedup_exact_paths_and_keys(cand_paths)


def _is_release_install_root(inst_root: Path) -> bool:
    """Check whether an explicitly supplied install_root carries a trusted release anchor."""
    manifest = cfg_mod.read_install_manifest(inst_root)
    if manifest is not None:
        return manifest.get("install_mode") == "release"
    releases_dir = inst_root / "releases"
    if (
        releases_dir.is_dir()
        and not releases_dir.is_symlink()
        and not (inst_root / "src").exists()
        and not (inst_root / ".git").exists()
    ):
        return True
    return False


def build_protected_paths(
    *,
    bus_dir: str | Path | None = None,
    runners: Mapping[str, Any] | Iterable[Any] | None = None,
    env: Mapping[str, str] | None = None,
    install_root: Path | None = None,
    runtime_root: Path | None = None,
    allowed_project_roots: tuple[str, ...] = (),
) -> ProtectedPaths:
    """Build the immutable control-plane protection closure covering existing and not-yet-created paths."""
    active_env = os.environ if env is None else env
    resolved_bus = cfg_mod.canonicalize_path(cfg_mod.get_bus_dir(bus_dir))
    default_bus = cfg_mod.canonicalize_path(cfg_mod.DEFAULT_BUS_DIR)
    home = cfg_mod.canonicalize_path(Path.home())

    if install_root is None:
        layout = cfg_mod.resolve_install_layout()
        inst_root = cfg_mod.canonicalize_path(layout.install_root)
        eff_runtime_root = cfg_mod.canonicalize_path(runtime_root or layout.runtime_root)
        is_release = layout.install_mode == "release"
    else:
        inst_root = cfg_mod.canonicalize_path(install_root)
        is_release = _is_release_install_root(inst_root)
        if runtime_root is not None:
            eff_runtime_root = cfg_mod.canonicalize_path(runtime_root)
        elif is_release:
            cur_link = inst_root / "current"
            if cur_link.exists():
                cand_runtime = cfg_mod.canonicalize_path(cur_link)
                releases_dir = cfg_mod.canonicalize_path(inst_root / "releases")
                if _is_within_root(cand_runtime, releases_dir) and cand_runtime != releases_dir:
                    eff_runtime_root = cand_runtime
                else:
                    eff_runtime_root = inst_root
            else:
                eff_runtime_root = inst_root
        else:
            eff_runtime_root = inst_root

    if is_release and is_overly_broad_install_root(inst_root):
        raise IsolationError(
            f"Refusing overly broad release install_root for whole-directory protection: {inst_root}"
        )

    # 1. bus_and_runner_roots
    bus_runner_raw: list[Path] = [resolved_bus, default_bus]
    runner_objs: list[Any] = []
    if isinstance(runners, Mapping):
        runner_objs = list(runners.values())
    elif runners is not None:
        runner_objs = list(runners)

    if runner_objs:
        for r in runner_objs:
            fn = getattr(r, "sensitive_paths", None)
            if callable(fn):
                for sp in fn(active_env):
                    bus_runner_raw.append(Path(sp))
    else:
        bus_runner_raw.extend(
            [
                home / ".gemini" / "antigravity-cli",
                home / ".codex",
                Path(os.path.expanduser(active_env.get("GCMCP_CODEX_HOME") or str(home / ".cache" / "gcmcp" / "codex-home"))),
            ]
        )
    bus_runner_paths, bus_runner_keys = _dedup_paths_and_keys(bus_runner_raw)

    # 2. protected_runtime_subtrees
    if is_release:
        runtime_subtrees_raw: list[Path] = [
            inst_root,
            eff_runtime_root / ".venv",
            eff_runtime_root / "scripts",
        ]
    else:
        runtime_subtrees_raw = [
            inst_root / "src",
            inst_root / ".venv",
            inst_root / "scripts",
            inst_root / ".git",
        ]
    runtime_subtrees_raw.extend(
        _audit_sys_path_and_pth(inst_root, allowed_project_roots, runtime_root=eff_runtime_root)
    )
    runtime_paths, runtime_keys = _dedup_paths_and_keys(runtime_subtrees_raw)

    # 3. protected_exact_files
    if is_release:
        exact_files_raw: list[Path] = [
            inst_root / cfg_mod.INSTALL_ID_FILENAME,
            inst_root / cfg_mod.MAINT_LOCK_FILENAME,
            inst_root / cfg_mod.MAINT_COORD_LOCK_FILENAME,
            inst_root / cfg_mod.INSTALL_MANIFEST_FILENAME,
            inst_root / "current",
            eff_runtime_root / cfg_mod.RELEASE_META_FILENAME,
            resolved_bus / "bin" / "gcmcp",
            resolved_bus / "bin" / "gcmcp-worker",
            resolved_bus / "bin" / "gcmcp-mcp",
            resolved_bus / "scripts" / "wait_pr_ci.sh",
            home / ".local" / "bin" / "gcmcp",
            home / ".local" / "bin" / "gcmcp-worker",
            home / ".local" / "bin" / "gcmcp-mcp",
            home / "Library" / "LaunchAgents" / f"{cfg_mod.PLIST_LABEL}.plist",
        ]
    else:
        exact_files_raw = [
            inst_root / "pyproject.toml",
            inst_root / "uv.lock",
            inst_root / "install.sh",
            inst_root / cfg_mod.INSTALL_ID_FILENAME,
            inst_root / cfg_mod.MAINT_LOCK_FILENAME,
            inst_root / cfg_mod.MAINT_COORD_LOCK_FILENAME,
            inst_root / cfg_mod.INSTALL_MANIFEST_FILENAME,
            resolved_bus / "bin" / "gcmcp",
            resolved_bus / "bin" / "gcmcp-worker",
            resolved_bus / "bin" / "gcmcp-mcp",
            resolved_bus / "scripts" / "wait_pr_ci.sh",
            home / ".local" / "bin" / "gcmcp",
            home / ".local" / "bin" / "gcmcp-worker",
            home / ".local" / "bin" / "gcmcp-mcp",
            home / "Library" / "LaunchAgents" / f"{cfg_mod.PLIST_LABEL}.plist",
        ]
    exact_paths, exact_keys = _dedup_exact_paths_and_keys(exact_files_raw)

    # 4. source_credential_files
    cred_files_raw: list[Path] = [
        home / ".codex" / "auth.json",
        home / ".codex" / "config.toml",
        home / ".gemini" / "antigravity-cli" / "settings.json",
    ]
    for r in runner_objs:
        codex_src = getattr(r, "codex_source_dir", None)
        if isinstance(codex_src, Path):
            cred_files_raw.append(codex_src / "auth.json")
            cred_files_raw.append(codex_src / "config.toml")
        agy_root = getattr(r, "agy_state_root", None)
        if isinstance(agy_root, Path):
            cred_files_raw.append(agy_root / "settings.json")
    cred_paths, cred_keys = _dedup_exact_paths_and_keys(cred_files_raw)

    # 5. runner binaries (lexical entry + resolved canonical target)
    runner_bins, runner_bin_keys = _collect_runner_binaries(runners, active_env)

    return ProtectedPaths(
        install_root=inst_root,
        bus_and_runner_roots=bus_runner_paths,
        bus_and_runner_root_keys=bus_runner_keys,
        protected_runtime_subtrees=runtime_paths,
        protected_runtime_subtree_keys=runtime_keys,
        protected_exact_files=exact_paths,
        protected_exact_file_keys=exact_keys,
        source_credential_files=cred_paths,
        source_credential_file_keys=cred_keys,
        runner_binary_paths=runner_bins,
        runner_binary_keys=runner_bin_keys,
    )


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
    raw_allowed_project_roots: tuple[str, ...] = ()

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
        raw_allowed_roots = _parse_raw_path_list(os.environ.get("GCMCP_ALLOWED_PROJECT_ROOTS"))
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
                raw_allowed_project_roots=raw_allowed_roots,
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
                raw_allowed_project_roots=raw_allowed_roots,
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
            raw_allowed_project_roots=raw_allowed_roots,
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


def validate_file_roots(
    config: IsolationConfig,
    protected: ProtectedPaths,
) -> dict[str, Any]:
    """Non-fatal validation of file_tools authorization roots and Runner binary closure.

    Returns a capability summary dict (`read_enabled`, `patch_enabled`, `disabled_reason`, ...).
    """
    max_pol = config.effective_max_policy()
    disabled_reason: str | None = None

    try:
        validate_config(config)
    except IsolationError as exc:
        disabled_reason = str(exc)

    allowed_root_keys: list[str] = []
    raw_entries = config.raw_allowed_project_roots or config.allowed_project_roots
    if disabled_reason is None:
        if not raw_entries:
            disabled_reason = "GCMCP_ALLOWED_PROJECT_ROOTS is empty; file_tools disabled"
        else:
            for root_entry in raw_entries:
                try:
                    cfg_mod.validate_lexical_path(root_entry)
                except ValueError as exc:
                    disabled_reason = f"Invalid allowed root {root_entry!r}: {exc}"
                    break
                if is_overly_broad_root(root_entry):
                    disabled_reason = f"Overly broad allowed root: {root_entry}"
                    break
                try:
                    rk = cfg_mod.path_comparison_key(root_entry)
                except (OSError, RuntimeError) as exc:
                    disabled_reason = f"Unable to canonicalize allowed root {root_entry!r}: {exc}"
                    break
                if protected.overlaps_bus_and_runner_roots_key(rk):
                    disabled_reason = f"Allowed root {root_entry} overlaps protected bus/runner state root"
                    break
                for sk in protected.protected_runtime_subtree_keys:
                    if _is_within_key(rk, sk):
                        disabled_reason = f"Allowed root {root_entry} lies inside protected runtime subtree {sk}"
                        break
                if disabled_reason is not None:
                    break
                for fk in protected.protected_exact_file_keys:
                    if _is_within_key(rk, fk):
                        disabled_reason = f"Allowed root {root_entry} matches protected control-plane file {fk}"
                        break
                if disabled_reason is not None:
                    break
                allowed_root_keys.append(rk)

    if disabled_reason is None and allowed_root_keys:
        bin_keys = protected.runner_binary_keys
        if not bin_keys and protected.runner_binary_paths:
            _, bin_keys = _dedup_exact_paths_and_keys(protected.runner_binary_paths)
        for bk in bin_keys:
            for rk in allowed_root_keys:
                if _is_within_key(bk, rk):
                    disabled_reason = (
                        f"Configured runner binary ({bk}) resolves inside allowed project root ({rk}); "
                        "file_tools disabled to protect runner interpreter closure"
                    )
                    break
            if disabled_reason is not None:
                break

    if disabled_reason is not None:
        return {
            "enabled": False,
            "read_enabled": False,
            "patch_enabled": False,
            "disabled_reason": disabled_reason,
            "allowed_roots_count": len(config.allowed_project_roots),
            "max_policy": max_pol,
        }

    max_rank = POLICY_RANK.get(max_pol, -1)
    read_ok = POLICY_RANK["readonly"] <= max_rank
    patch_ok = POLICY_RANK["workspace"] <= max_rank
    return {
        "enabled": read_ok,
        "read_enabled": read_ok,
        "patch_enabled": patch_ok,
        "disabled_reason": None,
        "allowed_roots_count": len(config.allowed_project_roots),
        "max_policy": max_pol,
    }


def resolve_file_execution_policy(
    op: str,
    dry_run: bool,
    config: IsolationConfig,
    protected: ProtectedPaths,
) -> WritePolicy:
    """Authoritative policy check for controlled file tools (never escalates to 'host')."""
    if op not in ("read", "patch"):
        raise IsolationError(f"Unsupported file operation: {op!r}")
    caps = validate_file_roots(config, protected)
    if not caps["enabled"]:
        raise IsolationError(f"file_tools disabled: {caps['disabled_reason']}")
    required: WritePolicy = "readonly" if (op == "read" or dry_run) else "workspace"
    max_pol = config.effective_max_policy()
    if POLICY_RANK[required] > POLICY_RANK[max_pol]:
        raise IsolationError(
            f"File operation {op!r} (dry_run={dry_run}) requires policy {required!r}, "
            f"exceeding Worker max_policy {max_pol!r}"
        )
    return required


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
    *,
    protected: ProtectedPaths | None = None,
) -> ResolvedExecutionPolicy:
    """Single authoritative policy decision function (fail-closed)."""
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

    mutex_exempt = task.runner == "shell" and task.read_only and not task.read_only_downgraded
    if mutex_exempt:
        ok_ro, ro_reason = verify_readonly_shell_command(task.prompt)
        if not ok_ro:
            raise IsolationError(
                f"Worker authoritative read-only verification failed for mutex-exempt shell task: {ro_reason}"
            )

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

    if effective_wp in ("readonly", "workspace"):
        eff_protected = protected or build_protected_paths(
            bus_dir=cfg_mod.get_bus_dir(),
            allowed_project_roots=config.allowed_project_roots,
        )
        root_key = cfg_mod.path_comparison_key(canonical_root)
        if eff_protected.overlaps_bus_and_runner_roots_key(root_key):
            raise IsolationError(
                f"Refusing project root {canonical_root} overlapping protected bus/runner state roots"
            )
        if effective_wp == "workspace":
            bin_keys = eff_protected.runner_binary_keys
            if not bin_keys and eff_protected.runner_binary_paths:
                _, bin_keys = _dedup_exact_paths_and_keys(eff_protected.runner_binary_paths)
            for bk in bin_keys:
                if _is_within_key(bk, root_key):
                    raise IsolationError(
                        f"Refusing workspace write on project root {canonical_root} containing configured runner binary ({bk})"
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
    protected: ProtectedPaths | None = None,
) -> str:
    """Generate a least-privilege 5-stage macOS Seatbelt SBPL profile (last-match-wins).

    Stage 1: Base default deny + device node allows.
    Stage 2: Project workspace allow (only when policy == 'workspace').
    Stage 3: Bus & runner state roots deny (AFTER project_root).
    Stage 4: Minimal task-level legal write exceptions (task_tmp, runner_write_spec, cache) with dual assertions.
    Stage 5: Layer 3 unconditional final control-plane & credential denies (MUST be last, no project_root exemption).
    """
    if policy not in ("readonly", "workspace"):
        raise IsolationError(f"SBPL profile only applies to restricted policies, got: {policy!r}")

    real_project = os.path.realpath(str(project_root))
    real_task_tmp = os.path.realpath(str(task_tmp_dir))
    real_bus = os.path.realpath(str(bus_dir))
    real_bus_path = Path(real_bus)

    eff_protected = protected or build_protected_paths(bus_dir=real_bus_path)
    project_key = cfg_mod.path_comparison_key(real_project)
    if eff_protected.overlaps_bus_and_runner_roots_key(project_key):
        raise IsolationError(
            f"Refusing SBPL compilation: project_root ({real_project}) overlaps protected bus/runner state roots"
        )

    # Validate writable cache dirs before emitting rules.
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

    # Collect Layer 3 deny targets (subpaths and literals) BEFORE Stage 4 dual assertions.
    layer3_subpaths: list[str] = []
    layer3_literals: list[str] = []
    layer3_keys: list[str] = []

    def _add_layer3_subpath(p: str | Path) -> None:
        canon = str(cfg_mod.canonicalize_path(p))
        k = cfg_mod.path_comparison_key(canon)
        if canon not in layer3_subpaths:
            layer3_subpaths.append(canon)
        if k not in layer3_keys:
            layer3_keys.append(k)

    def _add_layer3_literal(p: str | Path) -> None:
        raw_p = Path(os.path.expanduser(str(p)))
        # Preserve the exact entry path (without dereferencing a final symlink) so
        # Seatbelt denies unlink/rename of symlinks like ~/.local/bin/gcmcp or bucket/auth.json.
        if raw_p.name:
            parent_canon = cfg_mod.canonicalize_path(raw_p.parent)
            entry_str = os.path.join(str(parent_canon), raw_p.name)
            parent_key = cfg_mod.path_comparison_key(parent_canon)
            cs = cfg_mod.detect_path_case_sensitivity(parent_canon)
            if cs is None:
                raise IsolationError(f"Unable to determine case sensitivity for {parent_canon}")
            entry_name = raw_p.name if cs else raw_p.name.lower()
            entry_key = f"{parent_key.rstrip('/')}/{entry_name}"
            if entry_str not in layer3_literals:
                layer3_literals.append(entry_str)
            if entry_key not in layer3_keys:
                layer3_keys.append(entry_key)
        # Also deny the canonicalized target if it resolves elsewhere (e.g. symlink target).
        canon = str(cfg_mod.canonicalize_path(raw_p))
        k = cfg_mod.path_comparison_key(canon)
        if canon not in layer3_literals:
            layer3_literals.append(canon)
        if k not in layer3_keys:
            layer3_keys.append(k)

    for sp in eff_protected.protected_runtime_subtrees:
        _add_layer3_subpath(sp)
    for lit in eff_protected.protected_exact_files:
        _add_layer3_literal(lit)
    for cred in eff_protected.source_credential_files:
        _add_layer3_literal(cred)
    for rbin in eff_protected.runner_binary_paths:
        _add_layer3_literal(rbin)
    for deny_dir in extra_deny_dirs:
        _add_layer3_subpath(deny_dir)
    if runner_write_spec is not None:
        for dlit in runner_write_spec.deny_literals:
            raw_dlit = Path(os.path.expanduser(str(dlit)))
            if not raw_dlit.is_absolute() or ".." in raw_dlit.parts or not raw_dlit.name:
                raise IsolationError(f"Invalid runner deny_literal path: {dlit}")
            safe_parent = _validate_runner_state_path(raw_dlit.parent, real_bus_path, is_literal=False)
            deny_entry = os.path.join(safe_parent, raw_dlit.name)
            _add_layer3_literal(deny_entry)

    # Collect Stage 4 task-level minimal write exceptions.
    stage4_entries: list[tuple[str, str]] = []  # ("subpath" | "literal", path_str)
    if runner_write_spec is not None:
        for sp in runner_write_spec.subpaths:
            safe_sp = _validate_runner_state_path(sp, real_bus_path, is_literal=False)
            stage4_entries.append(("subpath", safe_sp))
        for lit in runner_write_spec.literals:
            safe_lit = _validate_runner_state_path(lit, real_bus_path, is_literal=True)
            stage4_entries.append(("literal", safe_lit))
    for real_cache in validated_cache_dirs:
        stage4_entries.append(("subpath", real_cache))
    stage4_entries.append(("subpath", real_task_tmp))

    # Stage 4 Dual Assertions:
    # (a) No exception path may equal any root in bus_and_runner_roots.
    # (b) No exception path may equal or sit underneath any Layer 3 deny path.
    #     (Conversely, a Layer 3 deny nested INSIDE a Stage 4 exception or project_root IS allowed.)
    bus_runner_root_key_set = set(eff_protected.bus_and_runner_root_keys)
    for _kind, exc_path in stage4_entries:
        exc_key = cfg_mod.path_comparison_key(exc_path)
        if exc_key in bus_runner_root_key_set:
            raise IsolationError(
                f"Refusing SBPL exception equal to protected bus/runner root: {exc_path}"
            )
        for l3_key in layer3_keys:
            if _is_within_key(exc_key, l3_key):
                raise IsolationError(
                    f"Refusing SBPL exception ({exc_path}) inside Layer 3 protected path ({l3_key})"
                )

    # --- Emit 5-Stage SBPL ---
    lines: list[str] = [
        "(version 1)",
        "(allow default)",
        "; Stage 1: Base deny",
        "(deny file-write*)",
        '(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty") (literal "/dev/dtracehelper"))',
    ]

    # Stage 2: Project workspace write (workspace policy only)
    if policy == "workspace":
        lines.append("; Stage 2: Project workspace write")
        lines.append(f'(allow file-write* (subpath "{_sbpl_escape(real_project)}"))')

    # Stage 3: Bus and runner state roots deny (AFTER project_root)
    lines.append("; Stage 3: Bus and runner state roots deny")
    emitted_stage3: set[str] = set()
    for br_root in eff_protected.bus_and_runner_roots:
        s = str(br_root)
        if s not in emitted_stage3:
            emitted_stage3.add(s)
            lines.append(f'(deny file-write* (subpath "{_sbpl_escape(s)}"))')

    # Stage 4: Task-level minimal legal write exceptions
    lines.append("; Stage 4: Task-level minimal write exceptions")
    for kind, exc_path in stage4_entries:
        lines.append(f'(allow file-write* ({kind} "{_sbpl_escape(exc_path)}"))')

    # Stage 5: Layer 3 unconditional final control-plane and credential denies
    lines.append("; Stage 5: Layer 3 unconditional control-plane and credential denies")
    for sp in layer3_subpaths:
        lines.append(f'(deny file-write* (subpath "{_sbpl_escape(sp)}"))')
    for lit in layer3_literals:
        lines.append(f'(deny file-write* (literal "{_sbpl_escape(lit)}"))')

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
    protected: ProtectedPaths | None = None,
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
        protected=protected,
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
