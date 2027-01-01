"""Deterministic host shell Runner with hardened verified read-only command allowlist."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shlex
import shutil
from typing import Literal, Mapping

from gcmcp import config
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

# Shell metacharacters/expansion triggers that disqualify a command from verified read-only mutex exemption.
_UNSAFE_SHELL_TOKENS = (";", "&&", "||", "|", ">", "<", "`", "$(", "$", "{", "}", "\n", "\r", "&")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_GH_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
# Per-(cmd, subcmd) short flags (excluding -R/--repo, handled explicitly) that consume a value.
_GH_PAIR_SHORT_VALUE_FLAGS: dict[tuple[str, str], frozenset[str]] = {
    ("pr", "view"): frozenset({"q", "t"}),
    ("pr", "list"): frozenset({"a", "A", "B", "H", "q", "l", "L", "S", "s", "t"}),
    ("pr", "checks"): frozenset({"i", "q", "t"}),
    ("pr", "diff"): frozenset({"e"}),
    ("pr", "status"): frozenset({"q", "t"}),
    ("run", "view"): frozenset({"a", "j", "q", "t"}),
    ("run", "list"): frozenset({"b", "c", "e", "q", "L", "s", "t", "u", "w"}),
    ("run", "watch"): frozenset({"i"}),
    ("issue", "view"): frozenset({"q", "t"}),
    ("issue", "list"): frozenset({"a", "A", "q", "l", "L", "m", "S", "s", "t"}),
    ("repo", "view"): frozenset({"b", "q", "t"}),
    ("workflow", "list"): frozenset({"q", "L", "t"}),
    ("workflow", "view"): frozenset({"r"}),
}
# Subcommands where short flag -w means --web (launches external browser).
# Notably excludes ("run", "list") where -w means --workflow <string>.
_GH_PAIRS_WITH_SHORT_WEB: frozenset[tuple[str, str]] = frozenset({
    ("pr", "view"), ("pr", "list"), ("pr", "checks"), ("pr", "diff"),
    ("run", "view"), ("issue", "view"), ("issue", "list"),
    ("repo", "view"), ("workflow", "view"),
})

# Strictly read-only commands (NOTE: `env` is intentionally excluded because `env <cmd>` executes arbitrary commands).
_SIMPLE_READONLY_CMDS = frozenset({
    "ls", "pwd", "whoami", "id", "date", "uname", "which", "cat", "head", "tail",
    "wc", "stat", "file", "du", "df", "grep", "egrep", "fgrep", "tree",
    "realpath", "readlink", "dirname", "basename", "printenv", "ps",
})

_GIT_ALLOWED_GLOBAL_VALUE_FLAGS = frozenset({"-C", "--git-dir", "--work-tree"})
_GIT_ALLOWED_GLOBAL_BOOL_FLAGS = frozenset({
    "--no-pager",
    "--no-optional-locks",
    "--literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
})

_GIT_READONLY_SUBCMDS = frozenset({
    "status", "diff", "log", "show", "branch", "tag", "rev-parse", "ls-files",
    "remote", "describe", "shortlog", "blame", "grep", "ls-tree", "cat-file",
})

_GIT_BRANCH_READONLY_FLAGS = frozenset({
    "-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose", "-l", "--list",
    "--show-current", "--color", "--no-color", "--abbrev", "--no-abbrev",
    "--merged", "--no-merged", "--contains", "--no-contains", "--points-at",
    "--sort", "--format", "--column", "--no-column",
})

_GIT_TAG_READONLY_FLAGS = frozenset({
    "-l", "--list", "-n", "--color", "--no-color",
    "--merged", "--no-merged", "--contains", "--no-contains", "--points-at",
    "--sort", "--format", "--column", "--no-column",
})

_GH_READONLY_PAIRS = frozenset({
    ("pr", "view"), ("pr", "list"), ("pr", "checks"), ("pr", "diff"), ("pr", "status"),
    ("run", "view"), ("run", "list"), ("run", "watch"),
    ("issue", "view"), ("issue", "list"),
    ("repo", "view"), ("workflow", "list"), ("workflow", "view"),
})

_FIND_MUTATING_FLAGS = frozenset({
    "-delete", "-exec", "-execdir", "-ok", "-okdir",
    "-fprint", "-fprint0", "-fprintf", "-fls",
})

MAX_SHELL_BUFFER_CHARS = 32768
MAX_SHELL_SUMMARY_CHARS = 4000
_SSH_CONTROLMASTER_HINT = (
    '[hint] 可能是 macOS Seatbelt 沙盒与 SSH ControlMaster 冲突（沙盒禁止写入 ~/.ssh 与 /tmp）。'
    '请显式传入 -o ControlMaster=no -o ControlPath=none，或为 git 设置 '
    'GIT_SSH_COMMAND="ssh -o ControlMaster=no -o ControlPath=none"。'
)
_BASH_HEREDOC_SANDBOX_HINT = (
    "[hint] macOS /bin/bash 3.2 在处理 heredoc (<<) / here-string (<<<) 时会硬编码写入 /tmp，"
    "触发 Seatbelt 沙盒禁止写入 /tmp（Operation not permitted）。"
    "请改用 `python3 -c '...'`、单行参数或 `$TMPDIR` 临时文件，避免使用 heredoc / here-string。"
)
_GCMCP_STATUS_ALLOWED_STATUSES = frozenset({"", "pending", "running", "done", "failed", "cancelled"})
_GCMCP_STATUS_RUNNER_RE = re.compile(r"^[A-Za-z0-9_-]{0,32}$")


def _is_trusted_wait_pr_ci_script(arg0: str) -> bool:
    """Verify arg0 points to the installed trusted wait_pr_ci.sh script (not arbitrary ./wait_pr_ci.sh)."""
    candidate = Path(os.path.expanduser(arg0))
    if not candidate.is_absolute():
        return False
    try:
        real_cand = Path(os.path.realpath(str(candidate)))
    except OSError:
        return False
    if not real_cand.is_file():
        return False
    trusted_locations = {
        Path(os.path.realpath(str(config.get_bus_dir() / "scripts" / "wait_pr_ci.sh"))),
        Path(os.path.realpath(str(config.get_runtime_root() / "scripts" / "wait_pr_ci.sh"))),
    }
    return real_cand in trusted_locations


def _resolve_trusted_gcmcp_binary(arg0: str) -> Path | None:
    """Resolve arg0 to a verified canonical installed gcmcp CLI entrypoint, or None if untrusted.

    Accepts bare `gcmcp` (resolved via `shutil.which("gcmcp")`) as well as absolute paths and
    symlinks (e.g. `~/.local/bin/gcmcp -> ~/.gcmcp/bin/gcmcp`), while rejecting relative paths
    such as `./gcmcp`. Each trusted anchor (`<bus_dir>/bin/gcmcp`, `<runtime_root>/.venv/bin/gcmcp`)
    must itself resolve to an executable regular file strictly inside its trusted directory
    (blocking symlink escapes), and `real_cand` must match `real_anchor` exactly.
    """
    if arg0 == "gcmcp":
        resolved_which = shutil.which("gcmcp")
        if not resolved_which:
            return None
        candidate = Path(os.path.expanduser(resolved_which))
    else:
        candidate = Path(os.path.expanduser(arg0))
    if not candidate.is_absolute() or candidate.name != "gcmcp":
        return None
    try:
        real_cand = Path(os.path.realpath(str(candidate)))
    except OSError:
        return None
    if not real_cand.is_file() or not os.access(str(real_cand), os.X_OK):
        return None

    bus_root = config.get_bus_dir()
    runtime_root = config.get_runtime_root()
    anchors = (
        (bus_root, bus_root / "bin", bus_root / "bin" / "gcmcp"),
        (runtime_root, runtime_root / ".venv" / "bin", runtime_root / ".venv" / "bin" / "gcmcp"),
    )
    for trusted_root, anchor_dir, anchor_bin in anchors:
        try:
            real_root = Path(os.path.realpath(str(trusted_root)))
            real_dir = Path(os.path.realpath(str(anchor_dir)))
            real_anchor = Path(os.path.realpath(str(anchor_bin)))
        except OSError:
            continue
        if not real_root.is_dir() or not real_dir.is_dir():
            continue
        if not real_anchor.is_file() or not os.access(str(real_anchor), os.X_OK):
            continue
        try:
            if os.path.commonpath([str(real_root), str(real_dir)]) != str(real_root):
                continue
            if os.path.commonpath([str(real_dir), str(real_anchor)]) != str(real_dir):
                continue
        except ValueError:
            continue
        if real_cand == real_anchor:
            return real_anchor
    return None


def _is_trusted_gcmcp_binary(arg0: str) -> bool:
    return _resolve_trusted_gcmcp_binary(arg0) is not None


def _is_valid_gcmcp_limit(val: str) -> bool:
    return val.isascii() and val.isdigit() and 1 <= len(val) <= 4 and 1 <= int(val) <= 500


def _verify_gcmcp_readonly(argv: list[str]) -> tuple[bool, str | None]:
    if len(argv) < 2:
        return False, "gcmcp requires a read-only subcommand ('status' or 'doctor')"
    sub = argv[1]
    rest = argv[2:]
    if sub == "doctor":
        if not rest or rest == ["--json"]:
            return True, None
        return False, f"gcmcp doctor only allows no arguments or '--json' in read-only mode (got {rest!r})"
    if sub == "status":
        j = 0
        while j < len(rest):
            arg = rest[j]
            if arg == "--limit":
                if j + 1 >= len(rest):
                    return False, "gcmcp status --limit requires a positive integer"
                val = rest[j + 1]
                if not _is_valid_gcmcp_limit(val):
                    return False, f"gcmcp status --limit has invalid value {val!r}"
                j += 2
                continue
            if arg.startswith("--limit="):
                val = arg.split("=", 1)[1]
                if not _is_valid_gcmcp_limit(val):
                    return False, f"gcmcp status --limit has invalid value {val!r}"
                j += 1
                continue
            if arg == "--status":
                if j + 1 >= len(rest):
                    return False, "gcmcp status --status requires a status value"
                val = rest[j + 1]
                if val not in _GCMCP_STATUS_ALLOWED_STATUSES:
                    return False, f"gcmcp status --status has invalid value {val!r}"
                j += 2
                continue
            if arg.startswith("--status="):
                val = arg.split("=", 1)[1]
                if val not in _GCMCP_STATUS_ALLOWED_STATUSES:
                    return False, f"gcmcp status --status has invalid value {val!r}"
                j += 1
                continue
            if arg == "--runner":
                if j + 1 >= len(rest):
                    return False, "gcmcp status --runner requires a runner name"
                val = rest[j + 1]
                if not _GCMCP_STATUS_RUNNER_RE.fullmatch(val):
                    return False, f"gcmcp status --runner has invalid value {val!r}"
                j += 2
                continue
            if arg.startswith("--runner="):
                val = arg.split("=", 1)[1]
                if not _GCMCP_STATUS_RUNNER_RE.fullmatch(val):
                    return False, f"gcmcp status --runner has invalid value {val!r}"
                j += 1
                continue
            return False, f"gcmcp status argument {arg!r} is not allowed in read-only mode"
        return True, None
    return False, f"gcmcp subcommand {sub!r} is not allowed in read-only mode"


def _verify_git_readonly(argv: list[str]) -> tuple[bool, str | None]:
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok in _GIT_ALLOWED_GLOBAL_VALUE_FLAGS:
            idx += 2
            continue
        if any(tok.startswith(f + "=") for f in ("--git-dir", "--work-tree")):
            idx += 1
            continue
        if tok in _GIT_ALLOWED_GLOBAL_BOOL_FLAGS:
            idx += 1
            continue
        if tok.startswith("-"):
            return False, f"git global flag {tok!r} is not allowed in read-only mode"
        break

    if idx >= len(argv):
        return False, "git missing subcommand"

    sub = argv[idx]
    rest = argv[idx + 1 :]
    if sub not in _GIT_READONLY_SUBCMDS:
        return False, f"git subcommand {sub!r} is not in read-only allowlist"

    if sub in ("diff", "show", "log"):
        for arg in rest:
            if arg == "--output" or arg.startswith("--output=") or arg == "--ext-diff":
                return False, f"git {sub} flag {arg!r} is not allowed in read-only mode"
        return True, None

    if sub == "grep":
        for arg in rest:
            if (
                arg == "-O"
                or arg.startswith("-O")
                or arg == "--open-files-in-pager"
                or arg.startswith("--open-files-in-pager=")
            ):
                return False, f"git grep flag {arg!r} is not allowed in read-only mode"
        return True, None

    if sub == "branch":
        # Allow listing/inspection flags only; disallow positional branch creation or mutating flags.
        i = 0
        saw_list = False
        while i < len(rest):
            arg = rest[i]
            if arg == "--":
                return (True, None) if saw_list else (False, "git branch '--' is only allowed with --list")
            if saw_list and not arg.startswith("-"):
                i += 1
                continue
            base_flag = arg.split("=", 1)[0]
            if base_flag in _GIT_BRANCH_READONLY_FLAGS:
                if arg in ("-l", "--list"):
                    saw_list = True
                    i += 1
                    continue
                if arg in ("--sort", "--format"):
                    if i + 1 >= len(rest) or rest[i + 1].startswith("-"):
                        return False, f"git branch flag {arg!r} requires a non-flag value"
                    i += 2
                    continue
                if arg in ("--contains", "--no-contains", "--merged", "--no-merged", "--points-at"):
                    if i + 1 < len(rest) and not rest[i + 1].startswith("-"):
                        i += 2
                    else:
                        i += 1
                    continue
                i += 1
                continue
            return False, f"git branch argument {arg!r} is not allowed in read-only mode"
        return True, None

    if sub == "tag":
        if not rest:
            return True, None
        i = 0
        saw_list = False
        while i < len(rest):
            arg = rest[i]
            if arg == "--":
                return (True, None) if saw_list else (False, "git tag '--' is only allowed with --list")
            if saw_list and not arg.startswith("-"):
                i += 1
                continue
            base_flag = arg.split("=", 1)[0]
            if base_flag in _GIT_TAG_READONLY_FLAGS or (arg.startswith("-n") and arg[2:].isdigit()):
                if arg in ("-l", "--list"):
                    saw_list = True
                    i += 1
                    continue
                if arg in ("--sort", "--format"):
                    if i + 1 >= len(rest) or rest[i + 1].startswith("-"):
                        return False, f"git tag flag {arg!r} requires a non-flag value"
                    i += 2
                    continue
                if arg in ("--contains", "--no-contains", "--merged", "--no-merged", "--points-at"):
                    saw_list = True
                    if i + 1 < len(rest) and not rest[i + 1].startswith("-"):
                        i += 2
                    else:
                        i += 1
                    continue
                i += 1
                continue
            return False, f"git tag argument {arg!r} is not allowed in read-only mode"
        return (True, None) if saw_list or not rest else (False, "git tag requires --list or read-only query flags")

    if sub == "remote":
        j = 0
        while j < len(rest) and rest[j] in ("-v", "--verbose"):
            j += 1
        if j >= len(rest):
            return True, None
        if rest[j] in ("show", "get-url"):
            return True, None
        return False, f"git remote subcommand {rest[j]!r} is not allowed in read-only mode"

    return True, None


def _is_valid_gh_repo(value: str) -> bool:
    if not value or not _GH_REPO_SLUG_RE.fullmatch(value):
        return False
    owner, repo = value.split("/", 1)
    if owner in (".", "..") or repo in (".", ".."):
        return False
    if owner.startswith("-") or repo.startswith("-"):
        return False
    return True


def _verify_gh_readonly(argv: list[str]) -> tuple[bool, str | None]:
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok in ("-R", "--repo"):
            if idx + 1 >= len(argv):
                return False, f"gh flag {tok!r} requires an owner/repo value"
            repo_val = argv[idx + 1]
            if not _is_valid_gh_repo(repo_val):
                return False, f"gh flag {tok!r} has invalid repository slug {repo_val!r}"
            idx += 2
            continue
        if tok.startswith("--repo="):
            repo_val = tok.split("=", 1)[1]
            if not _is_valid_gh_repo(repo_val):
                return False, f"gh flag '--repo' has invalid repository slug {repo_val!r}"
            idx += 1
            continue
        if tok.startswith("-"):
            return False, f"gh global flag {tok!r} is not allowed in read-only mode"
        break
    pair = (argv[idx], argv[idx + 1]) if idx + 1 < len(argv) else None
    if pair is None or pair not in _GH_READONLY_PAIRS:
        if idx < len(argv):
            pair_preview = " ".join(argv[idx : idx + 2])
            return False, f"gh subcommand {pair_preview!r} is not in read-only allowlist"
        return False, "gh missing read-only subcommand"

    value_flags = _GH_PAIR_SHORT_VALUE_FLAGS.get(pair, frozenset())
    has_short_web = pair in _GH_PAIRS_WITH_SHORT_WEB
    rest = argv[idx + 2 :]
    j = 0
    while j < len(rest):
        arg = rest[j]
        if arg == "--":
            return False, "gh '--' argument terminator is not allowed in read-only mode"
        if arg == "--web" or arg.startswith("--web="):
            return False, f"gh flag {arg!r} is not allowed in read-only mode (launches external browser)"
        if arg == "--repo":
            if j + 1 >= len(rest):
                return False, "gh flag '--repo' requires an owner/repo value"
            repo_val = rest[j + 1]
            if not _is_valid_gh_repo(repo_val):
                return False, f"gh flag '--repo' has invalid repository slug {repo_val!r}"
            j += 2
            continue
        if arg.startswith("--repo="):
            repo_val = arg.split("=", 1)[1]
            if not _is_valid_gh_repo(repo_val):
                return False, f"gh flag '--repo' has invalid repository slug {repo_val!r}"
            j += 1
            continue
        if arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
            for pos in range(1, len(arg)):
                ch = arg[pos]
                if ch == "R":
                    attached = arg[pos + 1 :]
                    if attached:
                        repo_val = attached
                    else:
                        if j + 1 >= len(rest):
                            return False, "gh flag '-R' requires an owner/repo value"
                        repo_val = rest[j + 1]
                        j += 1
                    if not _is_valid_gh_repo(repo_val):
                        return False, f"gh flag '-R' has invalid repository slug {repo_val!r}"
                    break
                if ch in value_flags:
                    # Remaining chars in this token are the attached flag value; do not skip
                    # rest[j + 1] so value-taking long flags (e.g. `--search -S --web`) cannot
                    # desynchronize scanning and hide a restricted flag in the next token.
                    break
                if ch == "w" and has_short_web:
                    return False, f"gh flag {arg!r} is not allowed in read-only mode (launches external browser)"
        j += 1
    return True, None


def verify_readonly_shell_command(command: str) -> tuple[bool, str | None]:
    """Verify whether a single-line shell command is strictly read-only for mutex exemption.

    Returns (is_verified_readonly, reason_if_not).
    """
    cmd = (command or "").strip()
    if not cmd:
        return False, "empty command"
    for tok in _UNSAFE_SHELL_TOKENS:
        if tok in cmd:
            return (
                False,
                f"contains shell operator or multiline token {tok!r} "
                "(read_only allowlist only accepts a single command without pipes, redirects, or chaining)",
            )
    try:
        argv = shlex.split(cmd)
    except ValueError as exc:
        return False, f"failed to parse command: {exc}"
    if not argv:
        return False, "empty argv"

    raw_prog = argv[0]

    # Inline env var assignments (e.g. XDG_CACHE_HOME=/tmp ...) are rejected with an actionable hint.
    if _ENV_ASSIGN_RE.match(raw_prog):
        env_name = raw_prog.partition("=")[0]
        return (
            False,
            f"inline environment assignment {env_name}=<redacted> is not allowed in read-only mode "
            "(sandboxed tasks already get writable UV_CACHE_DIR/XDG_CACHE_HOME automatically; "
            "omit inline VAR=... prefixes for read-only commands)",
        )

    # Trusted installed wait_pr_ci.sh helper (absolute realpath match only).
    if Path(raw_prog).name == "wait_pr_ci.sh":
        if _is_trusted_wait_pr_ci_script(raw_prog):
            return True, None
        return False, f"untrusted wait_pr_ci.sh path {raw_prog!r}"

    # Trusted installed gcmcp CLI entrypoint (bare `gcmcp` or absolute/symlink canonical anchor match + strict read-only subcommands).
    if Path(raw_prog).name == "gcmcp":
        if not _is_trusted_gcmcp_binary(raw_prog):
            return False, f"untrusted gcmcp path {raw_prog!r}"
        return _verify_gcmcp_readonly(argv)

    # Disallow arbitrary path-based executables (e.g. ./ls, /tmp/git) in read-only allowlist.
    if "/" in raw_prog or "\\" in raw_prog:
        return False, f"path-qualified executable {raw_prog!r} is not allowed in read-only mode"

    prog = raw_prog

    if prog in _SIMPLE_READONLY_CMDS:
        return True, None

    if prog == "rg":
        for arg in argv[1:]:
            if arg == "--pre" or arg.startswith("--pre="):
                return False, "rg --pre is not allowed in read-only mode"
        return True, None

    if prog == "find":
        for arg in argv[1:]:
            if arg in _FIND_MUTATING_FLAGS:
                return False, f"find contains mutating flag {arg!r}"
        return True, None

    if prog == "git":
        return _verify_git_readonly(argv)

    if prog == "gh":
        return _verify_gh_readonly(argv)

    return False, f"command {prog!r} is not in the verified read-only allowlist"


def _append_bounded(buf: list[str], current_len: int, text: str, max_chars: int = MAX_SHELL_BUFFER_CHARS) -> int:
    buf.append(text)
    current_len += len(text)
    if current_len > max_chars * 2:
        joined = "".join(buf)
        trimmed = joined[-max_chars:]
        buf.clear()
        buf.append(trimmed)
        return len(trimmed)
    return current_len


class ShellStreamParser:
    def __init__(self) -> None:
        self._stdout: list[str] = []
        self._stderr: list[str] = []
        self._stdout_len = 0
        self._stderr_len = 0
        self._saw_ssh_controlmaster_bind_err = False
        self._saw_bash_heredoc_sandbox_err = False

    def feed_line(self, line: str, *, stream: Literal["stdout", "stderr"]) -> StreamUpdate:
        if stream == "stderr":
            low = line.lower()
            if "unix_listener: cannot bind" in low and "operation not permitted" in low:
                self._saw_ssh_controlmaster_bind_err = True
            if (
                "cannot create temp file for here-document" in low
                or "cannot create temp file for here document" in low
            ) and "operation not permitted" in low:
                self._saw_bash_heredoc_sandbox_err = True
            self._stderr_len = _append_bounded(self._stderr, self._stderr_len, line)
            return StreamUpdate(log_text=f"[stderr] {line}", is_progress=True)
        self._stdout_len = _append_bounded(self._stdout, self._stdout_len, line)
        return StreamUpdate(log_text=line, is_progress=True)

    def finalize(
        self,
        *,
        exit_code: int | None,
        aux_files: dict[str, Path],
        prefer_error: bool = False,
    ) -> ParsedRunResult:
        out = "".join(self._stdout).strip()
        err = "".join(self._stderr).strip()
        if out and err:
            combined = f"{out}\n[stderr]\n{err}"
        else:
            combined = out or err or "(no output)"

        hints: list[str] = []
        if exit_code not in (None, 0):
            if self._saw_ssh_controlmaster_bind_err:
                hints.append(_SSH_CONTROLMASTER_HINT)
            if self._saw_bash_heredoc_sandbox_err:
                hints.append(_BASH_HEREDOC_SANDBOX_HINT)
        hint_suffix = ("\n" + "\n".join(hints)) if hints else ""

        max_body = MAX_SHELL_SUMMARY_CHARS - len(hint_suffix)
        if len(combined) > max_body:
            prefix = "...[truncated; showing tail; see log_path for full output]\n"
            combined = prefix + combined[-(max_body - len(prefix)) :].lstrip()
        return ParsedRunResult(summary=combined + hint_suffix)


class ShellRunner:
    name: str = "shell"
    pool_type: PoolType = "shell"

    def __init__(self, *, allow_host_commands: bool = True) -> None:
        self.allow_host_commands = allow_host_commands
        self.shell_bin = "/bin/bash" if Path("/bin/bash").exists() else (shutil.which("bash") or "/bin/sh")

    def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
        if not self.allow_host_commands:
            raise PermissionError("Host shell commands are disabled on this Worker (GCMCP_ALLOW_HOST_COMMANDS=0)")
        if not task.prompt.strip():
            raise ValueError("Shell command cannot be empty")
        if policy.mutex_exempt:
            ok, reason = verify_readonly_shell_command(task.prompt)
            if not ok:
                raise PermissionError(f"Worker re-verification rejected read-only shell command: {reason}")

    def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
        avail = Path(self.shell_bin).is_file()
        return RunnerCapabilities(
            name=self.name,
            available=avail and self.allow_host_commands,
            binary=self.shell_bin,
            version="posix-bash",
            error=None if self.allow_host_commands else "disabled_by_config",
        )

    def sensitive_paths(self, env: Mapping[str, str]) -> tuple[Path, ...]:
        del env
        return ()

    def plan_preparation(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        env: Mapping[str, str],
    ) -> RunnerPreparationPlan:
        del task
        tmp_str = str(task_tmp_dir)
        overrides: dict[str, str] = {
            "TMPDIR": tmp_str,
            "TEMP": tmp_str,
            "TMP": tmp_str,
            "GOTMPDIR": tmp_str,
        }
        if policy.effective_write_policy == "readonly" or policy.mutex_exempt:
            overrides["GIT_OPTIONAL_LOCKS"] = "0"
        child_env = build_sanitized_child_env(env, overrides)
        return RunnerPreparationPlan(
            sandbox_write_spec=SandboxWriteSpec(),
            sensitive_paths=self.sensitive_paths(env),
            child_env=child_env,
        )

    def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
        del plan

    def build_command(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        plan: RunnerPreparationPlan,
    ) -> BuiltCommand:
        del task_tmp_dir, plan
        if policy.mutex_exempt:
            # Execute verified read-only commands directly as argv without /bin/bash -lc
            # to eliminate any shell parsing/expansion divergence (P0-R2-1).
            argv = shlex.split(task.prompt.strip())
            if argv:
                if argv[0].startswith("~"):
                    argv[0] = os.path.expanduser(argv[0])
                if Path(argv[0]).name == "gcmcp":
                    trusted_bin = _resolve_trusted_gcmcp_binary(argv[0])
                    if trusted_bin is None:
                        raise PermissionError(f"Refusing untrusted gcmcp executable: {argv[0]!r}")
                    argv[0] = str(trusted_bin)
            return BuiltCommand(
                argv=argv,
                env_overrides={},
                aux_files={},
                text_stream=True,
            )
        return BuiltCommand(
            argv=[self.shell_bin, "-lc", task.prompt],
            env_overrides={},
            aux_files={},
            text_stream=True,
        )

    def create_stream_parser(self) -> ShellStreamParser:
        return ShellStreamParser()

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
        return FailureClassification(failure_class="runtime_error")
