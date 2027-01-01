"""Regression & unit tests for P0 + P1 ops polish, CI script Seatbelt safety, and observability."""

from __future__ import annotations

import asyncio
from concurrent.futures import Future
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
from typing import Any

import pytest

from gcmcp import config, db, isolation, mcp_server, worker as worker_mod
from gcmcp.runners import RunnerRegistry
from gcmcp.runners.base import (
    BuiltCommand,
    FailureClassification,
    ParsedRunResult,
    ResolvedExecutionPolicy,
    RunnerCapabilities,
    RunnerPreparationPlan,
    SandboxWriteSpec,
    StreamUpdate,
    TaskSpec,
)
from gcmcp.runners.shell import (
    _BASH_HEREDOC_SANDBOX_HINT,
    _SIMPLE_READONLY_CMDS,
    _SSH_CONTROLMASTER_HINT,
    ShellRunner,
    ShellStreamParser,
    verify_readonly_shell_command,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
WAIT_PR_CI_SCRIPT = REPO_ROOT / "scripts" / "wait_pr_ci.sh"


# ---------------------------------------------------------------------------
# P0-1 & P0-2: scripts/wait_pr_ci.sh executable mode & Seatbelt readonly safety
# ---------------------------------------------------------------------------

def test_wait_pr_ci_script_executable_mode_and_git_index() -> None:
    assert WAIT_PR_CI_SCRIPT.is_file(), f"Missing {WAIT_PR_CI_SCRIPT}"
    st = WAIT_PR_CI_SCRIPT.stat()
    assert stat.S_ISREG(st.st_mode)
    assert (st.st_mode & 0o111) != 0, "scripts/wait_pr_ci.sh must have executable mode bits"
    assert os.access(WAIT_PR_CI_SCRIPT, os.X_OK), "scripts/wait_pr_ci.sh must be executable"

    git_bin = shutil.which("git")
    if git_bin and (REPO_ROOT / ".git").exists():
        proc = subprocess.run(
            [git_bin, "ls-files", "-s", "scripts/wait_pr_ci.sh"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0
        line = proc.stdout.strip()
        assert line.startswith("100755 "), f"Expected git index mode 100755, got: {line!r}"


def test_wait_pr_ci_has_no_heredoc_or_herestring() -> None:
    src = WAIT_PR_CI_SCRIPT.read_text(encoding="utf-8")
    # Strip full-line comments before checking for heredoc/here-string operators.
    code_lines = [ln for ln in src.splitlines() if not ln.lstrip().startswith("#")]
    code = "\n".join(code_lines)
    assert "<<<" not in code, "scripts/wait_pr_ci.sh must not use bash here-strings (<<<)"
    assert not re.search(r"<<-?\s*['\"]?[A-Za-z_]", code), (
        "scripts/wait_pr_ci.sh must not use bash heredocs (<<)"
    )
    syntax = subprocess.run(["/bin/bash", "-n", str(WAIT_PR_CI_SCRIPT)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, f"bash -n failed: {syntax.stderr}"


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS Seatbelt test")
def test_wait_pr_ci_under_real_macos_seatbelt_readonly(tmp_path: Path) -> None:
    if not Path("/usr/bin/sandbox-exec").is_file():
        pytest.skip("sandbox-exec unavailable")

    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    fake_bin = tmp_path / "fakebin"
    bus.mkdir()
    proj.mkdir()
    (proj / ".git").mkdir()
    fake_bin.mkdir()

    # Fake `gh` supporting Mode A (`run list`, `run view`, incl. workflow name with '|') and Mode B (`pr checks`).
    fake_gh = fake_bin / "gh"
    fake_gh.write_text(
        """#!/bin/sh
cmd="$1"
sub="$2"
if [ "$cmd" = "run" ] && [ "$sub" = "list" ]; then
  printf '%s\n' '[{"databaseId":999,"name":"build|linux","status":"completed","conclusion":"success","url":"https://example.invalid/run/999"}]'
  exit 0
fi
if [ "$cmd" = "run" ] && [ "$sub" = "view" ]; then
  printf '%s\n' '{"databaseId":999,"name":"build|linux","status":"completed","conclusion":"success","url":"https://example.invalid/run/999","jobs":[{"name":"unit|mac","status":"completed","conclusion":"success"}]}'
  exit 0
fi
if [ "$cmd" = "pr" ] && [ "$sub" = "checks" ]; then
  printf '%s\n' '[{"name":"pytest|mac","bucket":"pass","state":"SUCCESS","link":"https://example.invalid/check/1"}]'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 2
""",
        encoding="utf-8",
    )
    fake_gh.chmod(0o755)

    task_tmp, _identity = isolation.create_private_task_tmp(bus, "task_1700000000_a1b2c3d4")
    iso_cfg = isolation.IsolationConfig(
        default_policy="readonly",
        allowed_project_roots=(str(proj),),
    )
    protected = isolation.build_protected_paths(bus_dir=bus, runners=[], allowed_project_roots=(str(proj),))
    py_dir = str(Path(sys.executable).parent)
    env = {
        "PATH": f"{fake_bin}:{py_dir}:/usr/bin:/bin:/usr/local/bin",
        "HOME": str(tmp_path),
        "TMPDIR": str(task_tmp),
    }

    cases = [
        ["/bin/bash", str(WAIT_PR_CI_SCRIPT), "--workflow", "ci.yml", "--interval", "1", "--max-polls", "2"],
        ["/bin/bash", str(WAIT_PR_CI_SCRIPT), "--run", "999", "--interval", "1", "--max-polls", "2"],
        ["/bin/bash", str(WAIT_PR_CI_SCRIPT), "42", "--interval", "1", "--max-polls", "2"],
    ]
    # First verify direct /bin/bash execution (always runs even inside nested sandboxes) including '|' preservation.
    for argv in cases:
        direct = subprocess.run(argv, cwd=str(proj), env=env, capture_output=True, text=True, timeout=15, check=False)
        assert direct.returncode == 0, f"direct argv={argv} failed: rc={direct.returncode} stdout={direct.stdout!r} stderr={direct.stderr!r}"
        if "--run" in argv or "--workflow" in argv:
            assert "PASS: build|linux (success)" in direct.stdout, f"pipe in workflow name corrupted: {direct.stdout!r}"
        assert "cannot create temp file" not in direct.stderr
        assert "here-document" not in direct.stderr

    # Then verify under real macOS Seatbelt readonly profile.
    for argv in cases:
        wrapped, _sbpl = isolation.wrap_command_with_isolation(
            argv,
            policy="readonly",
            project_root=proj,
            task_tmp_dir=task_tmp,
            bus_dir=bus,
            config=iso_cfg,
            protected=protected,
        )
        proc = subprocess.run(wrapped, cwd=str(proj), env=env, capture_output=True, text=True, timeout=15, check=False)
        if proc.returncode != 0 and "sandbox-exec: sandbox_apply: Operation not permitted" in proc.stderr:
            pytest.skip("Nested sandbox-exec is not permitted in this test environment")
        assert proc.returncode == 0, f"argv={argv} failed: rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}"
        if "--run" in argv or "--workflow" in argv:
            assert "PASS: build|linux (success)" in proc.stdout
        assert "cannot create temp file" not in proc.stderr
        assert "here-document" not in proc.stderr


# ---------------------------------------------------------------------------
# P1-4: Trusted gcmcp read-only allowlist (positive + adversarial)
# ---------------------------------------------------------------------------

def test_gcmcp_readonly_allowlist_positive_and_adversarial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "gcmcp" not in _SIMPLE_READONLY_CMDS

    bus = tmp_path / "bus"
    runtime_root = tmp_path / "runtime"
    trusted_bus_bin = bus / "bin" / "gcmcp"
    trusted_venv_bin = runtime_root / ".venv" / "bin" / "gcmcp"
    untrusted_bin = tmp_path / "evil" / "gcmcp"
    nonexec_bin = bus / "bin" / "gcmcp_noexec"

    for p in (trusted_bus_bin, trusted_venv_bin, untrusted_bin, nonexec_bin):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    trusted_bus_bin.chmod(0o755)
    trusted_venv_bin.chmod(0o755)
    untrusted_bin.chmod(0o755)
    nonexec_bin.chmod(0o644)

    # External symlink pointing to untrusted binary must be rejected;
    # symlink pointing to a verified trusted anchor (e.g. ~/.local/bin/gcmcp -> ~/.gcmcp/bin/gcmcp) is allowed.
    ext_link_untrusted = tmp_path / "ext1" / "gcmcp"
    ext_link_untrusted.parent.mkdir(parents=True, exist_ok=True)
    ext_link_untrusted.symlink_to(untrusted_bin)
    ext_link_to_trusted = tmp_path / "ext2" / "gcmcp"
    ext_link_to_trusted.parent.mkdir(parents=True, exist_ok=True)
    ext_link_to_trusted.symlink_to(trusted_bus_bin)

    monkeypatch.setattr(config, "get_bus_dir", lambda _b=None: bus)
    monkeypatch.setattr(config, "get_runtime_root", lambda: runtime_root)
    monkeypatch.setattr(shutil, "which", lambda name, *_a, **_kw: str(ext_link_to_trusted) if name == "gcmcp" else None)

    # Positive cases (including bare `gcmcp` resolved via PATH and symlink to trusted anchor)
    for cmd in (
        "gcmcp status",
        "gcmcp status --limit 10",
        "gcmcp doctor --json",
        f"{ext_link_to_trusted} status",
        f"{ext_link_to_trusted} doctor --json",
        f"{trusted_bus_bin} status",
        f"{trusted_bus_bin} status --limit 10",
        f"{trusted_bus_bin} status --limit=5 --status running --runner codex",
        f"{trusted_bus_bin} status --limit 20 --status pending --runner agy",
        f"{trusted_bus_bin} status --status=done --runner=shell",
        f"{trusted_bus_bin} doctor",
        f"{trusted_bus_bin} doctor --json",
        f"{trusted_venv_bin} status",
        f"{trusted_venv_bin} doctor --json",
    ):
        ok, reason = verify_readonly_shell_command(cmd)
        assert ok is True, f"expected allow for {cmd!r}, got reason={reason!r}"
        assert reason is None

    # ShellRunner.build_command resolves canonical trusted entrypoint for mutex_exempt gcmcp
    sr = ShellRunner()
    ro_policy = ResolvedExecutionPolicy(
        mode="read_only",
        approval_mode="default",
        effective_write_policy="readonly",
        mutex_exempt=True,
        project_root=tmp_path,
        cwd=tmp_path,
    )
    for prompt_cmd in (f"{ext_link_to_trusted} status", "gcmcp status", f"{trusted_bus_bin} status"):
        task_spec = TaskSpec(
            task_id="task_1700000000_a1b2c3d4",
            runner="shell",
            prompt=prompt_cmd,
            cwd=str(tmp_path),
            project_root=str(tmp_path),
        )
        built = sr.build_command(task_spec, ro_policy, tmp_path, RunnerPreparationPlan())
        assert built.argv == [os.path.realpath(str(trusted_bus_bin)), "status"]

    # Adversarial / rejected cases (including Unicode digit ² & oversized limit)
    for bad in (
        "./gcmcp status",
        f"{untrusted_bin} status",
        f"{ext_link_untrusted} status",
        f"{trusted_bus_bin}",
        f"{trusted_bus_bin} update",
        f"{trusted_bus_bin} restart",
        f"{trusted_bus_bin} uninstall",
        f"{trusted_bus_bin} clean",
        f"{trusted_bus_bin} logs",
        f"{trusted_bus_bin} worker",
        f"{trusted_bus_bin} mcp",
        f"{trusted_bus_bin} doctor --fix",
        f"{trusted_bus_bin} doctor --unknown",
        f"{trusted_bus_bin} status --limit 0",
        f"{trusted_bus_bin} status --limit 999",
        f"{trusted_bus_bin} status --limit=²",
        f"{trusted_bus_bin} status --limit ²",
        f"{trusted_bus_bin} status --limit=999999999999",
        f"{trusted_bus_bin} status --limit abc",
        f"{trusted_bus_bin} status --status bogus",
        f"{trusted_bus_bin} status --runner ../bad",
        f"{trusted_bus_bin} status -n 10",
        f"{trusted_bus_bin} status extra_arg",
        f"{trusted_bus_bin} status; id",
        f"{trusted_bus_bin} status | cat",
        f"{trusted_bus_bin} status > /tmp/out",
        f"GCMCP_BUS_DIR=/tmp {trusted_bus_bin} status",
    ):
        ok, reason = verify_readonly_shell_command(bad)
        assert ok is False, f"expected reject for {bad!r}"
        assert reason

    # Bare `gcmcp` pointing to untrusted binary or missing from PATH must be rejected
    monkeypatch.setattr(shutil, "which", lambda name, *_a, **_kw: str(untrusted_bin) if name == "gcmcp" else None)
    assert verify_readonly_shell_command("gcmcp status")[0] is False
    monkeypatch.setattr(shutil, "which", lambda *_a, **_kw: None)
    assert verify_readonly_shell_command("gcmcp doctor --json")[0] is False

    # Trusted anchor replaced with a symlink escaping its trusted dir must be rejected
    trusted_bus_bin.unlink()
    trusted_bus_bin.symlink_to(untrusted_bin)
    ok_esc, reason_esc = verify_readonly_shell_command(f"{trusted_bus_bin} status")
    assert ok_esc is False
    assert reason_esc
    with pytest.raises(PermissionError):
        sr.build_command(task_spec, ro_policy, tmp_path, RunnerPreparationPlan())

    # Non-executable trusted binary is rejected
    trusted_venv_bin.chmod(0o644)
    ok_ne, reason_ne = verify_readonly_shell_command(f"{trusted_venv_bin} status")
    assert ok_ne is False
    assert reason_ne

    # Directory-level symlink escapes (<bus_dir>/bin or <runtime_root>/.venv/bin pointing outside root) must be rejected
    evil_dir = tmp_path / "evil_dir"
    evil_dir.mkdir()
    evil_gcmcp = evil_dir / "gcmcp"
    evil_gcmcp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    evil_gcmcp.chmod(0o755)

    bus_esc = tmp_path / "bus_dir_esc"
    bus_esc.mkdir()
    (bus_esc / "bin").symlink_to(evil_dir)
    rt_esc = tmp_path / "rt_dir_esc"
    (rt_esc / ".venv").mkdir(parents=True)
    (rt_esc / ".venv" / "bin").symlink_to(evil_dir)

    monkeypatch.setattr(config, "get_bus_dir", lambda _b=None: bus_esc)
    monkeypatch.setattr(config, "get_runtime_root", lambda: rt_esc)
    ok_bus_dir_esc, _ = verify_readonly_shell_command(f"{bus_esc / 'bin' / 'gcmcp'} status")
    assert ok_bus_dir_esc is False
    ok_rt_dir_esc, _ = verify_readonly_shell_command(f"{rt_esc / '.venv' / 'bin' / 'gcmcp'} status")
    assert ok_rt_dir_esc is False


# ---------------------------------------------------------------------------
# P1-5: Bash 3.2 heredoc Seatbelt error diagnostic hint
# ---------------------------------------------------------------------------

def test_shell_stream_parser_bash_heredoc_sandbox_hint() -> None:
    p = ShellStreamParser()
    p.feed_line(
        "/bin/bash: line 1: cannot create temp file for here-document: Operation not permitted\n",
        stream="stderr",
    )
    res_fail = p.finalize(exit_code=1, aux_files={})
    assert _BASH_HEREDOC_SANDBOX_HINT in res_fail.summary
    assert "-c" in res_fail.summary

    # Zero exit must not attach hint
    res_ok = p.finalize(exit_code=0, aux_files={})
    assert _BASH_HEREDOC_SANDBOX_HINT not in res_ok.summary

    # Coexistence with SSH ControlMaster hint + bounded summary preservation
    p2 = ShellStreamParser()
    p2.feed_line("x" * 5000 + "\n", stream="stdout")
    p2.feed_line("unix_listener: cannot bind to path /Users/me/.ssh/cm: Operation not permitted\n", stream="stderr")
    p2.feed_line("/bin/bash: cannot create temp file for here-document: Operation not permitted\n", stream="stderr")
    res_both = p2.finalize(exit_code=1, aux_files={})
    assert _SSH_CONTROLMASTER_HINT in res_both.summary
    assert _BASH_HEREDOC_SANDBOX_HINT in res_both.summary

    bounded = worker_mod._format_bounded_summary("shell exited with code 1.\n", res_both.summary, max_chars=4000)
    assert len(bounded) <= 4000
    assert _BASH_HEREDOC_SANDBOX_HINT in bounded


# ---------------------------------------------------------------------------
# P1-6: Pool active counts, pool_capacity_exhausted, timeout_reason, quota soft warning
# ---------------------------------------------------------------------------

def test_capabilities_exposes_active_pool_worker_counts(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    bus.mkdir()
    wcfg = config.WorkerConfig(bus_dir=bus, max_agent_workers=3, max_shell_workers=4, max_file_workers=2)
    iso_cfg = isolation.IsolationConfig(
        default_policy="host",
        allow_host_policy=True,
        allowed_project_roots=(str(tmp_path),),
        host_allowed_roots=(str(tmp_path),),
    )
    worker = worker_mod.GCmcpWorker(wcfg, isolation_config=iso_cfg)

    f_a1: Future[None] = Future()
    f_a2: Future[None] = Future()
    f_s1: Future[None] = Future()
    f_f1: Future[None] = Future()
    with worker._lock:
        worker._active_agent_futures.update({f_a1, f_a2})
        worker._active_shell_futures.add(f_s1)
        worker._active_file_futures.add(f_f1)

    payload = worker._build_capabilities_payload()
    assert payload["active_agent_workers"] == 2
    assert payload["active_shell_workers"] == 1
    assert payload["active_file_workers"] == 1
    assert payload["active_tasks"] == 4
    assert payload["max_agent_workers"] == 3
    assert payload["max_shell_workers"] == 4
    assert payload["max_file_workers"] == 2


def test_pending_block_pool_capacity_exhausted_vs_locks_and_stale_caps(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    projs = []
    for i in range(4):
        p = tmp_path / f"proj{i}"
        p.mkdir()
        (p / ".git").mkdir()
        projs.append(p)

    # Saturate agent pool (default max_agent_workers=3) across 3 distinct projects
    running_ids = []
    for i in range(3):
        t, _ = db.enqueue_task(runner="codex", prompt=f"run {i}", cwd=str(projs[i]), mode="workspace", bus_dir=bus)
        claimed = db.claim_next_task(bus_dir=bus)
        assert claimed is not None and claimed["id"] == t["id"]
        running_ids.append(t["id"])

    # 4th task on independent proj3 -> pool_capacity_exhausted with snapshot timestamp
    t_pool, _ = db.enqueue_task(runner="codex", prompt="run 3", cwd=str(projs[3]), mode="workspace", bus_dir=bus)
    details = db.inspect_pending_task_block_details(t_pool["id"], bus_dir=bus)
    assert details["blocked_reason"] == "pool_capacity_exhausted"
    assert details["blocking_task_id"] is None
    assert isinstance(details["blocked_snapshot_at"], str) and details["blocked_snapshot_at"]

    resp_pool = mcp_server._format_task_response(t_pool, bus_dir=bus)
    assert resp_pool["blocked_reason"] == "pool_capacity_exhausted"
    assert resp_pool["blocking_task_id"] is None
    assert isinstance(resp_pool["blocked_snapshot_at"], str) and resp_pool["blocked_snapshot_at"]

    # 5th task on proj0 (same project as running_ids[0]) -> project_write_lock takes precedence
    t_lock, _ = db.enqueue_task(runner="codex", prompt="same proj", cwd=str(projs[0]), mode="workspace", bus_dir=bus)
    details_lock = db.inspect_pending_task_block_details(t_lock["id"], bus_dir=bus)
    assert details_lock["blocked_reason"] == "project_write_lock"
    assert details_lock["blocking_task_id"] == running_ids[0]

    # Finish all 3 running tasks, cancel t_lock
    for rid in running_ids:
        db.complete_task(task_id=rid, status="done", exit_code=0, summary="ok", bus_dir=bus)
    db.cancel_task(t_lock["id"], bus_dir=bus)

    # Stale capabilities.json (> 60s old) must NOT falsely report pool_capacity_exhausted
    # (neither via active_*_workers nor via stale max_*_workers=1 when 1 task is running).
    stale_ts = (datetime.now(timezone.utc) - timedelta(seconds=180)).isoformat(timespec="milliseconds")
    db.write_capabilities(
        {
            "heartbeat_at": stale_ts,
            "max_agent_workers": 1,
            "active_agent_workers": 1,
        },
        bus_dir=bus,
    )
    t_one, _ = db.enqueue_task(runner="codex", prompt="one running", cwd=str(projs[0]), mode="workspace", bus_dir=bus)
    c_one = db.claim_next_task(bus_dir=bus)
    assert c_one is not None
    t_check, _ = db.enqueue_task(runner="codex", prompt="check stale", cwd=str(projs[1]), mode="workspace", bus_dir=bus)
    details_stale = db.inspect_pending_task_block_details(t_check["id"], bus_dir=bus)
    assert details_stale["blocked_reason"] is None
    db.complete_task(task_id=c_one["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
    db.cancel_task(t_check["id"], bus_dir=bus)

    # Fresh capabilities.json reporting saturated pool DOES report pool_capacity_exhausted with heartbeat_at
    fresh_ts = db.utc_now_iso()
    db.write_capabilities(
        {
            "heartbeat_at": fresh_ts,
            "max_agent_workers": 3,
            "active_agent_workers": 3,
        },
        bus_dir=bus,
    )
    t_fresh, _ = db.enqueue_task(runner="codex", prompt="fresh caps", cwd=str(projs[2]), mode="workspace", bus_dir=bus)
    details_fresh = db.inspect_pending_task_block_details(t_fresh["id"], bus_dir=bus)
    assert details_fresh["blocked_reason"] == "pool_capacity_exhausted"
    assert details_fresh["blocked_snapshot_at"] == fresh_ts

    # File pool default capacity matches WorkerConfig.max_file_workers (4, not 2)
    file_bus = tmp_path / "file_bus"
    db.init_db(file_bus)
    for i in range(4):
        fp = projs[i] / "a.txt"
        fp.write_text("hi\n", encoding="utf-8")
        ft, _ = db.enqueue_file_task(
            op="read",
            target_path=str(fp),
            request_payload={"path": str(fp)},
            timeout_seconds=30,
            bus_dir=file_bus,
        )
        assert db.mark_file_task_ready(
            ft["id"],
            canonical_root=str(projs[i]),
            mutex_key=db.resolve_mutex_key(projs[i]),
            bus_dir=file_bus,
        )
        if i < 3:
            claimed_f = db.claim_next_task(allowed_runners=["file"], bus_dir=file_bus)
            assert claimed_f is not None
        else:
            # With 3 running file tasks and default limit 4, 4th file task is NOT pool_capacity_exhausted
            det_f3 = db.inspect_pending_task_block_details(ft["id"], bus_dir=file_bus)
            assert det_f3["blocked_reason"] is None
            claimed_f4 = db.claim_next_task(allowed_runners=["file"], bus_dir=file_bus)
            assert claimed_f4 is not None
    proj4 = tmp_path / "proj4"
    proj4.mkdir()
    (proj4 / ".git").mkdir()
    fp4 = proj4 / "a.txt"
    fp4.write_text("hi\n", encoding="utf-8")
    ft5, _ = db.enqueue_file_task(
        op="read",
        target_path=str(fp4),
        request_payload={"path": str(fp4)},
        timeout_seconds=30,
        bus_dir=file_bus,
    )
    assert db.mark_file_task_ready(
        ft5["id"],
        canonical_root=str(proj4),
        mutex_key=db.resolve_mutex_key(proj4),
        bus_dir=file_bus,
    )
    det_f4 = db.inspect_pending_task_block_details(ft5["id"], bus_dir=file_bus)
    assert det_f4["blocked_reason"] == "pool_capacity_exhausted"


class _DummyTimeoutParser:
    def __init__(self, *, emit_root_idle: bool = False) -> None:
        self._emit_root_idle = emit_root_idle
        self._lines: list[str] = []

    def feed_line(self, line: str, *, stream: str = "stdout") -> StreamUpdate:
        self._lines.append(line)
        if self._emit_root_idle and "ROOT_IDLE" in line:
            return StreamUpdate(log_text=line, root_idle_detected=True, live_activity="root idle")
        return StreamUpdate(log_text=line, is_progress=True)

    def finalize(
        self,
        *,
        exit_code: int | None,
        aux_files: dict[str, Path] | None = None,
        prefer_error: bool = False,
    ) -> ParsedRunResult:
        del exit_code, aux_files, prefer_error
        return ParsedRunResult(
            summary="".join(self._lines).strip() or "(no output)",
            terminal_state="completed",
            protocol_valid=True,
        )


class _DummyAgentRunner:
    def __init__(self, *, script: str, emit_root_idle: bool = False, runner_timeout: bool = False) -> None:
        self.name = "dummy_agent"
        self.pool_type = "agent"
        self._script = script
        self._emit_root_idle = emit_root_idle
        self._runner_timeout = runner_timeout

    def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
        del timeout
        return RunnerCapabilities(name=self.name, available=True)

    def sensitive_paths(self, env: Any) -> tuple[Path, ...]:
        del env
        return ()

    def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
        del task, policy

    def plan_preparation(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        env: dict[str, str],
    ) -> RunnerPreparationPlan:
        del task, policy, task_tmp_dir
        return RunnerPreparationPlan(child_env=dict(env), sandbox_write_spec=SandboxWriteSpec())

    def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
        del plan

    def build_command(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        plan: RunnerPreparationPlan,
    ) -> BuiltCommand:
        del task, policy, task_tmp_dir, plan
        return BuiltCommand(argv=[sys.executable, "-c", self._script])

    def create_stream_parser(self) -> _DummyTimeoutParser:
        return _DummyTimeoutParser(emit_root_idle=self._emit_root_idle)

    def classify_failure(
        self,
        *,
        exit_code: int | None,
        parsed: ParsedRunResult,
        stderr_tail: str,
    ) -> FailureClassification:
        del parsed, stderr_tail
        if self._runner_timeout and exit_code != 0:
            return FailureClassification(failure_class="timeout")
        return FailureClassification(failure_class="ok" if exit_code == 0 else "runtime_error")


def test_timeout_reason_all_four_causes_and_legacy_db_migration(tmp_path: Path) -> None:
    # 1. Legacy DB migration adds `timeout_reason` column
    legacy_bus = tmp_path / "legacy_bus"
    db.init_db(legacy_bus)
    with db._db_conn(legacy_bus) as c:
        c.execute("ALTER TABLE tasks DROP COLUMN timeout_reason;")
        c.commit()
        cols_before = {str(r["name"]) for r in c.execute("PRAGMA table_info(tasks);").fetchall()}
    assert "timeout_reason" not in cols_before
    db.init_db(legacy_bus)
    with db._db_conn(legacy_bus) as c:
        cols = {str(r["name"]) for r in c.execute("PRAGMA table_info(tasks);").fetchall()}
    assert "timeout_reason" in cols

    # 2. All 4 timeout reasons via GCmcpWorker.execute_task
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()

    def _run_case(
        case_name: str,
        runner: _DummyAgentRunner,
        *,
        task_timeout: int,
        idle_timeout: int,
        root_idle_timeout: int,
    ) -> dict[str, Any]:
        bus = tmp_path / f"bus_{case_name}"
        db.init_db(bus)
        reg = RunnerRegistry()
        reg.register(runner)
        wcfg = config.WorkerConfig(bus_dir=bus, enable_notifications=False)
        iso_cfg = isolation.IsolationConfig(
            default_policy="host",
            allow_host_policy=True,
            allowed_project_roots=(str(proj),),
            host_allowed_roots=(str(proj),),
        )
        w = worker_mod.GCmcpWorker(
            wcfg,
            isolation_config=iso_cfg,
            registry=reg,
            task_timeout=task_timeout,
            idle_timeout=idle_timeout,
            root_idle_timeout=root_idle_timeout,
            startup_retry_max=0,
            shutdown_grace_seconds=0.3,
        )
        t, _ = db.enqueue_task(
            runner=runner.name,
            prompt=case_name,
            cwd=str(proj),
            mode="full",
            write_policy="host",
            timeout_seconds=task_timeout,
            bus_dir=bus,
        )
        claimed = db.claim_next_task(bus_dir=bus)
        assert claimed is not None and claimed["id"] == t["id"]
        w.execute_task(claimed)
        final = db.get_task(t["id"], bus_dir=bus)
        assert final is not None
        resp = mcp_server._format_task_response(final, bus_dir=bus)
        assert final["failure_class"] == "timeout"
        assert resp["failure_class"] == "timeout"
        assert resp["timeout_reason"] == final["timeout_reason"]
        return final

    # execution_budget
    r_budget = _run_case(
        "budget",
        _DummyAgentRunner(script="import time, sys\nfor _ in range(20):\n print('tick', flush=True)\n time.sleep(0.2)\n"),
        task_timeout=1,
        idle_timeout=10,
        root_idle_timeout=10,
    )
    assert r_budget["timeout_reason"] == "execution_budget"

    # idle_timeout
    r_idle = _run_case(
        "idle",
        _DummyAgentRunner(script="import time\ntime.sleep(5)\n"),
        task_timeout=10,
        idle_timeout=1,
        root_idle_timeout=10,
    )
    assert r_idle["timeout_reason"] == "idle_timeout"

    # root_idle_timeout
    r_root = _run_case(
        "root_idle",
        _DummyAgentRunner(
            script="import time\nprint('ROOT_IDLE', flush=True)\ntime.sleep(5)\n",
            emit_root_idle=True,
        ),
        task_timeout=10,
        idle_timeout=10,
        root_idle_timeout=1,
    )
    assert r_root["timeout_reason"] == "root_idle_timeout"

    # runner_timeout
    r_runner = _run_case(
        "runner_timeout",
        _DummyAgentRunner(script="import sys\nprint('upstream timed out', flush=True)\nsys.exit(124)\n", runner_timeout=True),
        task_timeout=10,
        idle_timeout=10,
        root_idle_timeout=10,
    )
    assert r_runner["timeout_reason"] == "runner_timeout"


def test_cached_model_quota_warning_non_blocking_no_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    db.init_db(bus)
    monkeypatch.setenv("GCMCP_BUS_DIR", str(bus))

    db.write_capabilities(
        {
            "heartbeat_at": db.utc_now_iso(),
            "capabilities_refreshed_at": db.utc_now_iso(),
            "runners": {
                "agy": {
                    "name": "agy",
                    "available": True,
                    "usage": [
                        {
                            "group": "Claude and GPT models",
                            "metric": "Weekly Limit Remaining",
                            "remaining": "0%",
                            "reset_at": "2027-01-01T07:34:03Z",
                        },
                        {
                            "group": "Claude and GPT models",
                            "metric": "Five Hour Limit Remaining",
                            "remaining": "disabled",
                        },
                        {
                            "group": "Gemini Models",
                            "metric": "Weekly Limit Remaining",
                            "remaining": "100%",
                            "reset_at": "2027-01-01T07:34:03Z",
                        },
                    ],
                }
            },
        },
        bus_dir=bus,
    )

    # Strictly forbid any subprocess execution during enqueue_task
    def _forbid_subprocess(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"enqueue_task must NOT invoke subprocess synchronously: {args} {kwargs}")

    monkeypatch.setattr(subprocess, "run", _forbid_subprocess)
    monkeypatch.setattr(subprocess, "Popen", _forbid_subprocess)

    # Target model in 0% group -> enqueued with original model + non-blocking quota_warning
    resp_warn = asyncio.run(
        mcp_server.enqueue_task(
            prompt="hello",
            cwd=str(proj),
            runner="agy",
            mode="read_only",
            model="claude-sonnet-4-6",
        )
    )
    assert resp_warn["status"] == "pending"
    stored_warn = db.get_task(resp_warn["task_id"], bus_dir=bus)
    assert stored_warn is not None and stored_warn["model"] == "claude-sonnet-4-6"
    assert "quota_warning" in resp_warn
    assert resp_warn["quota_warning"]["remaining"] == "0%"
    assert resp_warn["quota_warning"]["group"] == "Claude and GPT models"
    assert resp_warn["quota_warning"]["model"] == "claude-sonnet-4-6"

    # Target model in 100% group -> no quota_warning
    resp_ok = asyncio.run(
        mcp_server.enqueue_task(
            prompt="hello gemini",
            cwd=str(proj),
            runner="agy",
            mode="read_only",
            model="gemini-4-neon",
        )
    )
    assert resp_ok["status"] == "pending"
    stored_ok = db.get_task(resp_ok["task_id"], bus_dir=bus)
    assert stored_ok is not None and stored_ok["model"] == "gemini-4-neon"
    assert "quota_warning" not in resp_ok

    # Specific model group at 0% must NOT cross-match a different model variant
    db.write_capabilities(
        {
            "heartbeat_at": db.utc_now_iso(),
            "capabilities_refreshed_at": db.utc_now_iso(),
            "runners": {
                "agy": {
                    "name": "agy",
                    "available": True,
                    "usage": [
                        {
                            "group": "Gemini 2.5 Pro",
                            "metric": "Weekly Limit Remaining",
                            "remaining": "0%",
                        },
                    ],
                }
            },
        },
        bus_dir=bus,
    )
    assert mcp_server.check_cached_model_quota_warning("agy", "gemini-2.5-flash", bus_dir=bus) is None
    exact_warn = mcp_server.check_cached_model_quota_warning("agy", "gemini-2.5-pro", bus_dir=bus)
    assert exact_warn is not None and exact_warn["group"] == "Gemini 2.5 Pro"
