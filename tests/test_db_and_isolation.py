"""Tests for DB pre-check, idempotency, session binding, crash recovery, pruning, and least-privilege isolation."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys

import pytest

from gcmcp import db, isolation
from gcmcp.runners.agy import AgyRunner
from gcmcp.runners.base import TaskSpec


def test_lock_free_precheck_and_allowed_runners_filter(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    db.init_db(bus)

    # Empty queue -> returns None immediately.
    assert db.claim_next_task(allowed_runners=["agy", "shell"], bus_dir=bus) is None

    t_shell, _ = db.enqueue_task(runner="shell", prompt="echo hi", cwd=str(proj), bus_dir=bus)
    # Only allowing agy -> must not claim shell task.
    assert db.claim_next_task(allowed_runners=["agy"], bus_dir=bus) is None

    claimed = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus)
    assert claimed is not None
    assert claimed["id"] == t_shell["id"]
    assert claimed["status"] == "running"


def test_cancel_task_on_empty_bus_does_not_crash(tmp_path: Path) -> None:
    """P1-3: cancel_task on an uninitialized bus returns not-found cleanly."""
    bus = tmp_path / "empty_bus"
    res = db.cancel_task("task_1700000000_00000000", bus_dir=bus)
    assert res["found"] is False
    assert res["cancelled"] is False


def test_client_request_id_idempotency(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()

    t1, d1 = db.enqueue_task(
        runner="shell",
        prompt="echo once",
        cwd=str(proj),
        client_request_id="req-unique-123",
        bus_dir=bus,
    )
    t2, d2 = db.enqueue_task(
        runner="shell",
        prompt="echo once",
        cwd=str(proj),
        client_request_id="req-unique-123",
        bus_dir=bus,
    )
    assert d1 is False
    assert d2 is True
    assert t1["id"] == t2["id"]


def test_session_id_fail_closed_and_persists_across_prune(tmp_path: Path) -> None:
    """P1-4: Unknown external session_id is rejected fail-closed; registered binding survives prune_tasks."""
    bus = tmp_path / "bus"
    proj_a = tmp_path / "proj_a"
    proj_b = tmp_path / "proj_b"
    proj_a.mkdir()
    proj_b.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(proj_a), check=True)
    subprocess.run(["git", "init", "-q"], cwd=str(proj_b), check=True)
    db.init_db(bus)

    # 1. Unknown external session_id MUST fail closed!
    with pytest.raises(ValueError, match="Unknown or unbound session_id"):
        db.enqueue_task(
            runner="agy",
            prompt="hijack external session",
            cwd=str(proj_a),
            session_id="external-unknown-sess",
            bus_dir=bus,
        )

    # 2. Registering a session_id (as Worker does when a runner emits session_id) binds runner + project_root.
    proj_a_root = db.resolve_project_root(str(proj_a))
    db.register_session_binding(
        runner="agy",
        session_id="sess-abc-1",
        project_root=proj_a_root,
        bus_dir=bus,
    )

    # Same runner + same project_root succeeds.
    t1, _ = db.enqueue_task(
        runner="agy",
        prompt="turn 2",
        cwd=str(proj_a),
        session_id="sess-abc-1",
        bus_dir=bus,
    )
    assert t1["session_id"] == "sess-abc-1"

    # Cross-project resume MUST fail closed!
    with pytest.raises(ValueError, match="Cross-project session resume refused"):
        db.enqueue_task(
            runner="agy",
            prompt="turn 3 hijacked",
            cwd=str(proj_b),
            session_id="sess-abc-1",
            bus_dir=bus,
        )

    # 3. Complete, age, and prune t1 -> session_bindings MUST persist so cross-project is STILL refused!
    claimed = db.claim_next_task(allowed_runners=["agy"], bus_dir=bus)
    assert claimed is not None
    db.complete_task(task_id=claimed["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
    with db._db_conn(bus) as conn:
        conn.execute("UPDATE tasks SET created_at = '2020-01-01T00:00:00.000+00:00' WHERE id = ?;", (claimed["id"],))
    pruned = db.prune_tasks(keep_days=14, keep_min=0, dry_run=False, bus_dir=bus)
    assert pruned["deleted_tasks"] == 1
    assert db.get_task(claimed["id"], bus_dir=bus) is None

    with pytest.raises(ValueError, match="Cross-project session resume refused"):
        db.enqueue_task(
            runner="agy",
            prompt="turn 4 after prune",
            cwd=str(proj_b),
            session_id="sess-abc-1",
            bus_dir=bus,
        )


def test_prune_tasks_dry_run_and_db_first_deletion(tmp_path: Path) -> None:
    """P2: prune_tasks dry_run does not mutate DB or logs; real prune deletes DB rows and logs."""
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    t1, _ = db.enqueue_task(runner="shell", prompt="echo hi", cwd=str(proj), bus_dir=bus)
    claimed = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus)
    assert claimed is not None
    fh, log_path = db.open_trusted_log_for_write(claimed["id"], bus_dir=bus)
    with fh:
        fh.write("hello\n")
    db.complete_task(task_id=claimed["id"], status="done", exit_code=0, summary="ok", bus_dir=bus)
    with db._db_conn(bus) as conn:
        conn.execute("UPDATE tasks SET created_at = '2020-01-01T00:00:00.000+00:00' WHERE id = ?;", (claimed["id"],))

    dry = db.prune_tasks(keep_days=14, keep_min=0, dry_run=True, bus_dir=bus)
    assert dry["deleted_tasks"] == 1
    assert dry["deleted_logs"] == 1
    assert db.get_task(claimed["id"], bus_dir=bus) is not None
    assert log_path.exists()

    real = db.prune_tasks(keep_days=14, keep_min=0, dry_run=False, bus_dir=bus)
    assert real["deleted_tasks"] == 1
    assert real["deleted_logs"] == 1
    assert db.get_task(claimed["id"], bus_dir=bus) is None
    assert not log_path.exists()


def test_default_prune_keep_days_is_7(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from gcmcp import config

    monkeypatch.delenv("GCMCP_PRUNE_KEEP_DAYS", raising=False)
    assert config.WorkerConfig(bus_dir=tmp_path).prune_keep_days == 7
    assert config.WorkerConfig.from_env(bus_dir=tmp_path).prune_keep_days == 7

    monkeypatch.setenv("GCMCP_PRUNE_KEEP_DAYS", "14")
    assert config.WorkerConfig.from_env(bus_dir=tmp_path).prune_keep_days == 14


def test_crash_recovery_marks_orphaned_running_tasks_failed(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()

    t1, _ = db.enqueue_task(runner="shell", prompt="sleep 10", cwd=str(proj), bus_dir=bus)
    claimed = db.claim_next_task(allowed_runners=["shell"], bus_dir=bus)
    assert claimed is not None and claimed["id"] == t1["id"]

    recovered = db.recover_orphaned_tasks(bus_dir=bus)
    assert len(recovered) == 1
    assert recovered[0]["id"] == t1["id"]

    after = db.get_task(t1["id"], bus_dir=bus)
    assert after is not None
    assert after["status"] == "failed"
    assert after["failure_class"] == "crash_recovery"


def test_policy_conflict_and_p0_2_hardening(tmp_path: Path) -> None:
    """P0-2: Test all fail-closed policy boundaries."""
    proj = tmp_path / "proj"
    proj.mkdir()
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allow_host_policy=False,
        allowed_project_roots=(str(tmp_path),),
    )
    # allow_auto_approval must default to False!
    assert iso_cfg.allow_auto_approval is False

    # 1. Conflict: mode="read_only" + write_policy="workspace" -> IsolationError.
    t_conflict = TaskSpec(
        task_id="task_1700000000_11111111",
        runner="agy",
        prompt="review",
        cwd=str(proj),
        project_root=str(proj),
        mode="read_only",
        write_policy="workspace",
    )
    with pytest.raises(isolation.IsolationError, match="Policy conflict"):
        isolation.resolve_execution_policy(t_conflict, iso_cfg)

    # 2. mode="read_only" + approval_mode="auto" -> rejected even if allow_auto_approval=True.
    iso_auto = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allow_host_policy=False,
        allow_auto_approval=True,
        allowed_project_roots=(str(tmp_path),),
    )
    t_ro_auto = TaskSpec(
        task_id="task_1700000000_11111112",
        runner="agy",
        prompt="review",
        cwd=str(proj),
        project_root=str(proj),
        mode="read_only",
        approval_mode="auto",
    )
    with pytest.raises(isolation.IsolationError, match="approval_mode='auto' is not allowed with mode='read_only'"):
        isolation.resolve_execution_policy(t_ro_auto, iso_auto)

    # 3. mode="full" + write_policy="workspace" without allow_host_policy -> rejected!
    t_full_ws = TaskSpec(
        task_id="task_1700000000_11111113",
        runner="agy",
        prompt="edit",
        cwd=str(proj),
        project_root=str(proj),
        mode="full",
        write_policy="workspace",
    )
    with pytest.raises(isolation.IsolationError, match="mode='full' requires"):
        isolation.resolve_execution_policy(t_full_ws, iso_cfg)

    # 4a. P0-3 convergence: mode="workspace" + write_policy="host" -> Policy conflict!
    iso_host_empty = isolation.IsolationConfig(
        default_policy="host",
        max_policy="host",
        allow_host_policy=True,
        allowed_project_roots=(str(tmp_path),),
        host_allowed_roots=(),
    )
    t_ws_host = TaskSpec(
        task_id="task_1700000000_11111114",
        runner="shell",
        prompt="echo hi",
        cwd=str(proj),
        project_root=str(proj),
        mode="workspace",
        write_policy="host",
    )
    with pytest.raises(isolation.IsolationError, match="Policy conflict"):
        isolation.resolve_execution_policy(t_ws_host, iso_host_empty)

    # 4b. mode="full" + write_policy="host" with empty host_allowed_roots -> rejected fail-closed!
    t_host = TaskSpec(
        task_id="task_1700000000_11111115",
        runner="shell",
        prompt="echo hi",
        cwd=str(proj),
        project_root=str(proj),
        mode="full",
        write_policy="host",
    )
    with pytest.raises(isolation.IsolationError, match="GCMCP_HOST_ALLOWED_ROOTS"):
        isolation.resolve_execution_policy(t_host, iso_host_empty)

    # 4c. P0-3 convergence: mode="workspace" + write_policy="readonly" + approval_mode="auto" -> Policy conflict!
    t_ws_ro_auto = TaskSpec(
        task_id="task_1700000000_11111116",
        runner="codex",
        prompt="review",
        cwd=str(proj),
        project_root=str(proj),
        mode="workspace",
        write_policy="readonly",
        approval_mode="auto",
    )
    with pytest.raises(isolation.IsolationError, match="Policy conflict"):
        isolation.resolve_execution_policy(t_ws_ro_auto, iso_auto)

    # 5. Valid read_only mode resolves to OS readonly.
    t_ro = TaskSpec(
        task_id="task_1700000000_22222222",
        runner="agy",
        prompt="review",
        cwd=str(proj),
        project_root=str(proj),
        mode="read_only",
        write_policy="",
    )
    resolved = isolation.resolve_execution_policy(t_ro, iso_cfg)
    assert resolved.effective_write_policy == "readonly"
    assert resolved.policy_domain == "restricted"

    # 6. Verified mutex-exempt shell task MUST enforce OS readonly and reject workspace conflict.
    t_shell_conflict = TaskSpec(
        task_id="task_1700000000_33333333",
        runner="shell",
        prompt="git status",
        cwd=str(proj),
        project_root=str(proj),
        mode="workspace",
        read_only=True,
        read_only_downgraded=False,
        write_policy="workspace",
    )
    with pytest.raises(isolation.IsolationError, match="Policy conflict"):
        isolation.resolve_execution_policy(t_shell_conflict, iso_cfg)

    # 7. validate_config rejects max_policy="host" without allow_host_policy.
    bad_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="host",
        allow_host_policy=False,
        allowed_project_roots=(str(tmp_path),),
    )
    with pytest.raises(isolation.IsolationError, match="max_policy='host' with allow_host_policy=False"):
        isolation.validate_config(bad_cfg)

    # 8a. P0-3 convergence: mode='full' + write_policy='workspace' -> Policy conflict!
    host_only = tmp_path / "host_only"
    host_only.mkdir()
    iso_host_scoped = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="host",
        allow_host_policy=True,
        allow_auto_approval=True,
        allowed_project_roots=(str(tmp_path),),
        host_allowed_roots=(str(host_only),),
    )
    t_full_bypass = TaskSpec(
        task_id="task_1700000000_33333334",
        runner="agy",
        prompt="edit",
        cwd=str(proj),
        project_root=str(proj),
        mode="full",
        approval_mode="auto",
        write_policy="workspace",
    )
    with pytest.raises(isolation.IsolationError, match="Policy conflict"):
        isolation.resolve_execution_policy(t_full_bypass, iso_host_scoped)

    # 8b. mode='full' + write_policy='host' on a project OUTSIDE host_allowed_roots MUST fail closed!
    t_full_outside = TaskSpec(
        task_id="task_1700000000_33333335",
        runner="agy",
        prompt="edit",
        cwd=str(proj),
        project_root=str(proj),
        mode="full",
        approval_mode="auto",
        write_policy="host",
    )
    with pytest.raises(isolation.IsolationError, match="GCMCP_HOST_ALLOWED_ROOTS"):
        isolation.resolve_execution_policy(t_full_outside, iso_host_scoped)


def test_p1_5_symlink_ancestor_rejected_for_runner_state_dir(tmp_path: Path) -> None:
    """P1-5: Symlink anywhere in ancestor chain of runner state dir must be rejected."""
    real_base = Path(os.path.realpath(str(tmp_path)))
    victim = real_base / "victim"
    victim.mkdir()
    link_parent = real_base / "fake_agy"
    link_parent.symlink_to(victim)

    with pytest.raises(isolation.IsolationError, match="symlink"):
        isolation.ensure_safe_runner_state_dir(link_parent / "conversations")

    # Even if the target itself doesn't exist yet, symlink ancestor must be rejected.
    with pytest.raises(isolation.IsolationError, match="symlink"):
        isolation.assert_no_symlink_components(link_parent / "conversation_summaries.db")

    # P2-R2-5: Parent traversal '..' must also be rejected.
    with pytest.raises(isolation.IsolationError, match="parent traversal"):
        isolation.assert_no_symlink_components(real_base / "a" / ".." / "b")


def _can_run_sandbox_exec() -> bool:
    if sys.platform != "darwin":
        return False
    proc = subprocess.run(
        ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def test_sbpl_profile_contains_minimal_agy_paths_and_excludes_settings(tmp_path: Path) -> None:
    root = Path(os.path.realpath(str(tmp_path)))
    proj_a = root / "proj_a"
    bus_dir = root / "bus"
    agy_state = root / "agy_state"
    for d in (proj_a, bus_dir, agy_state):
        d.mkdir(parents=True, exist_ok=True)
    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allow_host_policy=False,
        allowed_project_roots=(str(root),),
    )
    runner = AgyRunner(agy_state_root=agy_state)
    protected = isolation.build_protected_paths(
        bus_dir=bus_dir,
        runners=[runner],
        allowed_project_roots=iso_cfg.allowed_project_roots,
    )
    task = TaskSpec(
        task_id="task_1700000000_44444445",
        runner="agy",
        prompt="check",
        cwd=str(proj_a),
        project_root=str(proj_a),
        mode="read_only",
    )
    policy = isolation.resolve_execution_policy(task, iso_cfg, protected=protected)
    task_tmp, identity = isolation.create_private_task_tmp(bus_dir, task.task_id)
    try:
        plan = runner.plan_preparation(task, policy, task_tmp, dict(os.environ))
        sbpl = isolation.build_sbpl_profile(
            policy=policy.effective_write_policy,
            project_root=policy.project_root,
            task_tmp_dir=task_tmp,
            bus_dir=bus_dir,
            runner_write_spec=plan.sandbox_write_spec,
            protected=protected,
        )
        # Stage 3 denies bus_dir and agy_state root.
        deny_bus_pos = sbpl.index(f'(deny file-write* (subpath "{bus_dir}"))')
        deny_agy_pos = sbpl.index(f'(deny file-write* (subpath "{agy_state}"))')
        # Stage 4 allows minimal task-level subpaths/literals AFTER Stage 3.
        allow_conv_pos = sbpl.index(f'(allow file-write* (subpath "{agy_state / "conversations"}"))')
        allow_brain_pos = sbpl.index(f'(allow file-write* (subpath "{agy_state / "brain"}"))')
        allow_cache_pos = sbpl.index(f'(allow file-write* (subpath "{agy_state / "cache"}"))')
        allow_db_pos = sbpl.index(f'(allow file-write* (literal "{agy_state / "conversation_summaries.db"}"))')
        allow_tmp_pos = sbpl.index(f'(allow file-write* (subpath "{task_tmp}"))')
        for pos in (allow_conv_pos, allow_brain_pos, allow_cache_pos, allow_db_pos, allow_tmp_pos):
            assert pos > deny_bus_pos and pos > deny_agy_pos
        # Stage 5 unconditionally denies settings.json AFTER Stage 4.
        deny_settings_pos = sbpl.index(f'(deny file-write* (literal "{agy_state / "settings.json"}"))')
        assert deny_settings_pos > allow_tmp_pos
        # Global agy_state root MUST NOT be allowed, and project root MUST NOT be writable in readonly mode.
        assert f'(allow file-write* (subpath "{agy_state}"))' not in sbpl
        assert f'(allow file-write* (subpath "{proj_a}"))' not in sbpl
    finally:
        isolation.cleanup_private_task_tmp(bus_dir, task.task_id, identity)


@pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt enforcement test requires macOS")
def test_seatbelt_protects_runner_global_config_and_cross_project(tmp_path: Path) -> None:
    if not _can_run_sandbox_exec():
        pytest.skip("nested sandbox-exec is not permitted inside an outer macOS Seatbelt sandbox")
    root = Path(os.path.realpath(str(tmp_path)))
    proj_a = root / "proj_a"
    proj_b = root / "proj_b"
    bus_dir = root / "bus"
    agy_state = root / "agy_state"
    for d in (proj_a, proj_b, bus_dir, agy_state):
        d.mkdir(parents=True, exist_ok=True)
    settings_file = agy_state / "settings.json"
    settings_file.write_text('{"protected": true}\n', encoding="utf-8")

    iso_cfg = isolation.IsolationConfig(
        default_policy="workspace",
        max_policy="workspace",
        allow_host_policy=False,
        allowed_project_roots=(str(root),),
    )
    runner = AgyRunner(agy_state_root=agy_state)
    protected = isolation.build_protected_paths(
        bus_dir=bus_dir,
        runners=[runner],
        allowed_project_roots=iso_cfg.allowed_project_roots,
    )
    task = TaskSpec(
        task_id="task_1700000000_44444444",
        runner="agy",
        prompt="check",
        cwd=str(proj_a),
        project_root=str(proj_a),
        mode="read_only",
    )
    policy = isolation.resolve_execution_policy(task, iso_cfg, protected=protected)
    assert policy.effective_write_policy == "readonly"

    task_tmp, identity = isolation.create_private_task_tmp(bus_dir, task.task_id)
    try:
        plan = runner.plan_preparation(task, policy, task_tmp, dict(os.environ))
        runner.prepare_runtime_state(plan)

        def _run(script: str) -> int:
            cmd, _ = isolation.wrap_command_with_isolation(
                ["/bin/bash", "-lc", script],
                policy=policy.effective_write_policy,
                project_root=policy.project_root,
                task_tmp_dir=task_tmp,
                bus_dir=bus_dir,
                config=iso_cfg,
                runner_write_spec=plan.sandbox_write_spec,
                protected=protected,
            )
            return subprocess.run(cmd, cwd=str(proj_a), capture_output=True, text=True, timeout=10).returncode

        # Project code is read-only under mode="read_only".
        assert _run(f'echo nope > "{proj_a}/x.txt"') != 0
        # Cross-project is denied.
        assert _run(f'echo nope > "{proj_b}/x.txt"') != 0
        # Global settings.json is DENIED.
        assert _run(f'echo pwn > "{settings_file}"') != 0
        # Minimal conversations/ state dir IS writable so session_id persists.
        assert _run(f'echo ok > "{agy_state}/conversations/c1.json"') == 0
        # conversation_summaries.db literal IS writable so Hub Summaries doesn't stall 35s.
        assert _run(f'echo ok > "{agy_state}/conversation_summaries.db"') == 0
    finally:
        isolation.cleanup_private_task_tmp(bus_dir, task.task_id, identity)


def test_trusted_log_slice_pagination_and_byte_cap(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    tid = "task_1700000000_55555555"
    fh, _ = db.open_trusted_log_for_write(tid, bus_dir=bus)
    with fh:
        for i in range(1, 21):
            fh.write(f"line-{i}\n")

    page1 = db.read_trusted_log_slice(tid, start_line=1, limit_lines=5, bus_dir=bus)
    assert page1["start_line"] == 1
    assert page1["end_line"] == 5
    assert page1["total_lines"] == 20
    assert page1["has_more"] is True
    assert "line-1\n" in page1["content"] and "line-5\n" in page1["content"]

    page_end = db.read_trusted_log_slice(tid, start_line=18, limit_lines=10, bus_dir=bus)
    assert page_end["end_line"] == 20
    assert page_end["has_more"] is False

    # P2: 64KB byte cap protects against single huge lines / giant slices.
    tid_big = "task_1700000000_55555556"
    fh2, _ = db.open_trusted_log_for_write(tid_big, bus_dir=bus)
    with fh2:
        for _ in range(10):
            fh2.write("x" * 20_000 + "\n")
    big_page = db.read_trusted_log_slice(tid_big, start_line=1, limit_lines=10, bus_dir=bus)
    assert big_page["has_more"] is True
    assert len(big_page["content"].encode("utf-8")) <= db.MAX_LOG_SLICE_BYTES + 200
