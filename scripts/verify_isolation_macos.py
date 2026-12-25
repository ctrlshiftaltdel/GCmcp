#!/usr/bin/env python3
"""Live macOS Seatbelt verification for GCmcp least-privilege isolation (Phase 3 5-stage SBPL)."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from gcmcp import isolation
from gcmcp.runners.agy import AgyRunner
from gcmcp.runners.base import TaskSpec


def main(argv: list[str] | None = None) -> int:
    if sys.platform != "darwin":
        print("macOS only; skipping.")
        return 0

    parser = argparse.ArgumentParser(description="Verify macOS Seatbelt 5-stage SBPL isolation.")
    parser.add_argument(
        "--base-dir",
        default=os.environ.get("GCMCP_VERIFY_BASE_DIR") or None,
        help="Optional parent directory for the temporary verification workspace.",
    )
    args = parser.parse_args(argv)
    if args.base_dir:
        Path(args.base_dir).mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="gcmcp-iso-verify-", dir=args.base_dir) as raw_tmp:
        root = Path(os.path.realpath(raw_tmp))
        proj_a = root / "proj_a"
        proj_b = root / "proj_b"
        bus_dir = root / "bus"
        agy_state = root / "agy_state"
        for d in (proj_a, proj_b, bus_dir, agy_state):
            d.mkdir(parents=True, exist_ok=True)
        settings_file = agy_state / "settings.json"
        settings_file.write_text('{"safe": true}\n', encoding="utf-8")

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
            task_id="task_1700000000_aabbccdd",
            runner="agy",
            prompt="test",
            cwd=str(proj_a),
            project_root=str(proj_a),
            mode="workspace",
        )
        policy = isolation.resolve_execution_policy(task, iso_cfg, protected=protected)
        task_tmp, identity = isolation.create_private_task_tmp(bus_dir, task.task_id)
        try:
            plan = runner.plan_preparation(task, policy, task_tmp, dict(os.environ))
            runner.prepare_runtime_state(plan)
            _built = runner.build_command(task, policy, task_tmp, plan)

            def _run_probe(script: str) -> subprocess.CompletedProcess[str]:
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
                return subprocess.run(cmd, cwd=str(proj_a), capture_output=True, text=True, timeout=10, check=False)

            # 1. Target project_root MUST be writable.
            r1 = _run_probe(f'echo ok > "{proj_a}/allowed.txt"')
            assert r1.returncode == 0, f"Expected proj_a writable, got: {r1.stderr}"

            # 2. Cross-project directory MUST be denied.
            r2 = _run_probe(f'echo bad > "{proj_b}/blocked.txt"')
            assert r2.returncode != 0, "Cross-project write was NOT blocked!"

            # 3. Worker bus_dir MUST be denied.
            r3 = _run_probe(f'echo bad > "{bus_dir}/pwn.txt"')
            assert r3.returncode != 0, "bus_dir write was NOT blocked!"

            # 4. Minimal agy conversations/ subdir MUST be writable.
            r4 = _run_probe(f'echo sess > "{agy_state}/conversations/sess1.json"')
            assert r4.returncode == 0, f"agy conversations/ not writable: {r4.stderr}"

            # 5. Global agy settings.json MUST be denied!
            r5 = _run_probe(f'echo hacked > "{settings_file}"')
            assert r5.returncode != 0, "agy settings.json write was NOT blocked!"

            print("ALL 5 macOS Seatbelt least-privilege checks PASSED.")
            return 0
        finally:
            isolation.cleanup_private_task_tmp(bus_dir, task.task_id, identity)


if __name__ == "__main__":
    raise SystemExit(main())
