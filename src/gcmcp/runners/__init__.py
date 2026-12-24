"""Runner plugin registry for GCmcp."""

from __future__ import annotations

from pathlib import Path

from gcmcp.runners.agy import AgyRunner
from gcmcp.runners.base import RunnerAdapter
from gcmcp.runners.codex import CodexRunner
from gcmcp.runners.shell import ShellRunner


class RunnerRegistry:
    """Central registry mapping runner names to RunnerAdapter implementations."""

    def __init__(self, runners: list[RunnerAdapter] | None = None) -> None:
        self._runners: dict[str, RunnerAdapter] = {}
        for r in runners or ():
            self.register(r)

    def register(self, runner: RunnerAdapter) -> None:
        self._runners[runner.name] = runner

    def get(self, name: str) -> RunnerAdapter | None:
        return self._runners.get(name)

    def names(self, *, pool_type: str | None = None) -> list[str]:
        if pool_type is None:
            return list(self._runners.keys())
        return [r.name for r in self._runners.values() if r.pool_type == pool_type]

    def all(self) -> list[RunnerAdapter]:
        return list(self._runners.values())


def build_default_registry(
    *,
    allow_host_commands: bool = True,
    agy_bin: str | None = None,
    codex_bin: str | None = None,
    bus_dir: Path | None = None,
) -> RunnerRegistry:
    return RunnerRegistry(
        [
            ShellRunner(allow_host_commands=allow_host_commands),
            AgyRunner(agy_bin=agy_bin),
            CodexRunner(codex_bin=codex_bin, bus_dir=bus_dir),
        ]
    )
