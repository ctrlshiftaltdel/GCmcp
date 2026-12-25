"""GCmcp: General-purpose local MCP task bus and multi-agent host runner."""

from importlib import metadata as _metadata

try:
    __version__ = _metadata.version("gcmcp")
except _metadata.PackageNotFoundError:
    __version__ = "1.0.0"
