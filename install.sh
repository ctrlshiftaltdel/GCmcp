#!/usr/bin/env bash
set -euo pipefail

if [[ "${GCMCP_WORKER_CHILD:-}" == "1" ]]; then
  echo "Error: refusing ./install.sh inside a GCmcp Worker child process (GCMCP_WORKER_CHILD=1)." >&2
  echo "Run ./install.sh from an external terminal after disconnecting resident MCP clients." >&2
  exit 2
fi

REPO_SLUG="${GCMCP_RELEASE_REPO:-ctrlshiftaltdel/GCmcp}"
ONLINE_HINT="curl -fsSL https://github.com/${REPO_SLUG}/releases/latest/download/install-online.sh | bash"

SCRIPT_SOURCE="${BASH_SOURCE[0]:-}"
if [[ -z "$SCRIPT_SOURCE" || ! -f "$SCRIPT_SOURCE" ]]; then
  echo "Error: install.sh must be executed from a local git clone of GCmcp, not piped via curl | bash." >&2
  echo "For online pure-runtime installation, run:" >&2
  echo "  $ONLINE_HINT" >&2
  exit 1
fi

PROJECT_ROOT="$(cd "$(dirname "$SCRIPT_SOURCE")" && pwd)"
if [[ ! -f "$PROJECT_ROOT/pyproject.toml" || ! -d "$PROJECT_ROOT/src/gcmcp" || ! -f "$PROJECT_ROOT/scripts/maintenance_gate.py" ]]; then
  echo "Error: $PROJECT_ROOT is not a complete local GCmcp source repository." >&2
  echo "For online pure-runtime installation without cloning the repository, run:" >&2
  echo "  $ONLINE_HINT" >&2
  exit 1
fi

BUS_DIR="${GCMCP_BUS_DIR:-$HOME/.gcmcp}"

if ! command -v uv >/dev/null 2>&1; then
  echo "Error: uv is required. Install uv first (https://docs.astral.sh/uv/)." >&2
  exit 1
fi

# Resolve a base Python OUTSIDE <install_root> so maintenance_gate.py never loads .venv.
BASE_PYTHON=""
if [[ -f "$PROJECT_ROOT/.venv/pyvenv.cfg" ]]; then
  PY_HOME="$(awk -F= '/^[[:space:]]*home[[:space:]]*=/{gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit}' "$PROJECT_ROOT/.venv/pyvenv.cfg" || true)"
  if [[ -n "$PY_HOME" && -x "$PY_HOME/python3" ]]; then
    BASE_PYTHON="$PY_HOME/python3"
  fi
fi
if [[ -z "$BASE_PYTHON" ]]; then
  UV_PY="$(uv python find '>=3.11' 2>/dev/null || true)"
  if [[ -n "$UV_PY" && -x "$UV_PY" ]]; then
    BASE_PYTHON="$UV_PY"
  fi
fi
if [[ -z "$BASE_PYTHON" ]]; then
  uv python install 3.12 >/dev/null
  UV_PY="$(uv python find '>=3.11' 2>/dev/null || true)"
  if [[ -n "$UV_PY" && -x "$UV_PY" ]]; then
    BASE_PYTHON="$UV_PY"
  fi
fi
if [[ -z "$BASE_PYTHON" ]]; then
  BASE_PYTHON="/usr/bin/python3"
fi

echo "==> Running offline maintenance installer via $BASE_PYTHON -I -S"
GCMCP_BUS_DIR="$BUS_DIR" "$BASE_PYTHON" -I -S "$PROJECT_ROOT/scripts/maintenance_gate.py" install "$@"

echo "==> Verifying with gcmcp doctor:"
GCMCP_BUS_DIR="$BUS_DIR" "$BUS_DIR/bin/gcmcp" doctor
