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

for arg in "$@"; do
  if [[ "$arg" == "-h" || "$arg" == "--help" ]]; then
    cat <<'EOF'
Usage: ./install.sh [options]

Local developer (editable) installer for a cloned GCmcp repository.

Options:
  --switch-install-root   Migrate active bus_dir/LaunchAgent from another install_root
  --no-restart            Complete installation without starting/reloading LaunchAgent
  --no-launchagent        Install runtime & wrappers without writing ~/Library/LaunchAgents
  -h, --help              Show this help message
EOF
    exit 0
  fi
done

BUS_DIR="${GCMCP_BUS_DIR:-$HOME/.gcmcp}"
if [[ "$BUS_DIR" == "~" ]]; then
  BUS_DIR="$HOME"
elif [[ "$BUS_DIR" == "~/"* ]]; then
  BUS_DIR="${HOME}/${BUS_DIR#\~/}"
fi

if ! command -v uv >/dev/null 2>&1; then
  echo "Error: uv is required. Install uv first (https://docs.astral.sh/uv/)." >&2
  exit 1
fi

validate_base_python() {
  local cand="$1"
  [[ -n "$cand" && -x "$cand" ]] || return 1
  "$cand" -I -S -c '
import os, sys
if sys.version_info < (3, 9):
    sys.exit(1)
py = os.path.realpath(sys.argv[1])
root = os.path.realpath(sys.argv[2])
if sys.platform == "darwin":
    py_k, root_k = py.lower(), root.lower()
else:
    py_k, root_k = py, root
if py_k == root_k or py_k.startswith(root_k.rstrip("/") + "/"):
    sys.exit(1)
' "$cand" "$PROJECT_ROOT" >/dev/null 2>&1
}

# Resolve a verified base Python strictly OUTSIDE $PROJECT_ROOT so maintenance_gate.py never loads .venv.
BASE_PYTHON=""
if [[ -f "$PROJECT_ROOT/.venv/pyvenv.cfg" ]]; then
  PY_HOME="$(awk -F= '/^[[:space:]]*home[[:space:]]*=/{gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit}' "$PROJECT_ROOT/.venv/pyvenv.cfg" || true)"
  if [[ -n "$PY_HOME" ]] && validate_base_python "$PY_HOME/python3"; then
    BASE_PYTHON="$PY_HOME/python3"
  fi
fi
if [[ -z "$BASE_PYTHON" ]]; then
  UV_PY="$(uv python find '>=3.11' 2>/dev/null || true)"
  if validate_base_python "$UV_PY"; then
    BASE_PYTHON="$UV_PY"
  fi
fi
if [[ -z "$BASE_PYTHON" ]]; then
  uv python install 3.12 >/dev/null
  UV_PY="$(uv python find --managed-python '>=3.11' 2>/dev/null || true)"
  if validate_base_python "$UV_PY"; then
    BASE_PYTHON="$UV_PY"
  fi
fi
if [[ -z "$BASE_PYTHON" ]] && validate_base_python "/usr/bin/python3"; then
  BASE_PYTHON="/usr/bin/python3"
fi
if [[ -z "$BASE_PYTHON" ]]; then
  echo "Error: unable to find a valid external Python >= 3.9 outside $PROJECT_ROOT." >&2
  exit 1
fi

echo "==> Running offline maintenance installer via $BASE_PYTHON -I -S"
GCMCP_BUS_DIR="$BUS_DIR" "$BASE_PYTHON" -I -S "$PROJECT_ROOT/scripts/maintenance_gate.py" install "$@"

echo "==> Verifying with gcmcp doctor:"
GCMCP_BUS_DIR="$BUS_DIR" "$BUS_DIR/bin/gcmcp" doctor
