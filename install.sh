#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOME_DIR="$HOME"
PLIST_LABEL="com.local.gcmcp.worker"
PLIST_TEMPLATE="$PROJECT_ROOT/scripts/${PLIST_LABEL}.plist.example"
PLIST_TARGET="$HOME_DIR/Library/LaunchAgents/${PLIST_LABEL}.plist"
LOCAL_BIN="$HOME_DIR/.local/bin"
BUS_DIR="${GCMCP_BUS_DIR:-$HOME_DIR/.gcmcp}"

echo "==> Installing GCmcp in $PROJECT_ROOT"
if ! command -v uv >/dev/null 2>&1; then
  echo "Error: uv is required. Install uv first (https://docs.astral.sh/uv/)." >&2
  exit 1
fi

check_no_running_tasks() {
  local pybin="$1"
  "$pybin" - "$BUS_DIR" "$PLIST_TARGET" << 'PYEOF'
import os
import plistlib
import sys
from pathlib import Path
from gcmcp import db

bus_dirs = {Path(sys.argv[1]).expanduser().resolve()}
plist_path = Path(sys.argv[2])
if plist_path.is_file():
    try:
        with plist_path.open("rb") as fh:
            data = plistlib.load(fh)
        env_vars = data.get("EnvironmentVariables") if isinstance(data, dict) else None
        raw = env_vars.get("GCMCP_BUS_DIR") if isinstance(env_vars, dict) else None
        if isinstance(raw, str) and raw.strip():
            bus_dirs.add(Path(os.path.expanduser(raw.strip())).resolve())
    except Exception:
        pass

for bus in sorted(bus_dirs):
    running = db.list_tasks(limit=200, status="running", bus_dir=bus)
    if running:
        ids = ", ".join(t["id"] for t in running)
        print(f"Error: refusing install/restart while {len(running)} task(s) are running in {bus}: {ids}", file=sys.stderr)
        sys.exit(1)
PYEOF
}

# Pre-sync guard: refuse touching .venv while tasks are running in an existing installation.
if [[ -x "$PROJECT_ROOT/.venv/bin/python" ]]; then
  check_no_running_tasks "$PROJECT_ROOT/.venv/bin/python"
fi

uv --directory "$PROJECT_ROOT" sync

# Re-check after sync in case a task started during first-time install.
check_no_running_tasks "$PROJECT_ROOT/.venv/bin/python"

mkdir -p "$LOCAL_BIN" "$BUS_DIR/bin" "$BUS_DIR/logs" "$BUS_DIR/scripts" "$HOME_DIR/Library/LaunchAgents"
chmod 700 "$BUS_DIR"

ln -sf "$PROJECT_ROOT/.venv/bin/gcmcp" "$BUS_DIR/bin/gcmcp"
ln -sf "$PROJECT_ROOT/.venv/bin/gcmcp-mcp" "$BUS_DIR/bin/gcmcp-mcp"
ln -sf "$PROJECT_ROOT/.venv/bin/gcmcp-worker" "$BUS_DIR/bin/gcmcp-worker"

ln -sf "$BUS_DIR/bin/gcmcp" "$LOCAL_BIN/gcmcp"
ln -sf "$BUS_DIR/bin/gcmcp-mcp" "$LOCAL_BIN/gcmcp-mcp"
ln -sf "$BUS_DIR/bin/gcmcp-worker" "$LOCAL_BIN/gcmcp-worker"

if [[ -f "$PROJECT_ROOT/scripts/wait_pr_ci.sh" ]]; then
  cp "$PROJECT_ROOT/scripts/wait_pr_ci.sh" "$BUS_DIR/scripts/wait_pr_ci.sh"
  chmod +x "$BUS_DIR/scripts/wait_pr_ci.sh"
fi

# Capture previous Worker started_at BEFORE unloading so we can verify the NEW Worker starts cleanly.
OLD_STARTED_AT="$("$PROJECT_ROOT/.venv/bin/python" - "$BUS_DIR" << 'PYEOF'
import sys
from pathlib import Path
from gcmcp import db

caps = db.read_capabilities(bus_dir=Path(sys.argv[1]).expanduser().resolve())
print((caps or {}).get("worker_started_at") or "")
PYEOF
)"

# Stop previous Worker and wait for worker.lock release BEFORE atomically replacing plist.
launchctl unload -w "$PLIST_TARGET" >/dev/null 2>&1 || true

"$PROJECT_ROOT/.venv/bin/python" - "$BUS_DIR" << 'PYEOF'
import sys
from pathlib import Path
from gcmcp.cli import _wait_for_worker_exit

if not _wait_for_worker_exit(Path(sys.argv[1]).expanduser().resolve(), timeout=6.0):
    print("Warning: timed out waiting for previous Worker to release worker.lock", file=sys.stderr)
PYEOF

# Generate LaunchAgent plist atomically via plistlib while preserving user-customized policy env vars.
"$PROJECT_ROOT/.venv/bin/python" - "$PLIST_TEMPLATE" "$PLIST_TARGET" "$PROJECT_ROOT" "$HOME_DIR" "$BUS_DIR" << 'PYEOF'
import os
import plistlib
import sys
from pathlib import Path

tpl_path, dst_path, proj_root, home_dir, bus_dir = [Path(p) if i < 2 else p for i, p in enumerate(sys.argv[1:6])]

def _subst(val):
    if isinstance(val, str):
        return val.replace("__PROJECT_ROOT__", proj_root).replace("__HOME__", home_dir)
    if isinstance(val, list):
        return [_subst(v) for v in val]
    if isinstance(val, dict):
        return {k: _subst(v) for k, v in val.items()}
    return val

with tpl_path.open("rb") as fh:
    data = _subst(plistlib.load(fh))

bus_bin_dir = str(Path(bus_dir) / "bin")
data["ProgramArguments"] = [str(Path(bus_bin_dir) / "gcmcp-worker")]
env = data.setdefault("EnvironmentVariables", {})
env["GCMCP_BUS_DIR"] = bus_dir
cur_path = env.get("PATH", "")
if bus_bin_dir not in cur_path.split(":"):
    env["PATH"] = f"{bus_bin_dir}:{cur_path}" if cur_path else bus_bin_dir
data["StandardOutPath"] = str(Path(bus_dir) / "logs" / "worker.launchd.stdout.log")
data["StandardErrorPath"] = str(Path(bus_dir) / "logs" / "worker.launchd.stderr.log")

preserve_keys = (
    "GCMCP_ALLOWED_PROJECT_ROOTS",
    "GCMCP_HOST_ALLOWED_ROOTS",
    "GCMCP_ALLOW_HOST_POLICY",
    "GCMCP_ALLOW_AUTO_APPROVAL",
    "GCMCP_DEFAULT_WRITE_POLICY",
    "GCMCP_MAX_WRITE_POLICY",
    "GCMCP_WAKE_MODE",
)
if dst_path.is_file():
    try:
        with dst_path.open("rb") as fh:
            old = plistlib.load(fh)
        old_env = old.get("EnvironmentVariables") if isinstance(old, dict) else None
        if isinstance(old_env, dict):
            for k in preserve_keys:
                if k in old_env:
                    env[k] = old_env[k]
    except Exception:
        pass

tmp_path = dst_path.parent / f".{dst_path.name}.{os.getpid()}.tmp"
with tmp_path.open("wb") as fh:
    plistlib.dump(data, fh)
    fh.flush()
    os.fsync(fh.fileno())
os.replace(str(tmp_path), str(dst_path))
PYEOF

launchctl load -w "$PLIST_TARGET"

# Wait up to 5s for a FRESH Worker heartbeat (worker_started_at != OLD_STARTED_AT).
"$PROJECT_ROOT/.venv/bin/python" - "$BUS_DIR" "$OLD_STARTED_AT" << 'PYEOF'
import sys, time
from pathlib import Path
from gcmcp import db, mcp_server

bus = Path(sys.argv[1]).expanduser().resolve()
old_started_at = sys.argv[2]
deadline = time.monotonic() + 5.0
while time.monotonic() < deadline:
    caps = db.read_capabilities(bus_dir=bus)
    alive, _ = mcp_server.compute_worker_liveness(caps)
    new_started = (caps or {}).get("worker_started_at") or ""
    if alive and new_started and new_started != old_started_at:
        break
    time.sleep(0.15)
PYEOF

echo "==> Installed LaunchAgent: $PLIST_LABEL"
echo "==> Verifying with gcmcp doctor:"
GCMCP_BUS_DIR="$BUS_DIR" "$PROJECT_ROOT/.venv/bin/gcmcp" doctor || true
