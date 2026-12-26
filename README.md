# GCmcp

**English** | [简体中文](README.zh-CN.md)

A local MCP task bus and multi-agent host execution daemon for **Gemini Desktop App (macOS)**, with macOS Seatbelt write isolation, per-project read/write concurrency control, and atomic file patching tools.

## Features

- **8 Orthogonal MCP Tools**: Deterministic host commands, async multi-agent dispatch, task inspection/cancellation, and controlled file slicing/atomic patching.
- **Least-Privilege OS Write Isolation**: macOS Seatbelt (`sandbox-exec`) with `readonly`, `workspace`, and `host` policies, unconditionally protecting GCmcp's own control plane and user credentials.
- **Multi-Agent Concurrency**: Built-in `shell`, `agy`, and `codex` runners; concurrent read-only reviews on the same project with mutually exclusive write serialization.
- **Event-Driven & Low-Overhead**: macOS `kqueue` wakeups (zero high-frequency polling), LaunchAgent background supervision, and offline-safe upgrades/uninstalls.

## Requirements

- **macOS** (uses `kqueue` and Seatbelt `sandbox-exec`)
- **Python >= 3.11** (managed automatically via `uv` during installation)
- Optional local agent CLIs: `agy`, `codex`

## Installation

### Option 1: Online One-Line Install (Recommended, Pure-Runtime)

Installs only runtime essentials into `~/.local/share/gcmcp` (no `src/`, `tests/`, `docs/`, `.git/`, or dev dependencies) with 3-layer SHA-256 verification and strict separation from `~/.gcmcp`:

```bash
curl -fsSL https://github.com/ctrlshiftaltdel/GCmcp/releases/latest/download/install-online.sh | bash
```

Pin a specific version or customize paths:

```bash
curl -fsSL https://github.com/ctrlshiftaltdel/GCmcp/releases/download/v1.1.0/install-online.sh | \
  bash -s -- --version v1.1.0 --install-root "$HOME/.local/share/gcmcp" --bus-dir "$HOME/.gcmcp"
```

### Option 2: Local Source Clone (Developer Mode)

```bash
git clone https://github.com/ctrlshiftaltdel/GCmcp.git
cd GCmcp
uv sync
./install.sh
```

Verify the installation and print the MCP entrypoint:

```bash
gcmcp doctor
```

## MCP Client Setup

Configure your MCP client (e.g. Gemini Desktop App) to launch `~/.gcmcp/bin/gcmcp-mcp` (reported as `MCP Command` by `gcmcp doctor`):

```json
{
  "mcpServers": {
    "gcmcp": {
      "command": "/Users/<your-username>/.gcmcp/bin/gcmcp-mcp"
    }
  }
}
```

> Always point to `~/.gcmcp/bin/gcmcp-mcp` rather than `.venv/bin/gcmcp-mcp` so offline upgrades switch cleanly.

## MCP Tools

| Tool | Purpose |
| --- | --- |
| `run_host_command` | Run deterministic shell commands directly on the host (`pytest`, builds, `git`, `gh`; 0 LLM tokens) |
| `enqueue_task` | Dispatch async agent tasks (`agy` / `codex` / `shell`) with per-project RW locking |
| `get_task_status` | Inspect task status, elapsed time, git diff stats, token usage, and paginated logs |
| `list_tasks` | List recent tasks filtered by status, runner, or group |
| `cancel_task` | Cancel a queued or running task promptly |
| `get_capabilities` | Inspect Worker heartbeat, isolation policy, file tools status, and available runners |
| `read_file_slice` | Read UTF-8 text slices within authorized project roots with SHA-256 digest |
| `patch_file_atomic` | Atomically apply exact replacements guarded by `expected_sha256` (supports `dry_run`) |

## Common CLI Commands

```bash
gcmcp doctor [--json]                  # Check environment, Worker health, sandbox, and runners
gcmcp status [--limit 10]              # Show Worker status and recent tasks
gcmcp logs [task_id] [-n 60]           # View Worker logs or a specific task log
gcmcp clean [--days 14] [--dry-run]    # Prune old terminal tasks and log files
gcmcp restart                          # Drain active tasks and restart the LaunchAgent Worker
gcmcp update [--check] [--version TAG] # Offline-safe upgrade (release bundle or editable git pull)
gcmcp uninstall                        # Uninstall service & runtime (preserves ~/.gcmcp by default)
```

Remove all bus state and cache as well (never touches source repos, `~/.codex`, or `~/.gemini`):

```bash
gcmcp uninstall --purge-bus --purge-cache --yes
```

## Key Configuration

Worker environment variables live in `~/Library/LaunchAgents/com.local.gcmcp.worker.plist` (preserved automatically across upgrades). Run `gcmcp restart` after editing:

| Variable | Default | Description |
| --- | --- | --- |
| `GCMCP_ALLOWED_PROJECT_ROOTS` | *(empty)* | Colon-separated authorized project roots (required for restricted write tasks and file tools) |
| `GCMCP_DEFAULT_WRITE_POLICY` | `workspace` | Default write isolation policy: `readonly` / `workspace` / `host` |
| `GCMCP_MAX_WRITE_POLICY` | `workspace` | Maximum allowed write policy |
| `GCMCP_BUS_DIR` | `~/.gcmcp` | SQLite task bus and logs directory (must be on a local filesystem) |
| `GCMCP_ALLOW_HOST_POLICY` | `0` | Enable `host` write policy (also requires `GCMCP_HOST_ALLOWED_ROOTS`) |

## Operations & Troubleshooting

- **Disconnect MCP clients before maintenance**: Close resident MCP clients (e.g. Gemini Desktop App) before running `gcmcp update`, `gcmcp uninstall`, or `./install.sh`. Never invoke maintenance commands from inside a Worker child process (`GCMCP_WORKER_CHILD=1`).
- **Switching install modes**: Pass `--switch-install-root` to migrate safely between pure-runtime and local source installs without deleting the previous directory.
- **macOS Seatbelt & SSH `ControlMaster` conflict**: `workspace`/`readonly` policies block writes to `~/.ssh/`. If `~/.ssh/config` enables `ControlMaster auto`, `ssh`/`git` may fail with `unix_listener: cannot bind ... Operation not permitted`. Disable `ControlMaster` for agent hosts or pass:
  ```bash
  GIT_SSH_COMMAND="ssh -o ControlMaster=no -o ControlPath=none" git fetch
  ```

## Development & Documentation

```bash
.venv/bin/pytest -q
.venv/bin/python scripts/verify_isolation_macos.py
```

Detailed design docs (Chinese):
- [Architecture](docs/ARCHITECTURE.zh-CN.md)
- [Online Pure-Runtime Distribution Plan (v1.1.0)](docs/ONLINE-INSTALL-PLAN.zh-CN.md)
- Phase Plans: [Phase 1](docs/PHASE1-PLAN.zh-CN.md) · [Phase 2](docs/PHASE2-PLAN.zh-CN.md) · [Phase 3](docs/PHASE3-PLAN.zh-CN.md)
