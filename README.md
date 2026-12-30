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
| `enqueue_task` | Dispatch async agent tasks (`agy` / `codex` / `shell` / `auto` with `task_profile`) with per-project RW locking |
| `recommend_route` | Read-only quota-aware route recommendation (returns candidate scores, rejection reasons, snapshot timestamps, and `refresh_required`) |
| `get_task_status` | Inspect task status, elapsed time, git diff stats, token usage, `routing_decision`, and paginated logs |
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
gcmcp clean [--days 7] [--dry-run]     # Prune old terminal tasks and log files
gcmcp restart                          # Drain active tasks and restart the LaunchAgent Worker
gcmcp update [--check] [--version TAG] # Offline-safe upgrade (release bundle or editable git pull)
gcmcp uninstall                        # Uninstall service & runtime (preserves ~/.gcmcp by default)
```

## Upgrade, Restart & Uninstall

All maintenance commands (`gcmcp update`, `gcmcp uninstall`, `./install.sh`) must be run from an **external terminal** (never inside a Worker child process where `GCMCP_WORKER_CHILD=1`), and **all resident MCP clients (e.g. Gemini Desktop App) must be closed/disconnected first** so they release `.gcmcp-maintenance.lock`.

### Upgrade

1. Close or disconnect all MCP clients using GCmcp.
2. Run the upgrade from an external terminal:
   - **Pure-Runtime (`release` mode)**:
     ```bash
     gcmcp update --check            # Optional: check for a newer release
     gcmcp update                    # Upgrade to latest (or pass --version vX.Y.Z)
     ```
     Prebuilds and SHA-256 verifies the new isolated runtime before stopping the Worker, switches atomically, preserves custom LaunchAgent env vars, restarts, and verifies the new Worker heartbeat.
   - **Local Source Clone (`editable` mode)**:
     Make sure the repo is on `main` (or a branch with a valid upstream) and has a clean working tree—`gcmcp update` runs `git pull --ff-only` and `uv sync`:
     ```bash
     cd /path/to/GCmcp
     git checkout main               # Required if currently on a merged/deleted feature branch
     gcmcp update
     ```
     To pin a specific tag in source mode, run `git checkout <tag> && ./install.sh` (`--version` is release-mode only).
3. Reopen your MCP client and run `gcmcp doctor` to verify.

### Restart

After editing Worker settings in `~/Library/LaunchAgents/com.local.gcmcp.worker.plist`, drain active tasks and reload the LaunchAgent:

```bash
gcmcp restart
```

### Switch Install Modes

Migrating between pure-runtime (`~/.local/share/gcmcp`) and a local source clone is blocked by default to prevent accidental takeover. Close all MCP clients first, then pass `--switch-install-root` (the previous directory is preserved):

```bash
./install.sh --switch-install-root
# or for pure-runtime:
curl -fsSL https://github.com/ctrlshiftaltdel/GCmcp/releases/latest/download/install-online.sh | \
  bash -s -- --switch-install-root
```

### Uninstall

1. Close or disconnect all MCP clients.
2. Run from an external terminal:
   ```bash
   # Standard: unload LaunchAgent and remove wrappers/runtime (preserves ~/.gcmcp data)
   gcmcp uninstall

   # Full cleanup: also delete ~/.gcmcp task DB/logs and ~/.cache/gcmcp
   # (add --remove-venv in source mode to remove .venv; never touches source repos, ~/.codex, or ~/.gemini)
   gcmcp uninstall --purge-bus --purge-cache --yes
   ```
3. Remove the `gcmcp` entry from your MCP client configuration if no longer needed.

## Key Configuration

Worker environment variables live in `~/Library/LaunchAgents/com.local.gcmcp.worker.plist` (preserved automatically across upgrades). Run `gcmcp restart` after editing:

| Variable | Default | Description |
| --- | --- | --- |
| `GCMCP_ALLOWED_PROJECT_ROOTS` | *(empty)* | Colon-separated authorized project roots (required for restricted write tasks and file tools) |
| `GCMCP_DEFAULT_WRITE_POLICY` | `workspace` | Default write isolation policy: `readonly` / `workspace` / `host` |
| `GCMCP_MAX_WRITE_POLICY` | `workspace` | Maximum allowed write policy |
| `GCMCP_BUS_DIR` | `~/.gcmcp` | SQLite task bus and logs directory (must be on a local filesystem) |
| `GCMCP_ALLOW_HOST_POLICY` | `0` | Enable `host` write policy (also requires `GCMCP_HOST_ALLOWED_ROOTS`) |
| `GCMCP_PRUNE_KEEP_DAYS` | `7` | Retention window in days for terminal tasks and logs (`GCMCP_PRUNE_KEEP_MIN=50`, `GCMCP_PRUNE_MAX_TASKS=5000`) |
| `GCMCP_ROUTING_ENABLED` | `1` | Enable explicit `runner="auto"` + `task_profile` quota-aware routing (explicit `runner`/`model` calls are never modified) |
| `GCMCP_ROUTING_CONFIG` | *(empty)* | Optional host-trusted TOML file overriding routing profiles, floors, reservations, or fallback limits (never loaded from target repos) |

### Quota-Aware Auto-Routing (`recommend_route` & `runner="auto"`)

GCmcp provides a unified quota model (`agy` usage + read-only `codex` session `rate_limits`) and a pure five-stage routing engine with **fail-closed** admission:

- **Read-only inspection**: Call `recommend_route(task_profile="code_review", cwd=..., mode="read_only")` to preview candidate rankings, dual-window scores, rejection reasons, snapshot timestamps, and `refresh_required` without creating a task, reserving quota, or invoking external CLIs.
- **Explicit opt-in enqueue**: Call `enqueue_task(runner="auto", task_profile="code_review", ...)` to atomically resolve and reserve a high-quality whitelisted candidate (`codex/gpt-6.3-astra (medium)`, `agy/gemini-4-neon-xhigh`, `agy/claude-opus-5-5-high`) inside SQLite `BEGIN IMMEDIATE`. Passing `model`, `effort`, or `session_id` alongside `runner="auto"` (or passing `task_profile` without `runner="auto"`) is rejected; all existing explicit calls keep 100% legacy behavior.
- **Dual-window scoring & fail-closed**: For each 5h and weekly window, effective remaining $E_w = R_w - B_w$ must satisfy $E_w - C_w \ge F_w$ (defaults: $F_{5h}=5\%$, $F_{\text{week}}=2\%$, $C_{5h}=3\%$, $C_{\text{week}}=1\%$). Window score $S_w = \frac{R_w - B_w - C_w - F_w}{100 - F_w} - \mathrm{clamp}(\frac{\text{hours\_until\_reset}}{\text{window\_hours}}, 0, 1)$, and final score is $\min(S_{5h}, S_{\text{week}})$. If every candidate fails hard gates or active cooldowns, `enqueue_task` fails closed without enqueueing (`{"enqueued": false, "error": "no_eligible_route", "retry_at": ..., "reasons": [...]}`).

Example host-trusted `GCMCP_ROUTING_CONFIG` TOML:

```toml
enabled = true

[profiles.code_review]
floor_5h = 5.0
floor_week = 2.0
cost_5h = 3.0
cost_week = 1.0
allow_unknown_fallback = true
unknown_max_inflight = 1

[[profiles.code_review.candidates]]
runner = "codex"
model = "gpt-6.3-astra"
effort = "medium"

[[profiles.code_review.candidates]]
runner = "agy"
model = "gemini-4-neon-xhigh"

[[profiles.code_review.candidates]]
runner = "agy"
model = "claude-opus-5-5-high"
```

## Sandbox & CI Usage Conventions

### `read_only` vs `strict_read_only` vs `write_policy="readonly"`

| Parameter (`run_host_command`) | Allowlist Check | Project Lock Behavior | OS Seatbelt Write Policy |
| --- | --- | --- | --- |
| `read_only=true` | Checked; unallowlisted commands **downgrade** (`read_only_downgraded=true`, `mode="workspace"`) | Shared read lock if allowlisted; serializes on project write lock if downgraded | `readonly` if allowlisted; follows explicit `write_policy` or Worker default (`workspace` by default) if downgraded |
| `strict_read_only=true` | Checked; unallowlisted commands **fail closed** (rejected without enqueuing; conflicts with `write_policy="workspace"`/`"host"`) | Shared read lock only | `readonly` |
| `write_policy="readonly"` | Not required (supports pipes/scripts/arbitrary commands) | Serializes on project write lock unless also allowlisted `read_only=true` | Always enforces OS Seatbelt `readonly` |

### Polling PR CI with `wait_pr_ci.sh`

- **Trusted installed path**: Invoke `~/.gcmcp/scripts/wait_pr_ci.sh` (or `<runtime_root>/scripts/wait_pr_ci.sh`) with `read_only=true` (arbitrary relative paths like `./wait_pr_ci.sh` are rejected by the allowlist).
- **Coordinate with `run_host_command` default 120s timeout**: `run_host_command` defaults to `timeout_seconds=120`. Size `--interval` and `--max-polls` so total poll time plus `gh` latency stays comfortably below `timeout_seconds` (for example, `--interval 10 --max-polls 8`), or raise `timeout_seconds` explicitly when appropriate.
- **Long CI polling & write separation**: For long-running workflows (>100s), prefer caller-driven repeated short queries (e.g. bounded `--max-polls` chunks or periodic `gh pr checks`) instead of one long-blocking shell call. Keep `gh run rerun` (mutation) separate from local workspace write operations rather than chaining them in a single command.

### SwiftPM & Cargo Sandbox Adaptation

GCmcp intentionally does not globally override `HOME` or `CARGO_HOME` and does not grant write access to `~/.cache`, `~/Library/Caches`, or `~/.cargo`. Adapt build commands explicitly inside the task:

- **SwiftPM**: Pass `--disable-sandbox` (nested sandboxes are blocked inside Seatbelt) and redirect cache/config/security state to `$TMPDIR` or a project-local directory:
  ```bash
  swift build --disable-sandbox \
    --cache-path "$TMPDIR/swiftpm-cache" \
    --config-path "$TMPDIR/swiftpm-config" \
    --security-path "$TMPDIR/swiftpm-security"
  ```
- **Cargo**: Set an explicit project-local (or `$TMPDIR`) `CARGO_HOME`:
  ```bash
  CARGO_HOME="$PWD/.cargo-home" cargo test
  ```

## Troubleshooting

- **Maintenance refused due to lock holder**: Close/disconnect resident MCP clients (e.g. Gemini Desktop App) before running `gcmcp update`, `gcmcp uninstall`, or `./install.sh`. If unrecovered file tasks block maintenance, run `gcmcp restart` first.
- **macOS Seatbelt & SSH `ControlMaster` conflict**: `workspace`/`readonly` policies block writes to `~/.ssh/`. If `~/.ssh/config` enables `ControlMaster auto`, `ssh`/`git` may fail with `unix_listener: cannot bind ... Operation not permitted`. Disable `ControlMaster` for agent hosts or pass:
  ```bash
  GIT_SSH_COMMAND="ssh -o ControlMaster=no -o ControlPath=none" git fetch
  ```
- **macOS `/bin/bash` 3.2 heredoc (`<<`) / here-string (`<<<`) error**: macOS `/bin/bash` 3.2.57 hardcodes `/tmp` for heredoc temp files (ignoring `TMPDIR`), which triggers `Operation not permitted` under Seatbelt. Use `python3 -c '...'`, single-line arguments, or files under `$TMPDIR` instead.

## Development & Documentation

```bash
.venv/bin/pytest -q
.venv/bin/python scripts/verify_isolation_macos.py
```

Detailed design docs (Chinese):
- [Architecture](docs/ARCHITECTURE.zh-CN.md)
- [Online Pure-Runtime Distribution Plan (v1.1.0)](docs/ONLINE-INSTALL-PLAN.zh-CN.md)
- Phase Plans: [Phase 1](docs/PHASE1-PLAN.zh-CN.md) · [Phase 2](docs/PHASE2-PLAN.zh-CN.md) · [Phase 3](docs/PHASE3-PLAN.zh-CN.md)
