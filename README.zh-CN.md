# GCmcp

[English](README.md) | **简体中文**

面向 **Gemini Desktop App（macOS）** 的本地 MCP 任务总线与多 Agent 宿主执行底座，提供 macOS Seatbelt 最小权限写隔离、项目级读写并发控制与受控文件原子补丁工具。

## 核心能力

- **8 个正交 MCP 工具**：覆盖宿主机命令执行、多 Agent 异步派发、任务查询/取消及受控文件读写。
- **最小权限 OS 写隔离**：基于 macOS Seatbelt（`sandbox-exec`）实现 `readonly` / `workspace` / `host` 三档写策略，并锁定 GCmcp 自身控制面与用户凭据目录。
- **多 Agent 并发与互斥**：内置 `shell`、`agy`、`codex` Runner；同项目支持多 Agent 只读并行盲审，写任务自动互斥排队。
- **事件驱动低开销**：基于 macOS `kqueue` 唤醒，无高频轮询；通过 LaunchAgent 常驻运行并支持离线安全升级与卸载。

## 环境要求

- **macOS**（依赖 `kqueue` 与 Seatbelt `sandbox-exec`）
- **Python >= 3.11**（在线安装会自动通过 `uv` 准备运行环境）
- 可选本地 Agent CLI：`agy`、`codex`

## 快速安装

### 方式一：在线一键安装（推荐，纯运行时模式）

仅落盘运行必需文件至 `~/.local/share/gcmcp`（不含 `src/`、`tests/`、`docs/`、`.git/` 与开发依赖），内置三层 SHA-256 校验，并与 `~/.gcmcp` 运行状态目录分离：

```bash
curl -fsSL https://github.com/ctrlshiftaltdel/GCmcp/releases/latest/download/install-online.sh | bash
```

指定版本或自定义目录：

```bash
curl -fsSL https://github.com/ctrlshiftaltdel/GCmcp/releases/download/v1.1.0/install-online.sh | \
  bash -s -- --version v1.1.0 --install-root "$HOME/.local/share/gcmcp" --bus-dir "$HOME/.gcmcp"
```

### 方式二：本地源码安装（开发者模式）

```bash
git clone https://github.com/ctrlshiftaltdel/GCmcp.git
cd GCmcp
uv sync
./install.sh
```

安装完成后运行健康检查并查看 MCP 启动路径：

```bash
gcmcp doctor
```

## 接入 MCP 客户端

将 MCP 客户端（如 Gemini Desktop App）的 stdio 命令指向 `~/.gcmcp/bin/gcmcp-mcp`（即 `gcmcp doctor` 输出的 `MCP Command`）：

```json
{
  "mcpServers": {
    "gcmcp": {
      "command": "/Users/<your-username>/.gcmcp/bin/gcmcp-mcp"
    }
  }
}
```

> 请指向 `~/.gcmcp/bin/gcmcp-mcp`，不要直接指向 `.venv/bin/gcmcp-mcp`，以便离线升级时平滑切换。

## 提供的 MCP 工具

| 工具 | 说明 |
| --- | --- |
| `run_host_command` | 直接在宿主机执行确定性 Shell 命令（`pytest`/构建/`git`/`gh` 等，0 LLM token） |
| `enqueue_task` | 派发异步 Agent 任务（`agy` / `codex` / `shell` / `auto` 搭配 `task_profile`），只读并发、写任务串行 |
| `recommend_route` | 只读额度感知路由推荐（返回候选评分、剔除理由、快照时间与 `refresh_required`，不建任务、不预留） |
| `get_task_status` | 查询任务状态、耗时、diff 摘要、token 用量、`routing_decision` 与分页日志 |
| `list_tasks` | 按状态、Runner 或分组列出近期任务 |
| `cancel_task` | 快速取消排队中或运行中的任务 |
| `get_capabilities` | 检查 Worker 心跳、隔离策略、文件工具状态与可用 Runner 能力 |
| `read_file_slice` | 在授权项目目录内按行切片读取 UTF-8 文本文件并返回 SHA-256 |
| `patch_file_atomic` | 基于 `expected_sha256` 乐观锁原子替换文件内容，支持 `dry_run` 预览 |

## 常用 CLI 命令

```bash
gcmcp doctor [--json]                  # 检查环境、Worker 心跳、沙盒隔离与 Runner 状态
gcmcp status [--limit 10]              # 查看 Worker 状态与近期任务列表
gcmcp logs [task_id] [-n 60]           # 查看 Worker 日志或指定任务日志
gcmcp clean [--days 7] [--dry-run]     # 清理过期终态任务与日志文件
gcmcp restart                          # 排空任务并重启 LaunchAgent Worker
gcmcp update [--check] [--version TAG] # 安全离线升级（纯运行时自动拉取 Release，源码模式 git pull + uv sync）
gcmcp uninstall                        # 卸载服务与运行时（默认保留 ~/.gcmcp 历史数据）
```

## 升级、重启与卸载指南

所有维护命令（`gcmcp update`、`gcmcp uninstall`、`./install.sh`）均须在**外部终端**执行（严禁在 Worker 子进程 `GCMCP_WORKER_CHILD=1` 内调用），且**执行前必须先关闭或断开驻留的 MCP 客户端（如 Gemini Desktop App）**，以释放 `.gcmcp-maintenance.lock` 维护锁。

### 升级

1. 关闭或断开所有连接 GCmcp 的 MCP 客户端。
2. 在外部终端执行升级：
   - **纯运行时模式（`release`）**：
     ```bash
     gcmcp update --check            # 可选：检查是否有新版本
     gcmcp update                    # 升级到最新版（或通过 --version vX.Y.Z 指定版本）
     ```
     升级器会先在不停机状态下下载并三层 SHA-256 校验新版本、预构建隔离 `.venv`，再原子切换、自动保留自定义 LaunchAgent 环境变量、重启并校验新 Worker 心跳。
   - **本地源码模式（`editable`）**：
     由于 `gcmcp update` 内部会执行 `git pull --ff-only` 与 `uv sync`，升级前请确保本地仓库处于 `main`（或跟踪有效远端的分支）且工作区干净：
     ```bash
     cd /path/to/GCmcp
     git checkout main               # 若当前停在已合并/删除的特性分支，必须先切回 main
     gcmcp update
     ```
     源码模式如需切换到指定 tag，请使用 `git checkout <tag> && ./install.sh`（`--version` 仅支持纯运行时模式）。
3. 升级完成后重新打开 MCP 客户端，可运行 `gcmcp doctor` 确认状态正常。

### 重启

修改 `~/Library/LaunchAgents/com.local.gcmcp.worker.plist` 中的环境变量后，执行以下命令排空任务并重载 LaunchAgent：

```bash
gcmcp restart
```

### 切换安装模式

在“在线纯运行时（`~/.local/share/gcmcp`）”与“本地源码仓”之间切换时，安装器默认拦截防误操作。关闭 MCP 客户端后显式追加 `--switch-install-root` 即可安全迁移（不会删除原安装目录）：

```bash
./install.sh --switch-install-root
# 或切换为在线纯运行时：
curl -fsSL https://github.com/ctrlshiftaltdel/GCmcp/releases/latest/download/install-online.sh | \
  bash -s -- --switch-install-root
```

### 卸载

1. 关闭或断开所有 MCP 客户端。
2. 在外部终端执行：
   ```bash
   # 标准卸载：停止 LaunchAgent 并移除启动器与运行时（默认保留 ~/.gcmcp 历史数据，源码模式不触碰源码与 .git）
   gcmcp uninstall

   # 彻底清理：同时删除 ~/.gcmcp 任务库/日志与 ~/.cache/gcmcp
   # （源码模式可额外加 --remove-venv 清理 .venv；绝不触碰源码仓、~/.codex 或 ~/.gemini）
   gcmcp uninstall --purge-bus --purge-cache --yes
   ```
3. 如不再使用，手动从 MCP 客户端配置中移除 `gcmcp` 条目即可。

## 关键配置

Worker 环境变量由 `~/Library/LaunchAgents/com.local.gcmcp.worker.plist` 管理（升级时自动保留自定义值），修改后执行 `gcmcp restart` 生效：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `GCMCP_ALLOWED_PROJECT_ROOTS` | （空） | 授权项目根目录列表（冒号分隔）；为空时禁用受限写任务与文件工具 |
| `GCMCP_DEFAULT_WRITE_POLICY` | `workspace` | 默认写隔离策略：`readonly` / `workspace` / `host` |
| `GCMCP_MAX_WRITE_POLICY` | `workspace` | 允许的最高写隔离策略 |
| `GCMCP_BUS_DIR` | `~/.gcmcp` | 总线数据库与日志目录（需位于本地文件系统，不支持网络盘） |
| `GCMCP_ALLOW_HOST_POLICY` | `0` | 是否允许 `host` 策略（需同时配置 `GCMCP_HOST_ALLOWED_ROOTS`） |
| `GCMCP_PRUNE_KEEP_DAYS` | `7` | 终态任务与日志保留天数（配套 `GCMCP_PRUNE_KEEP_MIN=50`、`GCMCP_PRUNE_MAX_TASKS=5000`） |
| `GCMCP_ROUTING_ENABLED` | `1` | 启用显式 `runner="auto"` + `task_profile` 额度感知路由（显式指定 `runner`/`model` 的旧调用完全不受影响） |
| `GCMCP_ROUTING_CONFIG` | （空） | 可选宿主受信任 TOML 配置文件路径，用于覆盖路由 profile、底线、预留或未知回退并发上限（严禁从目标仓库加载） |

### 额度感知自动路由（`recommend_route` 与 `runner="auto"`）

GCmcp 内置统一额度模型（`agy usage` 与只读 `codex` 会话 `rate_limits`）与纯函数五阶段路由引擎，默认 **fail-closed**：

- **只读推荐**：调用 `recommend_route(task_profile="code_review", cwd=..., mode="read_only")` 查看推荐候选、全候选双窗口评分、剔除理由、快照时间与 `refresh_required`；不传 prompt、不建任务、不预留额度、不调用外部 CLI。
- **显式 opt-in 自动入队**：调用 `enqueue_task(runner="auto", task_profile="code_review", ...)`，在单个 SQLite `BEGIN IMMEDIATE` 事务中从高质量白名单（`codex/gpt-6.3-astra (medium)`、`agy/gemini-4-neon-xhigh`、`agy/claude-opus-5-5-high`）原子选路、落盘真实 `runner`/`model`/`effort` 与 `routing_decision` 并预留并发额度。`runner="auto"` 与显式 `model`/`effort`/`session_id` 同传，或仅传 `task_profile` 而未传 `runner="auto"` 均直接拒绝；所有既有显式调用 100% 保持原行为。
- **双窗口评分与 fail-closed**：对 5h 与周窗口分别按有效剩余 $E_w = R_w - B_w$ 校验准入 $E_w - C_w \ge F_w$（默认 $F_{5h}=5\%$、$F_{\text{week}}=2\%$、$C_{5h}=3\%$、$C_{\text{week}}=1\%$），单窗得分 $S_w = \frac{R_w - B_w - C_w - F_w}{100 - F_w} - \mathrm{clamp}(\frac{\text{hours\_until\_reset}}{\text{window\_hours}}, 0, 1)$，最终得分 $\min(S_{5h}, S_{\text{week}})$。所有候选均不可用时默认 fail-closed 不入队，返回 `{"enqueued": false, "error": "no_eligible_route", "retry_at": ..., "reasons": [...]}`。

宿主受信任 `GCMCP_ROUTING_CONFIG` TOML 示例：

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

## 沙盒与 CI 使用约定

### `read_only`、`strict_read_only` 与 `write_policy="readonly"` 语义差异

| 参数（`run_host_command`） | 白名单校验 | 项目锁行为 | OS Seatbelt 写策略 |
| --- | --- | --- | --- |
| `read_only=true` | 校验单条只读白名单；未命中时**自动降级**（`read_only_downgraded=true`，`mode="workspace"`） | 命中白名单走共享读锁；降级后按项目写锁串行 | 命中白名单为 `readonly`；降级后遵循显式 `write_policy` 或 Worker 默认策略（默认配置下为 `workspace`） |
| `strict_read_only=true` | 校验单条只读白名单；未命中时**直接 fail-closed 拒绝且不入队**（且与 `write_policy="workspace"`/`"host"` 冲突） | 仅走共享读锁 | `readonly` |
| `write_policy="readonly"` | 不要求命中白名单（支持管道、脚本与任意命令） | 未命中只读白名单时仍按项目写锁串行 | 强制启用 OS 级 Seatbelt `readonly` 写隔离 |

### 使用 `wait_pr_ci.sh` 轮询 PR CI

- **可信路径**：通过 `read_only=true` 调用已安装的可信路径 `~/.gcmcp/scripts/wait_pr_ci.sh`（或 `<runtime_root>/scripts/wait_pr_ci.sh`）；相对路径（如 `./wait_pr_ci.sh`）不会被只读白名单放行。
- **配合 `run_host_command` 默认 120s 超时**：`run_host_command` 默认 `timeout_seconds=120`，请合理设置 `--interval` 与 `--max-polls`，确保总轮询时间与 `gh` 请求耗时之和低于 `timeout_seconds`（例如 `--interval 10 --max-polls 8`），或按需显式调高 `timeout_seconds`。
- **长 CI 轮询与写操作拆分**：对于超过 100s 的长耗时 CI，建议由调用方分次发起短查询（如分批 `--max-polls` 或定期执行 `gh pr checks`），避免单次长阻塞；同时将 `gh run rerun`（远端写/触发操作）与本地工作区写操作拆分执行，不要拼在同一条命令中。

### SwiftPM 与 Cargo 沙盒适配示例

GCmcp 不会全局覆盖 `HOME` / `CARGO_HOME`，也不放开 `~/.cache`、`~/Library/Caches` 或 `~/.cargo` 写权限。请在项目侧命令中显式指定沙盒可写路径：

- **SwiftPM**：Seatbelt 沙盒内禁止嵌套沙盒，请传入 `--disable-sandbox` 并将缓存/配置/安全状态目录指向 `$TMPDIR` 或项目内临时目录：
  ```bash
  swift build --disable-sandbox \
    --cache-path "$TMPDIR/swiftpm-cache" \
    --config-path "$TMPDIR/swiftpm-config" \
    --security-path "$TMPDIR/swiftpm-security"
  ```
- **Cargo**：在项目侧显式设置 `CARGO_HOME`（项目目录内或 `$TMPDIR`）：
  ```bash
  CARGO_HOME="$PWD/.cargo-home" cargo test
  ```

## 常见排错

- **升级/卸载被维护锁拦截**：先关闭或断开驻留的 MCP 客户端（如 Gemini Desktop App）再重试；若提示存在未恢复的文件任务，先执行 `gcmcp restart` 完成恢复后再升级/卸载。
- **macOS 沙盒与 SSH `ControlMaster` 冲突**：`workspace`/`readonly` 策略禁止写入 `~/.ssh/`。若 `~/.ssh/config` 开启了 `ControlMaster auto`，执行 `ssh`/`git` 可能报 `unix_listener: cannot bind ... Operation not permitted`。请在 `~/.ssh/config` 中为常用 Host 关闭 `ControlMaster`，或在命令中显式禁用：
  ```bash
  GIT_SSH_COMMAND="ssh -o ControlMaster=no -o ControlPath=none" git fetch
  ```
- **macOS `/bin/bash` 3.2 heredoc（`<<`）/ here-string（`<<<`）报错**：macOS 自带 `/bin/bash 3.2.57` 在创建 heredoc 临时文件时硬编码写入 `/tmp`（忽略 `TMPDIR`），会触发 Seatbelt `Operation not permitted`。请改用 `python3 -c '...'`、单行参数或 `$TMPDIR` 下的临时文件。

## 开发测试与设计文档

```bash
.venv/bin/pytest -q
.venv/bin/python scripts/verify_isolation_macos.py
```

详细架构与设计方案见：
- [架构设计](docs/ARCHITECTURE.zh-CN.md)
- [纯运行时在线安装方案（v1.1.0）](docs/ONLINE-INSTALL-PLAN.zh-CN.md)
- 分期计划：[Phase 1](docs/PHASE1-PLAN.zh-CN.md) · [Phase 2](docs/PHASE2-PLAN.zh-CN.md) · [Phase 3](docs/PHASE3-PLAN.zh-CN.md)
