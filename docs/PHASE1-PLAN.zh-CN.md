# GCmcp Phase 1 实施计划（M0 收敛版）

> **目标**：在 `/Users/mlxzlas/Projects/GCmcp` 构建 `gcmcp` v0.1.0，实现与 `agy-bus` **功能等价率 100%**（不做旧版 MCP 接口兼容），一次性落地 `kqueue`/`poll` 统一信号唤醒、最小权限 Seatbelt 隔离、完整任务生命周期（DB 先提交再唤醒、取消唤醒、崩溃恢复、幂等去重）与流式 `RunnerAdapter`。

---

## 1. 功能等价核对矩阵（Functional Parity Checklist）

| 能力域 | `agy-bus` 原有能力 | `GCmcp` Phase 1 落点 | 升级 / 修复项 |
| :--- | :--- | :--- | :--- |
| 权限与隔离 | Seatbelt (`readonly`/`workspace`/`host`)、fail-closed、`task_tmp` inode 清理 | `isolation.py` | 单一裁决函数 `resolve_execution_policy()`；`SandboxWriteSpec` 最小路径放行（`agy` 仅放行 `conversations/brain/cache` + `conversation_summaries.db*`，禁写 `settings.json`/`bin/` 等）；`session_id` 绑定 `(runner, project_root)` |
| 队列与生命周期 | SQLite WAL、同项目串行、跨项目并发、只读免互斥 | `db.py` + `worker.py` | 无锁 `SELECT EXISTS` + `cur.close()` + `allowed_runners` 过滤；DB 终态先提交再释放锁与唤醒；启动崩溃恢复；`client_request_id` 可选幂等去重；本地 FS 校验 |
| 事件唤醒与停机 | 0.2s 轮询 | `wake.py` + `worker.py` | `kqueue` + 水平触发 self-pipe + `KQ_FILTER_SIGNAL`；`poll` 降级统一用 `select` + `set_wakeup_fd`；4 阶段停机 SLA（停领 `<100ms` / 发信号 `<200ms` / 宽限 `<=3s` / 总计 `<5s`）；`running` 取消发 `wake` + per-task `cancel_event` |
| Runner 抽象 | `agy` 硬编码在 `worker.py` | `runners/{base,shell,agy}.py` | 补齐 `validate_task`、`create_stream_parser`、`classify_failure`、`sandbox_write_spec`；修正 `agy 1.6.4` 参数（`--mode auto`、`--effort`、`--log-file <task_tmp>/agy.log`） |
| 后台维护 | 主循环同步探测能力 | `worker.py` | 心跳线程（20s）与慢探测/裁剪线程完全解耦 + 探测失败指数退避 |
| MCP 与 CLI | 6 工具、日志分页、8 CLI 子命令、LaunchAgent | `mcp_server.py` + `cli.py` + `scripts/` | 全新正交 v1 MCP 契约（不背旧别名包袱）、`wait_seconds` 上限 `15s`、独立 `~/.gcmcp/` 与 `com.local.gcmcp.worker` |

---

## 2. 分里程碑实施步骤

### M0：设计收敛与本机实测（已完成）
- 已完成本机 `agy 1.6.4` 与 `codex-cli 0.180.0` 参数与目录结构实测。
- 已完成权限矩阵、最小状态目录、任务完成时序、崩溃恢复、4 阶段停机 SLA、流式 `RunnerAdapter` 与安全切换流程收敛，并固化至 `ARCHITECTURE.zh-CN.md` 与本文档。

### M1：工程骨架与配置中心（`pyproject.toml`、`config.py`、`.gitignore`）
- 初始化 Git 仓库与 `uv` 工程（`Python >= 3.11`，依赖 `mcp>=1.6.0,<2.0.0`，开发依赖 `pytest>=8.0.0`）。
- 编写 `src/gcmcp/config.py`，统一解析 `GCMCP_*` 环境变量及本地文件系统校验（拒绝 SMB/NFS 作为 SQLite WAL 数据目录，支持测试环境覆盖）。

### M2：数据层与事件唤醒层（`db.py`、`wake.py`）
- **`db.py`**：
  - 建表 `tasks`（含 `runner`, `group_id`, `parent_task_id`, `session_id`, `approval_mode`, `effort`, `client_request_id`, `worker_pid`, `child_pgid` 等）及索引 `(status, runner, created_at)`、`(group_id, created_at)`、`UNIQUE(client_request_id) WHERE client_request_id IS NOT NULL`。
  - 实现 `claim_next_task()` 无锁预检（`SELECT EXISTS` 按 `allowed_runners` 过滤 → 显式 `cur.close()` → `BEGIN IMMEDIATE`）。
  - 实现 `enqueue_task()` 幂等去重 + 事务外 `signal_wake()`。
  - 实现 `validate_session_binding(session_id, runner, project_root)` 阻止跨项目续聊。
  - 迁入 A1–A6 安全日志读写、日志行分页切片、单实例 `worker.lock`、`prune_tasks` 与崩溃恢复查询接口。
- **`wake.py`**：
  - `signal_wake(bus_dir)`：`dir_fd` + `openat(O_WRONLY|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)` + `S_ISREG`/`st_nlink==1`/`st_uid==euid`/`st_size<=1` + `os.pwrite(fd, b"1", 0)`。
  - `WakeWatcher`：
    - `kqueue` 模式：`O_EVTONLY` vnode 监听 + `fstatat` inode 变更自动重挂 + 水平触发 self-pipe + `KQ_FILTER_SIGNAL` + 200ms 启动自检降级。
    - `poll` 降级模式：`select.select([pipe_r], ...)` + `signal.set_wakeup_fd(pipe_w)`，确保 `SIGTERM` 下 `< 100ms` 唤醒。
    - 严格 `close()` 顺序（全部线程 join → 解除信号绑定 → 置 `_closed=True` → 关闭 fd）。

### M3：策略裁决、最小隔离与 Runner 插件层（`isolation.py`、`runners/`）
- **`isolation.py`**：
  - 实现单一权威裁决函数 `resolve_execution_policy(task, worker_config, runner)`（拦截 `read_only` vs `workspace` 冲突、强制免互斥 Shell 走 `readonly`）。
  - 升级 `build_sbpl_profile()` 支持 `SandboxWriteSpec(subpaths, literals)`，逐级校验非符号链接、非过宽根目录、不在 `<bus_dir>` 内。
  - 完整保留 `create_private_task_tmp` / `cleanup_private_task_tmp` 的 inode 校验清理。
- **`runners/base.py` & `runners/__init__.py`**：
  - 定义 `TaskSpec`、`ResolvedExecutionPolicy`、`SandboxWriteSpec`、`StreamEventParser`、`FailureClassification`、`RunnerAdapter` 与 `RunnerRegistry`。
- **`runners/shell.py`**：
  - 迁入单行只读命令白名单校验器与 `ShellRunner`。
- **`runners/agy.py`**：
  - 完整实现 `AgyRunner`（`validate_task`、`probe_capabilities`、`sandbox_write_spec`、`build_command`、`create_stream_parser`、`classify_failure`），使用真实 `agy 1.6.4` 参数（`--mode plan|accept-edits|auto`、`--effort`、`--resume`、`--log-file <task_tmp>/agy.log`）。

### M4：Worker 调度器、生命周期与独立后台维护（`worker.py`）
- 启动时执行 `recover_orphaned_tasks()` 清理遗留 `running` 任务与孤儿进程组。
- 双线程池（`shell_pool` / `agent_pool`），主循环遵循 `drain -> dispatch -> wait(clamp[0.05, fallback])` + DB 异常短退避（`0.2s -> 5.0s`）。
- 严格落地完成顺序：子进程退出 → DB 提交终态（含重试与内存防死锁兜底）→ 释放 `_busy_cwds` → 首次 `notify_internal()` → 非关键 footer/通知 → 释放池槽位 → 二次 `notify_internal()`。
- 取消加速：主循环在唤醒时检查新标记取消的活跃任务并触发其 `cancel_event`。
- 双后台维护线程：轻量心跳线程（20s）与慢能力探测/裁剪线程（指数退避）彻底分离。
- 落地 4 阶段优雅停机 SLA。

### M5：MCP Server、CLI 与运维脚本（`mcp_server.py`、`cli.py`、`scripts/`、`install.sh`）
- 实现 GCmcp v1 的 6 个正交 MCP 工具（`wait_seconds` 默认 `10`、硬上限 `15`）。
- 实现 `gcmcp` CLI 的 8 个子命令（`doctor` 展示 `wake_mode`、隔离状态、本地 FS 检查及各 Runner 探测结果）。
- 迁入并适配 `scripts/wait_pr_ci.sh`、`scripts/verify_isolation_macos.py`、`scripts/com.local.gcmcp.worker.plist.example` 与 `install.sh`。

### M6：全套测试、实机验收与独立盲审

#### 1. 专项验收测试矩阵（18 项，覆盖 P0/P1 与故障注入）
1. `kqueue` 唤醒端到端延迟（`< 50ms`）；
2. `SIGTERM` 空闲与轻载感知（`< 100ms` 停领）；
3. `SIGTERM` 存在长耗时运行任务时按 4 阶段 SLA 清理退出（`< 5s`，无 fd 误写）；
4. `poll` 降级模式下收到 `SIGTERM` 快速唤醒退出（无需等待兜底扫描结束）；
5. 同项目串行 + DB 终态先提交 + 慢后置通知下的双点唤醒不空转、不丢任务；
6. 任务终态 DB 提交失败重试与防永久占用项目互斥恢复；
7. self-pipe 高频并发写不丢唤醒 & 退出关闭顺序无 `EBADF`；
8. 能力探测持续超时/失败时指数退避不忙等，且心跳线程始终正常；
9. DB 轮询异常短退避（不睡满兜底周期）；
10. `wake` 文件为 FIFO 不阻塞、为硬链接拒绝写入；
11. `wake` 文件被删除/替换后自动重挂 `EVFILT_VNODE`；
12. 无锁 `SELECT EXISTS` + 显式 `cur.close()` + `allowed_runners` 过滤；
13. `mode="read_only"` 与 `write_policy="workspace"` 参数冲突被 fail-closed 拒绝；
14. Runner 全局配置（如 `settings.json`）与认证目录在受限任务下不可写；
15. 跨项目复用 `session_id` 默认拒绝；
16. Worker 异常崩溃重启后自动恢复遗留 `running` 任务且不重复执行；
17. `running` 任务调用 `cancel_task` 经 `wake` + `cancel_event` 快速终止；
18. MCP 超时重试携带相同 `client_request_id` 幂等返回已有任务。

#### 2. macOS 实机验证与独立盲审
- 运行 `scripts/verify_isolation_macos.py` 验证跨项目写阻断、全局配置禁写与 `agy` 最小状态目录放行。
- 实测一次 `agy` `read_only` 任务 + 同项目 `session_id` 续聊，确认不再报 `conversation not found` 且无 35s 重试空耗。
- Phase 1 代码完成后，使用独立模型（`claude-opus-5-5-medium` 或 `codex`）进行代码级盲审，清零 P0/P1 后上线。

---

## 3. 安全切换流程（替代原“并行零风险切换”）

由于 `agy-bus` 与 `GCmcp` 拥有独立的 SQLite 与进程锁，**禁止两者同时对同一 Git 项目执行写任务**。标准切换流程如下：

1. **独立安装**：在 `/Users/mlxzlas/Projects/GCmcp` 运行 `install.sh`，启动 `com.local.gcmcp.worker`（使用独立 `~/.gcmcp/`）。
2. **隔离验证**：先仅用独立测试目录或 `read_only` 任务验证 `gcmcp doctor`、MCP 连通性与 `agy` 续聊。
3. **排空旧系统**：停止通过 `agy-bus` 下发新的写任务，运行 `agy-bus status --status running` 确认在途任务全部排空。
4. **切换配置**：在 Gemini Desktop 中停用 `agy-bus` MCP 并启用 `GCmcp` MCP，卸载 `com.local.agy-bus.worker` LaunchAgent。
5. **保留回滚**：保留 `~/.agy-bus/` 历史数据与配置一段时间，如需回滚可随时反向切换。
