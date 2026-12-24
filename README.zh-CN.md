# GCmcp

面向 Gemini Desktop App（macOS）的通用本地 MCP 任务总线与多 Agent 宿主执行底座。

## 核心特性

- **事件驱动零高频轮询**：基于 macOS `kqueue`（`EVFILT_VNODE` + 水平触发 self-pipe + `KQ_FILTER_SIGNAL`）与 `SELECT EXISTS` 无锁预检；降级模式使用 `select` + `signal.set_wakeup_fd`，保证 `< 100ms` 响应 `SIGTERM`。
- **最小权限 OS 写隔离**：统一权限裁决 `resolve_execution_policy()` + macOS Seatbelt 写隔离，仅放行 Runner 最小必要运行状态路径（`CodexRunner` 采用 `(policy_domain, project_root_hash)` 分桶 `CODEX_HOME` + `deny_literals` 锁定 `auth.json` 与 `config.toml`），`session_id` 强绑定 `(runner, project_root, policy_domain)` 禁止跨项目/跨权限域续聊。
- **插件化多 Agent 架构与项目级读写锁**：`RunnerAdapter` 统一抽象校验、最小状态白名单、命令构建、纯流式解析与错误分类，内置 `shell`、`agy` 与 `codex`；支持同项目只读多 Agent 并行盲审与写任务互斥防饥饿调度。
- **精简 6 工具 MCP 契约**：`run_host_command`、`enqueue_task`、`get_task_status`、`list_tasks`、`cancel_task`、`get_capabilities`，支持可选 `client_request_id` 幂等去重与日志精确分页切片。

## 快速开始

```bash
uv sync
.venv/bin/pytest -q
.venv/bin/python scripts/verify_isolation_macos.py
./install.sh
```

详细架构与分期实施计划见 [ARCHITECTURE.zh-CN.md](docs/ARCHITECTURE.zh-CN.md)、[PHASE1-PLAN.zh-CN.md](docs/PHASE1-PLAN.zh-CN.md) 与 [PHASE2-PLAN.zh-CN.md](docs/PHASE2-PLAN.zh-CN.md)。
