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

## 已知限制与排错

### macOS 沙盒与 SSH `ControlMaster` 冲突

在 `workspace` / `readonly` 写入隔离下，macOS Seatbelt 默认 `(deny file-write*)`，仅放行最小状态目录与单任务 `$TMPDIR`（仅 `workspace` 额外放行目标项目目录），**不会放宽** `~/.ssh/`（含私钥与配置）或共享 `/tmp/` 的写入与 Unix socket 绑定权限。

如果宿主机 `~/.ssh/config` 为目标主机（或 `github.com`）开启了 `ControlMaster auto` 且 `ControlPath` 位于 `~/.ssh/` 或 `/tmp/`，通过 `run_host_command` 或受沙盒约束的 Runner 执行 `ssh`（常见返回 exit 255）或 `git` over SSH（常见返回 exit 128）会失败：

```text
unix_listener: cannot bind to path ~/.ssh/cm-user@host:22.xxxx: Operation not permitted
```

（OpenSSH 的 `ControlPath` 不展开裸 `$TMPDIR`——现代版本需 `${TMPDIR}` 语法，且 `ControlPersist` 派生的常驻后台 mux 进程与单任务隔离生命周期冲突。）

**推荐做法**：
- 在 `~/.ssh/config` 中对 Agent 常用 Host 关闭 `ControlMaster`；
- 或在命令中彻底禁用复用（仅 `ControlMaster=no` 仍可能复用已有 master socket，需配合 `ControlPath=none`）：`ssh -o ControlMaster=no -o ControlPath=none ...`；
- 执行 `git` over SSH 时设置：`GIT_SSH_COMMAND="ssh -o ControlMaster=no -o ControlPath=none" git fetch`。
