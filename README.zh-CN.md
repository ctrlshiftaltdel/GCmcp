# GCmcp

面向 Gemini Desktop App（macOS）的通用本地 MCP 任务总线、多 Agent 宿主执行底座与受控文件工具。

## 核心特性

- **事件驱动零高频轮询**：基于 macOS `kqueue`（`EVFILT_VNODE` + 水平触发 self-pipe）与 `SELECT EXISTS` 无锁预检；唯一 `signal.set_wakeup_fd` 停机协调线程配合 3s/5s 双层预算，保证 `< 100ms` 响应 `SIGTERM` 并在强退前保锁落盘。
- **最小权限 OS 写隔离（5 段 SBPL）**：统一权限裁决 `resolve_execution_policy()` + 5 段式 macOS Seatbelt 写隔离（Stage 1 基础拒绝 → Stage 2 `workspace` 项目放行 → Stage 3 `bus_and_runner_roots` 拒绝 → Stage 4 任务级最小写例外含双重断言 → Stage 5 Layer 3 控制面与凭据无条件终极拒绝）；安装仓本身允许作为 `project_root`（开发 GCmcp 自身时），由 Stage 5 锁死控制面路径（`src/`、`scripts/`、`.venv/`、`.gcmcp-*`、`~/.local/bin/gcmcp*` 及 Runner 二进制/配置）；`CodexRunner` 采用 `(policy_domain, project_root_hash)` 分桶 `CODEX_HOME` + `deny_literals` 锁定 `auth.json` 与 `config.toml`，`session_id` 强绑定 `(runner, project_root, policy_domain)` 禁止跨项目/跨权限域续聊。
- **插件化多 Agent 架构与项目级读写锁**：`RunnerAdapter` 两阶段准备协议（`plan_preparation` + `prepare_runtime_state`）统一抽象校验、最小状态白名单、命令构建、纯流式解析与错误分类，内置 `shell`、`agy` 与 `codex`；所有子进程统一经 `gate_r`/`gate_w` + `GCMCP_WORKER_CHILD=1` 受控启动；支持同项目只读多 Agent 并行盲审与写任务互斥防饥饿调度。
- **8 工具正交 MCP 契约（含受控文件引擎）**：
  - 任务与宿主命令：`run_host_command`、`enqueue_task`、`get_task_status`、`list_tasks`、`cancel_task`、`get_capabilities`；
  - 受控文件盲区补齐：`read_file_slice`（大文件分页切片读 + SHA-256 摘要）与 `patch_file_atomic`（基于 `expected_sha256` 乐观锁的原子替换补丁 + `dry_run` 预览）；采用 A5 逐级 `O_NOFOLLOW` 防符号链接穿越、8 元组临时文件指纹屏障、BSD 不可变标志检查、两步清理与崩溃恢复对账。
  - 任务创建类工具（`run_host_command`、`enqueue_task`、`read_file_slice`、`patch_file_atomic`）支持 `client_request_id` 幂等去重（File 工具额外校验 `request_digest`）。
- **离线维护启动器与安全升级**：`install.sh` 生成 2 行 POSIX 启动器与 `$BUS_DIR/bin/gcmcp*` / `~/.local/bin/gcmcp*` 软链，经 `scripts/launcher.py` 与 `scripts/maintenance_gate.py` 协同锁与结构化 `maintenance_drain` 实现离线安全切换，并硬拒绝在 Worker 子进程（`GCMCP_WORKER_CHILD=1`）内自举升级/重启。

## 快速开始

```bash
uv sync
.venv/bin/pytest -q
.venv/bin/python scripts/verify_isolation_macos.py
./install.sh
```

### 安装、升级与运维场景区分

> **前置提醒**：执行 `uv sync`、升级或任何版本变更前，请先关闭或断开驻留的 MCP 客户端（如 Gemini Desktop App），避免旧版 `gcmcp-mcp` 进程持有 `.gcmcp-maintenance.lock` 导致离线切换被拦截；同时严禁在 Worker 子进程（`GCMCP_WORKER_CHILD=1`）内执行 `./install.sh`、`gcmcp update` 或 `gcmcp restart`。

- **全新安装**：在宿主机外部终端执行 `uv sync && ./install.sh`，生成 `.gcmcp-install-id`、2 行 POSIX 启动器与 `~/.local/bin/gcmcp*` 软链并拉起 LaunchAgent。
- **Phase 2 → Phase 3 首次切换**：在宿主机外部终端先关闭驻留 MCP 客户端，再手动执行 `./install.sh` 完成旧直连二进制到启动器架构的离线切换。
- **日常代码/依赖升级**：在宿主机外部终端断开驻留 MCP 客户端后执行 `gcmcp update`（自动经 `maintenance_gate.py` 下发 `maintenance_drain`、等待排空并重建启动器与 Worker）。
- **故障恢复重启**：在宿主机外部终端执行 `gcmcp restart`（不改代码与依赖，安全排空并重启 Worker 守护进程）。

详细架构与分期实施计划见 [ARCHITECTURE.zh-CN.md](docs/ARCHITECTURE.zh-CN.md)、[PHASE1-PLAN.zh-CN.md](docs/PHASE1-PLAN.zh-CN.md)、[PHASE2-PLAN.zh-CN.md](docs/PHASE2-PLAN.zh-CN.md) 与 [PHASE3-PLAN.zh-CN.md](docs/PHASE3-PLAN.zh-CN.md)。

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
