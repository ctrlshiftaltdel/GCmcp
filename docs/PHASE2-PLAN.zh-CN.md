# GCmcp Phase 2 实施计划（Codex 盲审修订版）

> **目标**：在 Phase 1 底座之上完成核心信任边界与并发调度升级，接入 `CodexRunner`（`codex-cli 0.180.0`），实现 `agy` 与 `codex` 同项目只读并行盲审、跨轮安全续聊与完整协议级终态判定。  
> **修订依据**：本计划已吸纳本机 `codex-cli 0.180.0` 契约实测结论，以及 `gpt-6.3-astra (medium)` 独立盲审报告中的全部有效 P0/P1/P2 意见。

---

## 1. 安全边界声明与本机实测结论

### 1.1 威胁模型边界（显式声明）
- **定位**：GCmcp 是面向本机单用户开发工作流的本地 MCP 任务总线，与 Phase 1 `AgyRunner` 保持一致——**提供 OS 级文件系统写隔离（macOS Seatbelt）与最小权限运行状态隔离，不承诺多租户级断网/全盘只读保密隔离**。
- **可选轻量增强**：可在受限 SBPL 中对 `<bus_dir>/logs` 增加 `(deny file-read* ...)`，防止同机盲审任务读取其他任务日志，同时保持正常开发工具链与网络访问可用。

### 1.2 本机 `codex-cli 0.180.0` 实测契约
- **二进制与模型缓存**：`/Users/mlxzlas/.local/bin/codex`（`codex-cli 0.180.0`，`macos-aarch64`）；`~/.codex/models_cache.json` 提供可见模型列表（`visibility == "list"`）与 `supported_reasoning_levels`。
- **运行状态写入**：`~/.codex/` 只读时直接报 `PATH aliases: Operation not permitted` 与 `failed to initialize in-process app-server client: Operation not permitted`。运行期会向 `$CODEX_HOME` 写入 7+ 个带版本号 SQLite WAL 库（`state_5.sqlite`、`logs_2.sqlite`、`thread_history_1.sqlite`、`turn_metadata_1.sqlite`、`goals_1.sqlite`、`memories_1.sqlite`、`queue_1.sqlite` 及 `-wal`/`-shm`）及 `tmp/arg0-macos/`、`sessions/`、`thread-writer-locks/`、`shell_snapshots/`、`cache/`、`plugins/`、`skills/.system/`。
- **CLI 参数作用域（已实测）**：
  - 全局参数必须置于 `exec` 之前，且对 `exec` 与 `exec resume` 同时生效：`-a <never|on-request>`、`-s <read-only|workspace-write|danger-full-access>`、`-C <cwd>`。
  - `exec` / `exec resume` 专属参数置于子命令之后：`--json`、`-m <model>`、`--effort <level>`、`--skip-git-repo-check`、`--approvals-reviewer <user|auto-review>`、`--dangerously-bypass-approvals-and-sandbox`。
  - 通过 `stdin` 传 prompt（命令行末尾传 `-`）可规避 `ARG_MAX` 长度上限，且避免完整提示词写入任务日志头。
- **JSONL 事件流与 Token 字段（已实测）**：
  - `{"type":"thread.started","thread_id":"<uuid>"}`
  - `{"type":"turn.started"}`
  - `{"type":"item.started"|"item.updated"|"item.completed","item":{"id":"...","type":"agent_message"|"command_execution"|"file_change"|"mcp_tool_call"|"web_search"|"reasoning"|...}}`（最终回答带有 `type="agent_message", phase="final_answer"`）
  - `{"type":"turn.completed","usage":{"input_tokens":N,"cached_input_tokens":M,"cache_write_input_tokens":0,"output_tokens":K,"reasoning_output_tokens":R}}`（`cached_input_tokens` 为 `input_tokens` 子集，故 `total_tokens = input_tokens + output_tokens`）
  - `{"type":"error","message":"..."}` / `{"type":"turn.failed","error":{"message":"..."}}`

---

## 2. 核心设计修订（针对盲审 P0/P1/P2 闭环）

### 2.1 统一权限裁决收敛（修复 P0-3）
在 `isolation.resolve_execution_policy()` 中收敛未定义组合（fail-closed）：

| `mode` | `write_policy` | `approval_mode` | 裁决结果 |
| :--- | :--- | :--- | :--- |
| `read_only` | `""` / `readonly` | `default` | 允许，有效策略 `readonly` |
| `read_only` | `workspace` / `host` | 任意 | **拒绝** |
| `workspace` | `""` / `workspace` | `default` / `auto`（需全局开关） | 允许，有效策略 `workspace` |
| `workspace` | `readonly` | `default` | 允许，有效策略 `readonly` |
| `workspace` | `readonly` | `auto` | **拒绝**（`readonly` 禁止 `auto`） |
| `workspace` | `host` | 任意 | **拒绝**（`host` 必须显式 `mode="full"`） |
| `full` | `""` / `host` | `default` / `auto`（需全套授权） | 允许，有效策略 `host`（需 `allow_host_policy=1` + `host_allowed_roots`） |
| `full` | `readonly` / `workspace` | 任意 | **拒绝**（收敛 `full` 仅对应 `host`） |

- `CodexRunner.build_command()` 仅接受上述明确定义的合法组合，未知组合直接抛出 `IsolationError`，绝不兜底进入无沙箱分支。
- **Codex 参数映射**：
  - 受限策略（`effective_write_policy in ("readonly", "workspace")`，外层 Seatbelt 生效）：全局传 `-a never -s danger-full-access -C <cwd>`，仅关闭 Codex 内层重复 Seatbelt（避免 macOS 嵌套 `sandbox_init` 报 `EPERM`），由外层 Seatbelt 刚性裁决 `readonly` / `workspace`。
  - 宿主策略（`mode="full"` 且 `effective_write_policy="host"`，无外层 Seatbelt）：
    - `approval_mode="default"`：全局 `-s workspace-write -C <cwd>`（不擅自启用自动审核或 bypass）。
    - `approval_mode="auto"`（仅在 Worker 同时开启 `GCMCP_ALLOW_HOST_POLICY=1`、`host_allowed_roots`、`GCMCP_ALLOW_AUTO_APPROVAL=1` 时可达）：附加 `--dangerously-bypass-approvals-and-sandbox`（与 `AgyRunner` 的 `--dangerously-skip-permissions` 对称）。

### 2.2 分桶隔离 `CODEX_HOME` 与凭据/配置保护（修复 P0-1 / P0-2 / P1-2）
- 严禁放行 `~/.codex/`，严禁不同项目或不同权限域共享同一个可写 `CODEX_HOME`。
- 按 `(domain, project_root_hash)` 分桶隔离：
  ```text
  ~/.cache/gcmcp/codex-home/<restricted|host>/<sha256(real_project_root)[:16]>/
  ```
  （支持 `GCMCP_CODEX_HOME` 覆写根路径，并强制校验不得与 `<bus_dir>`、项目目录、`~/.codex` 或过宽根目录重叠。）
- **凭据与配置绑定保护**：
  - 每次初始化/启动前持有分桶初始化锁，校验并绑定 `auth.json -> ~/.codex/auth.json`、`config.toml -> ~/.codex/config.toml`（逐级校验无符号链接篡改且目标为常规文件）。
  - 扩展 `SandboxWriteSpec` 增加 `deny_literals: tuple[Path, ...] = ()`：在 `build_sbpl_profile()` 中，于放行分桶 `subpath` 之后立即追加 `(deny file-write* (literal "<bucket>/auth.json"))` 与 `(deny file-write* (literal "<bucket>/config.toml"))`，保证受限任务既无法修改 `~/.codex/` 原文件，也无法修改/覆盖分桶内的配置与认证入口。
- 同项目同权限域内的多轮任务共享同一分桶，`codex exec resume <uuid>` 天然可用且不与其他项目产生 SQLite WAL/锁竞争。

### 2.3 取消 `-o last_message.txt`，纯 JSONL 状态机（修复 P0-5 / P1-7 / P2-3 / P2-4）
- 取消 `-o <task_tmp>/last_message.txt`，彻底消除 Worker 读取任务可写临时文件的权限边界反转风险（FIFO 阻塞、符号链接重定向、超大文件 OOM）。
- `CodexStreamParser` 直接基于 JSONL 状态机提取：
  - `thread.started.thread_id` → `session_id`
  - `turn.started` → 标记 `side_effects_started = True`、`live_activity = "thinking"`
  - `item.started` / `item.completed` → 提取工具活动（`command_execution` / `file_change` / `mcp_tool_call` / `web_search`）与最终 `agent_message`（优先 `phase == "final_answer"`）
  - `turn.completed` → 标记 `terminal_state = "completed"`，提取 `usage`（`cache_read_tokens = cached_input_tokens`，`total_tokens = input_tokens + output_tokens`）
  - `turn.failed` / 终态 `error` → 标记 `terminal_state = "failed"` 并记录结构化错误消息（临时 `error` 后若出现 `turn.completed` 不覆盖成功终态）
- 扩展 `ParsedRunResult` 增加 `terminal_state`（`"completed" | "failed" | "incomplete" | None`）、`protocol_valid: bool`、`side_effects_started: bool`：
  - Worker 对声明协议终态的 Runner（如 `CodexRunner`），要求 `proc_rc == 0 AND protocol_valid AND terminal_state == "completed"` 才判 `done`；进程退出码 0 但出现 `turn.failed` 或流截断无完成事件一律判 `failed`。
- **结构化优先错误分类**：按 取消/超时 → 结构化 `turn.failed` / `error` → CLI 明确诊断 → 有界 stderr 兜底 的优先级分类，区分 `quota_exhausted`（如 `hit your usage limit`）、`rate_limited`、`auth_error`、`startup_error`、`runtime_error`。

### 2.4 项目级读写锁与会话权限域强绑定（修复 P1-1 / P1-3 / P1-4）
- **项目级读写锁**（`db.py` + `worker.py`）：
  - 将原先仅限 `shell` 的免互斥升级为通用项目级读写锁：
    - 已运行任务仅为只读任务（`mode == "read_only"` 且已通过策略校验）时，同项目新只读任务（如 `agy(read_only)` + `codex(read_only)`）可**并发执行**。
    - 任何写任务与同项目已有读/写任务**严格互斥**（等待队列为空后执行），并在调度时优先关注队头写任务防止读饥饿。
  - 为 `(runner, session_id)` 增加会话独占锁，阻止同一 `session_id` 被并发 `resume`。
- **会话绑定升级**（`db.py` + `worker.py`）：
  - `session_bindings` 增加 `policy_domain`（`restricted` / `host`）字段（兼容已有 Phase 1 SQLite 数据库原地迁移）。
  - 冲突时不再静默 `INSERT OR IGNORE`，而是显式报错回滚。
  - `CodexRunner` 强制校验 `session_id` 为标准 UUID，拒绝 thread name；续聊完成后强校验观测到的 `thread_id == requested_session_id`，不一致直接判失败且不污染绑定表。

### 2.5 Worker 执行安全增强（修复 P1-6 / P1-8 / P1-9 / P2-5）
- **stdin 传 Prompt 与日志脱敏**：`BuiltCommand` 增加 `stdin_data: str | None = None` 与 `redacted_argv: list[str] | None = None`。Worker 使用独立写入线程异步写入 `proc.stdin` 并及时关闭（与 stdout/stderr 排空并行防管道死锁）；任务日志头仅记录 `redacted_argv`。
- **有界行读取**：Worker `_pump()` 改用带单行字节上限（2 MiB）的分块/限长读取，超长行截断并继续排空至换行符，防止单条巨型 JSONL 导致 OOM；`stderr_tail` 同样按总字节（64 KiB）有界。
- **防副作用重复重试**：`worker.py` 在 `attempt` 内仅当 `classification.retryable_startup and not parsed.side_effects_started` 时才允许重试，且确保旧输出线程排空后再进入下一次重试。
- **MCP Runner 范围收敛**：`mcp_server.py` 的 `enqueue_task` 仅接受 `pool_type="agent"` 的已注册 Runner（排除 `shell`），更新工具文档说明支持 `agy` 与 `codex` 并行协同。

---

## 3. 分里程碑实施步骤

### M1：核心底座增强（`base.py`、`isolation.py`、`db.py`、`worker.py`、`mcp_server.py`）
1. `src/gcmcp/runners/base.py`：
   - `SandboxWriteSpec` 增加 `deny_literals: tuple[Path, ...] = ()`。
   - `BuiltCommand` 增加 `stdin_data: str | None = None`、`redacted_argv: list[str] | None = None`。
   - `ParsedRunResult` 增加 `terminal_state`、`protocol_valid`、`side_effects_started`。
2. `src/gcmcp/isolation.py`：
   - `resolve_execution_policy()` 收敛 `workspace+host`、`workspace+readonly+auto`、`full+workspace` 等冲突组合。
   - `build_sbpl_profile()` 支持 `runner_write_spec.deny_literals`（排在 `subpaths` 放行之后生效）。
3. `src/gcmcp/db.py`：
   - 升级 `session_bindings`（平滑 `ALTER TABLE` 兼容旧库）增加 `policy_domain` 与冲突报错。
   - 升级 `claim_next_task()` 为项目级读写锁 + 会话独占锁。
4. `src/gcmcp/worker.py`：
   - 同步项目级读写锁与会话独占锁内存态。
   - 支持 `BuiltCommand.stdin_data` 并发写入与 `redacted_argv` 日志脱敏。
   - `_pump()` 升级为单行 2 MiB 有界读取 + `stderr_tail` 64 KiB 有界。
   - 接入 `ParsedRunResult.terminal_state` / `protocol_valid` 终态判定、续聊 `session_id` 一致性校验，以及 `side_effects_started` 禁重试守卫。
5. `src/gcmcp/mcp_server.py`：
   - `enqueue_task` 限定仅允许 `agent` pool Runner，更新工具描述。

### M2：`CodexRunner` 实现与注册接入（`runners/codex.py`、`runners/__init__.py`、`cli.py`）
1. 新建 `src/gcmcp/runners/codex.py`：
   - `default_codex_bin()` / `default_codex_home_root()`（支持 `GCMCP_CODEX_BIN`、`GCMCP_CODEX_HOME`）。
   - `CodexRunner(RunnerAdapter)`：
     - `validate_task()`：校验 `prompt` 非空、`session_id` 合法 UUID、`effort` 合法枚举、`model` 无控制字符。
     - `probe_capabilities()`：探测 `codex --version` + 有界只读解析 `~/.codex/models_cache.json`（缺失/损坏降级为空模型列表而不误判不可用）。
     - `sandbox_write_spec()`：按 `(domain, project_root_hash)` 分桶准备目录、校验/绑定 `auth.json` 与 `config.toml`、返回 `subpaths=(bucket,)` + `deny_literals=(bucket/auth.json, bucket/config.toml)`。
     - `build_command()`：严格区分全局参数与子命令参数，支持新会话与 `exec resume <uuid>`，通过 `stdin_data` 传递 prompt。
     - `CodexStreamParser`：纯 JSONL 状态机（无 `-o` 辅助文件），提取 `thread_id`、`live_activity`、`agent_message`、准确 `token_usage` 与 `terminal_state`。
     - `classify_failure()`：结构化终态错误优先，区分 `quota_exhausted`、`rate_limited`、`auth_error`、`startup_error`、`runtime_error`。
2. `src/gcmcp/runners/__init__.py`：注册 `CodexRunner`，支持 `codex_bin` 注入。
3. 同步更新 `install.sh`、`README.zh-CN.md` 与 `docs/ARCHITECTURE.zh-CN.md`。

### M3：全量单元测试、E2E 回归与独立盲审
新增 `tests/test_codex_runner.py` 并补充 `tests/test_db_and_isolation.py`、`tests/test_worker_e2e.py`，覆盖以下 18 项验收场景：

| 编号 | 验收场景 | 预期结果 |
| :--- | :--- | :--- |
| T01 | `restricted` 任务尝试修改 `~/.codex/auth.json` 与 `config.toml` | Seatbelt 拒绝（`EPERM`） |
| T02 | `restricted` 任务尝试修改/覆盖分桶内 `auth.json`、`config.toml` | Seatbelt `deny_literals` 拒绝 |
| T03 | 项目 A 的 Codex 任务尝试写入项目 B 的分桶 `CODEX_HOME` | Seatbelt 拒绝 |
| T04 | `restricted` 分桶与 `host` 分桶路径隔离 | 物理分桶互不重叠 |
| T05 | `GCMCP_CODEX_HOME` 与 `<bus_dir>`、项目根目录、`~/.codex` 重叠 | fail-closed 拒绝 |
| T06 | `mode="workspace" + write_policy="host"` 与 `mode="full" + write_policy="workspace"` | `IsolationError` 拒绝 |
| T07 | `readonly + auto` 所有等价组合（含 `workspace + readonly + auto`） | `IsolationError` 拒绝 |
| T08 | 新会话与 `exec resume` 的 CLI 参数作用域与 `stdin` 传 prompt | 全局参数在 `exec` 前、无 prompt 泄露进日志 |
| T09 | 同项目双只读 Agent（`agy` + `codex`）并发调度 | 真正并行执行 |
| T10 | 同项目只读 Agent 与写任务并发调度 | 严格读写互斥（写等读、读等写） |
| T11 | 同一 `session_id` 并发 `resume` | 会话锁串行化不并发冲突 |
| T12 | `resume` 返回不同 `thread_id` 或传入非 UUID `session_id` | 判失败且不污染 `session_bindings` |
| T13 | 跨权限域续聊（`restricted` -> `host` 或反向） | `session_bindings` 拒绝 |
| T14 | 单行超 2 MiB JSONL / 无换行巨量输出 / 巨量 stderr | 内存有界且不死锁 |
| T15 | 退出码为 0 但流内 `turn.failed` 或缺失 `turn.completed` | 判 `failed`（不误判 `done`） |
| T16 | `turn.started` 后发生错误（即使文本像启动错误） | 禁止自动重试（防副作用重复执行） |
| T17 | Token 用量统计（含 `cached_input_tokens`）与错误分类（`quota_exhausted` vs `rate_limited`） | `total = input + output` 且分类准确 |
| T18 | 本机真实 `codex --version` / `probe_capabilities` / Seatbelt 下隔离运行与全量 `pytest` | 全部通过，`gcmcp doctor` 识别 `codex` |

完成全部编码与测试后，使用独立模型（`agy` Claude/Gemini 或 `codex`）做代码级独立盲审，清零全部 P0/P1 并复测通过后收口 Phase 2。
