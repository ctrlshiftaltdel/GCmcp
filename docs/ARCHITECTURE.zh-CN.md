# GCmcp 架构设计文档（M0 收敛版）

> **定位**：面向 Gemini Desktop App（macOS）的通用本地 MCP 任务总线与宿主执行底座。  
> **目标**：在保证 OS 级最小权限写隔离、完整任务生命周期与零高频轮询的前提下，统一承载沙箱外确定性命令执行、受控宿主文件盲区操作，以及多外部 Agent（`agy`、`codex`、`opencode` 等）的异步并发调度、独立盲审与交叉论证。

## 1. 设计目标、兼容定位与系统边界

### 1.1 核心目标与兼容定位
- **功能等价率 100%，不做旧版 `agy-bus` MCP 接口兼容**：完整继承 `agy-bus` 的全部底层能力（SQLite WAL 队列、同项目串行 / 跨项目并发、只读白名单免互斥、双线程池隔离、macOS Seatbelt fail-closed 写隔离、进程树清理、日志分页、A1–A6 安全加固、8 个 CLI 运维子命令与 launchd 托管），但**明确放弃旧版 MCP 工具名与历史参数别名**（不保留 `get_agy_capabilities`、`agy://capabilities`、`conversation_id`、`skip_permissions`、`use_sandbox`、`extra_args` 等历史透传口子），采用干净、正交、可审计的 GCmcp v1 契约。
- **原生事件驱动与低功耗**：内置 `kqueue` + 水平触发 self-pipe + `KQ_FILTER_SIGNAL` / `set_wakeup_fd` + 无锁预检，彻底淘汰 `0.2s` 高频轮询，同时保证 `kqueue` 与 `poll` 降级模式下均具备 `< 100ms` 的 `SIGTERM` 感知能力。
- **最小权限隔离与插件化**：通过完整的 `RunnerAdapter`（含校验、流式解析、错误分类、最小写入白名单）抹平不同 CLI Agent 差异；通过声明式最小状态路径放行，解决 `agy` 续聊失效与 35s 重试空耗问题，同时严守全局配置与认证凭据只读红线。
- **数据目录本地化约束**：独立数据目录 `~/.gcmcp/` 与独立 LaunchAgent `com.local.gcmcp.worker`，明确要求 SQLite WAL 数据目录位于本地文件系统（启动时检测并拒绝/告警 SMB/NFS，避免跨网盘 WAL 损坏）。

### 1.2 显式非目标
- **不做通用全盘文件读写器**：Gemini Desktop 原生已提供 Connected Folders 读写；GCmcp 的文件工具（Phase 3）仅覆盖原生工具盲区（`allowed_roots` 白名单内的跨项目只读、大文件分页切片、受控原子补丁）。
- **不在守护进程内写重型多 Agent 工作流引擎**：编排与裁决大脑留在 Gemini APP 侧；GCmcp 保持纯粹、可观测的异步并行总线，仅提供轻量的 `group_id` / `parent_task_id` 关联字段。
- **严控 MCP 工具数量**：共 **8 个正交核心工具**（6 个任务/能力工具 + 2 个受控文件工具），通过 `runner` 参数与独立 `file_tasks` 引擎分发。

## 2. 总体分层架构

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                    Gemini Desktop App (macOS Sandbox)                   │
│             编排大脑：规划 / 派发 / 交叉论证 / 独立盲审裁决              │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ stdio (GCmcp v1 MCP Protocol)
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                      Layer 1: MCP Facade (gcmcp-mcp)                    │
│   8 正交工具 · 严格 Pydantic 校验 · 幂等去重 · 日志/文件切片 · wait<=15 │
└───────────────┬───────────────────────────────────┬─────────────────────┘
                │ SQLite WAL (本地 FS bus.db)        │ pwrite 1B (wake)
                ▼                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                  ~/.gcmcp/ (本地受信任边界目录，0700)                    │
│  bus.db · wake · worker.lock · capabilities.json · logs/ · task_tmp/    │
└───────────────┬───────────────────────────────────┬─────────────────────┘
                │ 无锁 SELECT EXISTS + BEGIN IMM    │ EVFILT_VNODE
                ▼                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                Layer 2: Host Worker Daemon (gcmcp-worker)               │
│  ┌─────────────────────┐  ┌─────────────────────┐  ┌─────────────────┐  │
│  │   WakeWatcher       │  │  Scheduler & Pools  │  │ 独立后台线程     │  │
│  │  kqueue + self-pipe │  │  shell_pool (独立)   │  │ Heartbeat (快)   │  │
│  │  poll 也用 pipe 唤醒 │  │  agent_pool (并发)   │  │ Probe/Prune (慢) │  │
│  └─────────────────────┘  └──────────┬──────────┘  └─────────────────┘  │
│                                      │                                  │
│  ┌───────────────────────────────────▼───────────────────────────────┐  │
│  │       Layer 3: Policy Resolver, Isolation & Lifecycle Engine      │  │
│  │  resolve_execution_policy() 单一裁决 · Seatbelt 最小权限 SBPL      │  │
│  │  DB 终态先提交 → 释放锁 → 唤醒 · 崩溃恢复 · 4 阶段优雅停机          │  │
│  └───────────────────────────────────┬───────────────────────────────┘  │
│                                      │                                  │
│  ┌───────────────────────────────────▼───────────────────────────────┐  │
│  │              Layer 4: Runner Plugin Layer (runners/)              │  │
│  │  RunnerRegistry -> ShellRunner | AgyRunner | CodexRunner | ...    │  │
│  └───────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
```

## 3. 核心模块设计

### 3.1 统一权限裁决与最小隔离模型（`isolation.py`）

#### 3.1.1 单一权限裁决函数：`resolve_execution_policy(task, worker_config, runner)`
彻底拆分**执行模式（`mode`）**、**OS 写策略（`write_policy`）**、**自动审批策略（`approval_mode`）**与**Shell 免互斥提示（`read_only`）**四个正交概念，由 Worker 侧单一函数集中裁决（fail-closed）：

| 维度 | 取值 | 裁决硬约束 |
| :--- | :--- | :--- |
| `mode` | `read_only` / `workspace` / `full` | `mode="read_only"` **强制**收敛 `effective_write_policy="readonly"`；若调用方同时传 `write_policy="workspace"` 或 `"host"`，**直接拒绝执行**（不静默放宽） |
| `write_policy` | `""` / `readonly` / `workspace` / `host` | 缺省由 `mode` 与 Worker `default_policy` 推导；严禁超过 `worker_config.max_policy`；`full` / `host` 必须同时满足 `allow_host_policy=True` 且命中 `host_allowed_roots` |
| `approval_mode`（仅 Agent） | `default` / `auto` | 独立于 OS 写隔离；即使 `approval_mode="auto"`，仍受 `effective_write_policy` 的 Seatbelt 硬限制，Runner 不得自行扩大已裁决写权限 |
| Shell `read_only` 提示 | `bool` | 仅用于调度免互斥判断；**只有通过只读白名单校验且 `effective_write_policy == "readonly"` 时**才允许免互斥并行；若未通过校验或要求写权限，自动降级为同项目串行（`read_only_downgraded=True`） |

#### 3.1.2 最小权限目录矩阵（解决 P0-1）

| 目录 / 文件类型 | `readonly` | `workspace` | `host` |
| :--- | :--- | :--- | :--- |
| 目标项目代码（`project_root`） | **禁写** | 可写 | 可写 |
| 当前任务私有临时目录（`<bus_dir>/task_tmp/<task_id>`） | 可写 | 可写 | 可写 |
| Runner 最小必需会话/缓存状态路径（`SandboxWriteSpec`） | 受控最小可写 | 受控最小可写 | 可写 |
| Agent 全局配置（如 `settings.json`、`config.toml`） | **禁写** | **禁写** | 宿主权限 |
| Agent 认证凭据与可执行插件目录（`bin/`、`builtin/`、`daemon/`、`auth`） | **禁写** | **禁写** | 宿主权限 |
| Worker 控制目录（`<bus_dir>`，除本任务 `task_tmp`） | **禁写** | **禁写** | 宿主权限 |
| 其他项目代码 | **禁写** | **禁写** | 宿主权限 |

- **本机 `agy 1.6.4` 实测最小写入集合**：
  - 放行子目录（`subpath`）：`~/.gemini/antigravity-cli/conversations`、`~/.gemini/antigravity-cli/brain`、`~/.gemini/antigravity-cli/cache`；
  - 放行精确文件（`literal`）：`~/.gemini/antigravity-cli/conversation_summaries.db` 及其 SQLite 伴生文件（`-wal` / `-shm` / `-journal`）；
  - 日志重定向：通过 `agy --log-file <task_tmp>/agy.log` 重定向至任务私有临时目录，无需放行 `~/.gemini/antigravity-cli/log/`；
  - **明确禁写**：`~/.gemini/antigravity-cli/settings.json`、`bin/`、`builtin/`、`plugin_cli_shims/`、`daemon/`、`updater/`、`history.jsonl`、`installation_id`、`jetski_state.pbtxt`。
- **Phase 2 `codex-cli 0.180.0` 分桶隔离（已实现）**：通过 `CODEX_HOME` 指向按 `(policy_domain, project_root_hash)` 分桶的独立状态目录（默认 `~/.cache/gcmcp/codex-home/<policy_domain>/<project_hash>`，其中 `project_hash` 为规范化项目路径比较键的 SHA-256 前 16 位十六进制字符），**绝不放行整个 `~/.codex/`**；在受限策略（`readonly` / `workspace`）下以 SBPL `deny_literals` 始终锁定桶内 `auth.json` 与 `config.toml` 只读（且当源目录 `~/.codex` 存在且非符号链接时同步锁定源目录对应文件；`host` 策略仍使用独立分桶，但不启用外层 SBPL）。
- **跨项目 / 跨权限域续聊防护**：`session_bindings` 以 `session_id` 为主键，强绑定 `(runner, project_root, policy_domain)`（`readonly` / `workspace` 共享 `restricted` 域，`host` 为独立 `host` 域）；允许对无歧义历史任务记录回填绑定，未知或冲突绑定默认拒绝续聊（fail-closed）。
- **5 段 SBPL 编译器与 `ProtectedPaths` 执行闭包（Phase 3）**：SBPL 编译严格按 5 段确定性顺序输出：Stage 1 基础默认拒绝与设备节点放行 → Stage 2 `project_root` 工作区写放行（仅 `workspace` 策略） → Stage 3 `bus_and_runner_roots` 拒绝（位于 `project_root` 之后） → Stage 4 任务级最小写例外（`task_tmp`、`SandboxWriteSpec`、必要缓存，附双重断言） → Stage 5 Layer 3 控制面与凭据无条件终极拒绝（无 `project_root` 豁免）。`project_root` 与 `bus_and_runner_roots` 或 Runner 二进制重叠时硬拒绝；安装仓本身允许作为 `project_root`，但其中控制面路径（`src/`、`scripts/`、`.venv/`、`.gcmcp-*`、`~/.local/bin/gcmcp*` 等）由 Stage 5 强制只读；所有子进程统一经 `gate_r`/`gate_w` + `os.execvp` 启动并注入 `GCMCP_WORKER_CHILD=1`。

#### 3.1.3 沙盒已知限制与排错（SSH `ControlMaster`）
- **冲突原因**：在 `readonly` / `workspace` 写隔离下，Seatbelt 严守安全边界，**绝不放宽** `~/.ssh/`（含私钥与配置）及共享 `/tmp/` 的写入与 Unix socket 绑定权限。若宿主机 `~/.ssh/config` 启用了 `ControlMaster auto` 且 `ControlPath` 指向 `~/.ssh/` 或 `/tmp/`，`ssh`（常见 exit 255）或 `git` over SSH（常见 exit 128）会因 `unix_listener: cannot bind ... Operation not permitted` 失败。此外，OpenSSH `ControlPath` 不展开裸 `$TMPDIR`（现代版本需 `${TMPDIR}` 语法），且 `ControlPersist` 常驻后台 mux 进程与单任务进程组回收模型冲突。
- **推荐用法**：对 Agent 使用的 Host 关闭 `ControlMaster`；或在命令中显式传入 `-o ControlMaster=no -o ControlPath=none`（彻底禁用复用，避免连接已有 master socket）；对 `git` over SSH 设置 `GIT_SSH_COMMAND="ssh -o ControlMaster=no -o ControlPath=none"`。
- **轻量诊断提示**：`ShellRunner` 在命令非零退出且 `stderr` 同一行同时包含 `unix_listener: cannot bind` 与 `Operation not permitted` 时，会在摘要末尾附加 `-o ControlMaster=no -o ControlPath=none` / `GIT_SSH_COMMAND` 排错提示（不改变退出码、不放宽沙盒权限）。

---

### 3.2 任务生命周期、完成顺序与崩溃恢复（`db.py` + `worker.py`）

#### 3.2.1 严格完成顺序（解决 P0-3）
由于 `claim_next_task()` 会查询数据库中 `status='running'` 的记录构建项目互斥集合，完成路径必须严格锁定为：

```text
1. 子进程退出并回收进程组（含私有 task_tmp 清理）
   ↓
2. 数据库提交任务终态（done / failed / cancelled）
   - 若遇瞬态 SQLITE_BUSY / I/O 错：有限次指数退避重试（如 5 次，总计 <= 2s）
   - 若仍提交失败：记录严重告警、将 task_id 加入内存 _terminal_fallback_ids 并在心跳/主循环补提交，
     防止项目互斥锁永久死锁
   ↓
3. 释放内存项目互斥锁 _busy_cwds.discard(mutex_key)（最内层 finally 保障）
   ↓
4. 锁外调用 watcher.notify_internal()  ← 第一次唤醒：此时 DB 已非 running，同项目排队任务立即可领
   ↓
5. 非关键收尾（写日志 footer、可选桌面通知 osascript 等，任何异常不影响终态与锁）
   ↓
6. _on_done 回调释放线程池槽位 pool.discard(fut)
   ↓
7. 锁外调用 watcher.notify_internal()  ← 第二次唤醒：释放并发槽位给其他项目排队任务
```

#### 3.2.2 取消路径（解决 P1-6）
- 对 `pending` / `pending_isolated` 任务：`cancel_task()` 在事务内直接置为 `cancelled`，无需唤醒 Worker。
- 对 `running` 任务：`cancel_task()` 提交 `cancel_requested = 1` 后，在事务外调用 `signal_wake(bus_dir)`；Worker 主循环被唤醒后扫描新标记取消的活跃任务并立即置位其专属 `cancel_event`（将取消响应从 `0.2s` 压缩至 `< 10ms`），执行线程立即触发进程组终止。

#### 3.2.3 Worker 崩溃恢复（解决 P1-2）
Worker 启动并获取单实例 `worker.lock` 后、进入主循环前执行一次 `recover_orphaned_tasks()`：
1. 查询所有残留 `status = 'running'` 的任务；
2. 若记录了 `worker_pid` / `child_pgid` 且确认非当前 Worker 存活进程组，按需清理孤儿进程组（仅清理属于本总线启动的受控进程组，校验进程存活与启动时间防 PID 复用误杀）；
3. 原子更新这些残留任务为 `status = 'failed'`、`summary = '[crash_recovery] Worker terminated unexpectedly while task was running'`，清理残留 `task_tmp/<task_id>`，确保重启后不会重复执行或永久阻塞同项目新任务。

#### 3.2.4 幂等去重（解决 P1-9）
`enqueue_task` 与 `run_host_command` 支持可选参数 `client_request_id: str | None`：
- `tasks` 表增加 `client_request_id TEXT` 字段及部分唯一索引 `CREATE UNIQUE INDEX idx_tasks_client_request_id ON tasks(client_request_id) WHERE client_request_id IS NOT NULL;`；
- MCP 客户端因超时重试提交相同 `client_request_id` 时，直接返回已存在的 `task_id` 与当前状态（`deduplicated: true`），避免重复执行写操作或重复消耗 Agent token。

---

### 3.3 事件驱动唤醒与 4 阶段优雅停机（`wake.py`）

#### 3.3.1 唤醒文件安全打开（`signal_wake`）
- `dir_fd = os.open(bus_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)`
- `fd = os.open("wake", O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600, dir_fd=dir_fd)`
- `fstat(fd)` 校验：`S_ISREG`、`st_nlink == 1`、`st_uid == os.geteuid()`、`st_size <= 1`
- `os.pwrite(fd, b"1", 0)`，且必须在 `with _db_conn` 事务完全 `COMMIT` 退出后调用。

#### 3.3.2 统一的信号可唤醒等待机制（解决 P0-1 / P0-3 / P0-4）
- **`kqueue` 模式（macOS 默认）**：
  - `wake_fd`：`O_EVTONLY | O_NOFOLLOW | O_CLOEXEC`，注册 `KQ_FILTER_VNODE`（`EV_ADD | EV_CLEAR`，`NOTE_WRITE | ATTRIB | EXTEND | DELETE | RENAME | LINK | REVOKE`）；每次唤醒查库前比对 `fstatat` `(st_dev, st_ino)`，不一致则重挂，重挂失败降级 `poll`。
  - `pipe_r`（非阻塞 `O_CLOEXEC`）：注册 `KQ_FILTER_READ`（**水平触发**，不加 `EV_CLEAR`），`drain()` 读至 `BlockingIOError`，`notify_internal()` 忽略 `EAGAIN`。
  - 信号：注册 `KQ_FILTER_SIGNAL` 监听 `SIGTERM` / `SIGINT`（handler 仅设 `bool` 标志，绝不在 handler 中碰 `Event` 或 `logger`）。
  - 启动时执行 200ms 自写自收自检，失败自动降级 `poll`。
- **`poll` 降级模式（解决 GPT 实测阻塞缺陷）**：
  - **不使用 `threading.Event.wait()`**，而是同样持有非阻塞 self-pipe `(pipe_r, pipe_w)` 并注册 `signal.set_wakeup_fd(pipe_w, warn_on_full_buffer=False)`，等待调用 `select.select([pipe_r], [], [], timeout)`；
  - 内部唤醒写 `pipe_w`，`SIGTERM` 到达时由内核直接写入 `pipe_w` 在 `~50ms` 内打断 `select()`，无需等兜底超时结束。
- **独立后台维护线程（解决 P0-4 & P1-5）**：
  - **心跳线程（轻量）**：每 `heartbeat_interval`（20s）原子更新 `capabilities.json` 中的 `worker_pid` 与 `heartbeat_ts`，不受慢 CLI 探测影响；
  - **能力探测与裁剪线程（慢路径）**：后台异步探测各 Runner 版本/模型，失败采用指数退避（`5s -> 15s -> 60s`），支持 `_invalidate_capabilities_cache()` 主动唤醒；
  - 主循环 `wait_timeout` 钳位在 `[0.05, fallback_scan_seconds]`（默认 `5.0s`），DB 异常短退避 `0.2s -> 5.0s`。

#### 3.3.3 4 阶段优雅停机 SLA 与 fd 关闭顺序（解决 P0-3 & P0-4）

| 停机阶段 | 目标上限 | 行为 |
| :--- | :--- | :--- |
| 1. 感知 `SIGTERM` 并停止领取新任务 | `< 100ms` | 主循环立刻退出等待、置 `_shutdown`、不再调用 `claim_next_task` |
| 2. 向所有活跃子进程组发送 `SIGTERM` | `< 200ms` | 遍历活跃任务触发 `cancel_event` 并向进程组发 `SIGTERM` |
| 3. 优雅清理宽限期 | `<= 3.0s` | 等待子进程自行退出、提交 DB 终态、清理私有 `task_tmp` |
| 4. 强制终止与资源回收 | 总计 `< 5.0s` | 超时子进程组发 `SIGKILL` → `ThreadPoolExecutor` 全部 join → 解除信号绑定 / `set_wakeup_fd(-1)` → 置 `_closed=True` → 关闭 `kq`/`wake_fd`/`pipe_r`/`pipe_w` |

---

### 3.4 完整 `RunnerAdapter` 插件抽象层（`runners/`，解决 P1-4 & P1-7）

```python
@dataclass(frozen=True)
class SandboxWriteSpec:
    subpaths: tuple[Path, ...] = ()       # 允许写入的最小子目录
    literals: tuple[Path, ...] = ()       # 允许写入的精确文件（如 SQLite DB + wal/shm/journal）
    deny_literals: tuple[Path, ...] = ()  # 位于 subpaths 之后的显式拒绝文件（如分桶 auth.json / config.toml）

@dataclass(frozen=True)
class SymlinkOp:
    link_path: Path
    target_path: Path
    source_dev: int | None = None
    source_ino: int | None = None

@dataclass(frozen=True)
class RunnerPreparationPlan:
    prep_mkdir_dirs: tuple[Path, ...] = ()
    prep_chmod_dirs: tuple[tuple[Path, int], ...] = ()
    prep_lock_files: tuple[Path, ...] = ()
    prep_write_files: tuple[Path, ...] = ()
    prep_symlinks: tuple[SymlinkOp, ...] = ()
    prep_stale_unlink_entries: tuple[Path, ...] = ()
    sandbox_write_spec: SandboxWriteSpec = field(default_factory=SandboxWriteSpec)
    sensitive_paths: tuple[Path, ...] = ()
    child_env: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    bucket_path: Path | None = None
    codex_source_dir: Path | None = None

class StreamEventParser(Protocol):
    def feed_line(self, line: str, *, stream: Literal["stdout", "stderr"]) -> StreamUpdate:
        """增量解析单行输出，实时提取 live_activity、session_id、denied_actions、quota/error 信号。"""

    def finalize(
        self,
        *,
        exit_code: int | None,
        aux_files: dict[str, Path],
        prefer_error: bool = False,
    ) -> ParsedRunResult:
        """汇总最终 summary、token_usage、session_id、denied_actions。"""

@runtime_checkable
class RunnerAdapter(Protocol):
    name: str
    pool_type: PoolType

    def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
        """探测 CLI 可用性、版本、支持的模型与特性（绝不抛未捕获异常）。"""

    def create_stream_parser(self) -> StreamEventParser:
        """为每次任务执行创建独立的增量流解析器，供 Worker 实时更新 live_activity 与空闲检测。"""

    def classify_failure(
        self,
        *,
        exit_code: int | None,
        parsed: ParsedRunResult,
        stderr_tail: str,
    ) -> FailureClassification:
        """统一分类失败原因（quota_exhausted / auth_error / startup_error / timeout / policy_denied / runtime_error）。"""

    def sensitive_paths(self, env: Mapping[str, str]) -> tuple[Path, ...]:
        """声明 Runner 自身控制面、状态与凭据敏感路径，纳入 ProtectedPaths 保护。"""

    def validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None:
        """执行前参数与能力校验（不合法直接抛出 ValueError / IsolationError）。"""

    def plan_preparation(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        env: Mapping[str, str],
    ) -> RunnerPreparationPlan:
        """无副作用计算两阶段准备计划、最小 SandboxWriteSpec 与脱敏 child_env。"""

    def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
        """按 plan 落地运行态目录与符号链接（桶锁内重验，fail-closed）。"""

    def build_command(
        self,
        task: TaskSpec,
        policy: ResolvedExecutionPolicy,
        task_tmp_dir: Path,
        plan: RunnerPreparationPlan,
    ) -> BuiltCommand:
        """结合 plan 映射为精确的 argv、env_overrides 与辅助输出文件路径。"""
```

#### 实测校准后的 CLI 参数映射表（解决 P1-7）

| 统一字段 | `shell`（Phase 1） | `agy 1.6.4`（Phase 1，已实测） | `codex-cli 0.180.0`（Phase 2，已实测） |
| :--- | :--- | :--- | :--- |
| `mode="read_only"` | 白名单校验通过 + OS `readonly`（直接 `argv`，无 `bash -lc`） | `--mode plan --output-format stream-json -p` + OS `readonly` | `codex -a never -s danger-full-access -C <cwd> exec --json --skip-git-repo-check -`（prompt 经 stdin，外层 OS `readonly` 隔离，禁用嵌套 Seatbelt） |
| `mode="workspace"` | `/bin/bash -lc` + OS `effective_write_policy`（`workspace` 或 `readonly`） | `--mode accept-edits --output-format stream-json -p` + OS `effective_write_policy` | `codex -a never -s danger-full-access -C <cwd> exec --json --skip-git-repo-check -`（prompt 经 stdin，外层按 `effective_write_policy` 施加 `workspace` 或 `readonly` 隔离，禁用嵌套 Seatbelt） |
| `mode="full"` | 需 `host` 授权 | `--mode auto`（仅当授权 `approval_mode="auto"` 可附加 `--dangerously-skip-permissions`） | 需显式 `host` 授权；`approval_mode="default"` 走 `codex -s workspace-write -C <cwd> exec --json --skip-git-repo-check -`；`approval_mode="auto"` 替换为 `codex -C <cwd> exec --json --skip-git-repo-check --dangerously-bypass-approvals-and-sandbox -`（不带 `-s workspace-write`） |
| `model` / `effort` | N/A | `--model <m> --effort <none\|low\|medium\|high\|xhigh\|max>` | `-m <m> --effort <none\|minimal\|low\|medium\|high\|xhigh\|max\|ultra\|persistent>` |
| `session_id` 续聊 | N/A | `--resume <session_id>`（校验绑定 `(runner, project_root, policy_domain)`） | `codex <global_flags> exec resume --json --skip-git-repo-check <uuid> -`（强校验 UUID 且绑定 `(runner, project_root, policy_domain)`） |
| 日志与辅助输出 | stdout/stderr | `--log-file <task_tmp>/agy.log` | 纯 JSONL stdout 有限状态机 + stdin 传 prompt（无 `-o last_message.txt`；运行态写入分桶 `CODEX_HOME`） |

---

### 3.5 GCmcp v1 MCP 工具面（`mcp_server.py`）

严控 **8 个正交核心工具**，默认 `wait_seconds=10`、硬上限 `15`（避开 Gemini Desktop `CLIENT_TIMEOUT`）：

1. **`run_host_command`**：宿主机确定性 Shell 执行（0 token），支持 `command`, `cwd`, `read_only`（调度免互斥提示，校验通过时同步强制 OS `readonly`）, `write_policy`, `timeout_seconds`, `wait_seconds`, `client_request_id`。
2. **`enqueue_task`**：投递异步 Agent 任务，支持 `runner`（默认 `agy`）, `prompt`, `cwd`, `mode`（`read_only` / `workspace` / `full`）, `write_policy`, `approval_mode`（`default` / `auto`）, `model`, `effort`, `session_id`, `group_id`, `parent_task_id`, `timeout_seconds`, `client_request_id`。
3. **`get_task_status`**：查询状态、实时 `live_activity`、结构化结果（含 `file_result` 与独立 `cleanup_status` 投影）与日志切片，支持 `task_id`, `wait_seconds`, `include_log_tail`, `tail_lines`, `log_start_line`, `log_limit_lines`。
4. **`list_tasks`**：按 `status`、`runner`、`group_id` 列出近期任务。
5. **`cancel_task`**：取消 `pending` 或 `running` 任务（运行中任务经 `wake` + `cancel_event` 快速终止；`committing` 阶段的原子替换补丁拒绝取消）。
6. **`get_capabilities`**：查询 Worker 心跳存活、`wake_mode`、隔离策略、`file_tools` 就绪状态、`install_instance_id` 及全部已注册 Runner 的可用性、版本与模型列表。
7. **`read_file_slice`**：受控大文件分页切片读，支持 `path`、`start_line`、`max_lines`、`max_bytes`、`cursor`、`timeout_seconds`、`wait_seconds`、`client_request_id`，返回严格 UTF-8 切片、分页游标与整文件 SHA-256。
8. **`patch_file_atomic`**：受控原子替换补丁，要求 `expected_sha256` 乐观锁与严格结构化 `edits`（`old_text`/`new_text`/`expected_occurrences`），支持 `dry_run` diff 预览、`timeout_seconds`、`wait_seconds`、`client_request_id`。

### 3.6 受控文件引擎与离线维护体系（Phase 3）

- **零 I/O 事务与后台 Presolve**：`read_file_slice` / `patch_file_atomic` 入队时写入 `tasks` + `file_tasks`（`file_state='queued'`、`mutex_key=NULL`）并做 `request_digest` 严格幂等校验；Worker 单实例 `presolve_executor` 在事务外完成 A5 逐级 `O_NOFOLLOW` 打开、白名单根目录校验与 `mutex_key` 冻结后双表 CAS 推进至 `ready`，未冻结的写任务在 `claim_next_task()` 中触发保守 FIFO 水位屏障。
- **原子替换与崩溃恢复**：`patch_file_atomic` 逐级验证目录与普通文件、拒绝 BSD `UF_IMMUTABLE`/`SF_IMMUTABLE` 标志、写入同目录临时文件并持久化 8 元组指纹后通过双表 CAS 进入 `committing`（`_entering_committing` 仲裁表保障停机/提交无竞态），随后 `os.replace` + `fsync` 目录并执行两步清理。Worker 启动时由 `recover_file_tasks()` 独立恢复 `reading`/`dry_running`/`preparing`/`committing` 残留任务并校验 8 元组后清理或标记 `skipped_unverified` / `outcome_unknown`。
- **离线维护启动器（`launcher.py` + `maintenance_gate.py`）**：`install.sh` 写入 `.gcmcp-install-id`、2 行 POSIX 启动器与 `~/.local/bin/gcmcp*` 软链；升级/重启经 `maintenance_gate.py` 持有维护锁、下发结构化 `maintenance_drain` 并由启动器传递锁 FD（子进程入口调用 `adopt_maintenance_lock_fd()` 设 `FD_CLOEXEC`），严禁在 `GCMCP_WORKER_CHILD=1` 环境内自举维护。版本变更与 `uv sync` 前需先关闭/断开驻留 MCP 客户端，区分全新安装（`./install.sh`）、Phase 2→3 首次切换（外部终端 `./install.sh`）、日常升级（`gcmcp update`）与故障恢复重启（`gcmcp restart`）。

---

## 4. 三期演进路线

| 阶段 | 核心交付 | 验收门槛 |
| :--- | :--- | :--- |
| **Phase 1（底座 + 100% 功能等价）** | `gcmcp` 核心 + `ShellRunner` + `AgyRunner` + `kqueue`/`poll` 双模式信号唤醒 + 最小权限隔离 + 崩溃恢复 + 幂等去重 + 18 项专项测试 + LaunchAgent | 全量单测与故障注入测试通过；`agy` 在 `readonly`/`workspace` 下可续聊、无 35s 重试且全局配置不可写；按安全切换流程接管 |
| **Phase 2（多 Agent 扩展）** | 接入 `CodexRunner`（实测 `codex-cli 0.180.0` 最小状态目录与 `exec resume` 组合），预留 `OpenCodeRunner` 骨架 | 支持 Gemini 并行派发 `agy` + `codex` 交叉论证，无 PATH alias 报错且 `config.toml`/凭据不可写 |
| **Phase 3（受控文件盲区补齐）** | `file_ops.py`（`read_file_slice` / `patch_file_atomic`）+ 5 段 SBPL 与 `ProtectedPaths` 执行闭包 + 3 阶段零 I/O 迁移 + 唯一 `set_wakeup_fd` 停机协调 + 离线维护启动器 | 全量 114+ 项单测/E2E/迁移测试通过；A5 防符号链接、8 元组指纹恢复、双表 CAS 与离线切换全链路验收闭环 |
