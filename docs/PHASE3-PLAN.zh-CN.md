# GCmcp Phase 3 设计方案（R33）：受控文件盲区补齐

> **依据**：`docs/ARCHITECTURE.zh-CN.md` §1.2、§3.1–3.5、§4（Phase 3：在 `allowed_roots` 边界内按痛点补充轻量文件切片 / 原子 patch 工具，不与 Connected Folders 冲突，严格遵守 `allowed_roots` 与 A5 防符号链接规范）。  
> **定位**：保持单用户本地总线、离线维护升级与新增 `<= 2` 个正交 MCP 工具的精简架构，在可兑现的 POSIX/SQLite/FastMCP 边界内闭合控制平面执行依赖、全 Runner 身份重验、受监督子进程启停、有界停机、两步幂等恢复及全入口离线维护协议。

---

## 1. 定位、工具边界与显式非目标

### 1.1 工具面收敛（严守新增 `<= 2` 个正交 MCP 工具）
当前 `src/gcmcp/mcp_server.py` 注册 6 个工具：`run_host_command`、`enqueue_task`、`get_task_status`、`list_tasks`、`cancel_task`、`get_capabilities`。

Phase 3 仅新增 **2 个正交工具**（总计 8 个）：
1. **`read_file_slice`**：在 `allowed_roots` 边界内按行范围或续读游标读取受控普通文本文件切片，返回内容、全文件 `sha256`、`eof` 与 `next_cursor`（0 LLM token、无外部子进程）。
2. **`patch_file_atomic`**：在 `allowed_roots` 边界内对受控普通文本文件执行基于 `expected_sha256` 条件校验的精确多段替换，支持 `dry_run` 预览与原子落盘（`os.replace` + 父目录 `fsync`）。

状态查询、列表、取消与能力探测复用现有 `get_task_status`、`list_tasks`、`cancel_task`、`get_capabilities`。

### 1.2 与 Gemini Desktop Connected Folders 的边界
- **默认分工约定**：对 Gemini Desktop 已连接的本地目录优先使用客户端原生文件工具；GCmcp 文件工具用于补齐原生盲区（`allowed_roots` 内跨项目只读切片、大文件分页读取与校验和获取、与同项目 Agent/Shell 写任务互斥的 `expected_sha256` 原子补丁）。
- **边界诚实声明**：Worker 无法读取客户端实时 Connected Folders 列表；优先使用顺序通过工具描述约定，硬访问边界完全由 Worker 本地 `IsolationConfig`、控制平面保护集合与 A5 规则强制执行。

### 1.3 显式非目标
- **单活跃总线与统一离线维护升级**：沿用单活跃总线（默认 `~/.gcmcp` 或显式 `GCMCP_BUS_DIR`）与每总线 `worker.lock`；不提供在线热升级、自动降级回滚、跨总线在线迁移，也不支持新旧版本 `gcmcp-mcp` 与 `gcmcp-worker` 混布。离线升级边界由 §5.2 独立可信启动器与统一维护协调器兑现。
- **不做通用全盘文件管理**：不支持目录遍历、新建/删除/重命名文件、二进制编辑、跨文件原子事务，文件工具永不提升至 `host` 写策略。

---

## 2. MCP 工具契约、原始参数严格校验与完整响应 Schema

### 2.1 FastMCP 原始参数严格校验与依赖锁定
- 在 `pyproject.toml` 将 MCP SDK 依赖下限锁定为 **`mcp>=1.30.0,<2.0.0`**（对齐当前 `uv.lock` 已验证的 1.30.0 `FastMCP` 内部机制）；
- 针对 `func_metadata.pre_parse_json()` 会将 `"null"` 转为 `None`、解析 JSON 数组字符串并忽略未知顶层键（如 `dryRun=True`）的行为，对 `read_file_slice` 与 `patch_file_atomic` **绕过默认隐式转换链**（保留其余 6 个既有工具行为不变），在 `call_tool` 入口直接对原始 `arguments: dict[str, Any]` 执行 **Pydantic v2 `ConfigDict(extra="forbid", strict=True)`** 校验，并直接以 `ReadFileSliceArgs.model_json_schema()` / `PatchFileAtomicArgs.model_json_schema()` 导出工具 `inputSchema`（向 MCP 客户端显式声明 `additionalProperties: false`）：
```python
class FileEditSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    old_text: StrictStr
    new_text: StrictStr
    expected_occurrences: StrictInt = 1

class ReadFileSliceArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    path: StrictStr
    start_line: StrictInt | None = None
    max_lines: StrictInt = 200
    max_bytes: StrictInt = 65536
    cursor: StrictStr | None = None
    timeout_seconds: StrictInt = 30
    wait_seconds: StrictInt = 10
    client_request_id: StrictStr | None = None

class PatchFileAtomicArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    path: StrictStr
    expected_sha256: StrictStr
    edits: list[FileEditSpec]
    dry_run: StrictBool = False
    max_file_bytes: StrictInt = 2097152
    timeout_seconds: StrictInt = 30
    wait_seconds: StrictInt = 10
    client_request_id: StrictStr | None = None
```
拒绝未知顶层/嵌套键、`bool`/`str` 隐式转换与 JSON 数组字符串，保留 `"null"` 等合法字符串的原始字面量语义。

### 2.2 `read_file_slice` 参数与边界真值表

| 参数 | 严格类型 | 默认值 | 约束与语义 |
| :--- | :--- | :--- | :--- |
| `path` | `StrictStr` | 必填 | 绝对路径，入队前过词法预检（见 §3.2） |
| `start_line` | `StrictInt \| None` | `None` | 缺省视为 `1`；显式传入须 `>= 1`，与 `cursor` 互斥 |
| `max_lines` | `StrictInt` | `200` | 钳位 `[1, 500]` |
| `max_bytes` | `StrictInt` | `65536` | 钳位 `[256, 262144]`（单次切片硬上限 256 KiB） |
| `cursor` | `StrictStr \| None` | `None` | 不可信输入；base64url `<= 512` 字节，解码 JSON `<= 384` 字节，键集合严格为 `{"v","offset","line","sha256"}` |
| `timeout_seconds` | `StrictInt` | `30` | 钳位 `[5, 120]` |
| `wait_seconds` | `StrictInt` | `10` | 钳位 `[0, 15]` |
| `client_request_id` | `StrictStr \| None` | `None` | 可选幂等键（`strip()` 后空串视为 `None`） |

- **流式上限与编码**：`MAX_READ_FILE_BYTES = 64 MiB`，读前 `st_size` 与流式**实际累计读取字节**均受此硬上限约束（文件持续增长超限立即返回 `size_limit_exceeded`）；按 `64 KiB` 分块增量计算 `sha256`、检测 NUL 与严格 UTF-8（不符返回 `binary_or_non_utf8`）。
- **Cursor 错误优先级**：(1) 编码/JSON/严格类型不符 → `invalid_cursor`；(2) 全文件 `sha256 != cursor.sha256` → **优先返回 `file_changed`**；(3) `sha256` 一致但 `offset > file_size`、非 UTF-8 边界或逻辑行号不符 → `invalid_cursor`。
- **边界真值表**：
  - 空文件（`0` 字节）：`content=""`, `start_line=1`, `end_line=0`, `bytes_returned=0`, `line_truncated=False`, `eof=True`, `next_cursor=None`, `file_size=0`, `sha256=e3b0c442...`；
  - `start_line` 超 EOF：`content=""`, `start_line=<请求值>`, `end_line=<实际总行数>`, `bytes_returned=0`, `line_truncated=False`, `eof=True`, `next_cursor=None`；
  - 切片边界遇 `\r\n`：若 `max_bytes` 恰好切分 `\r` 与 `\n`，回退 1 字节不拆 `\r\n`，置 `line_truncated=True`，`next_cursor` 保持同一 `line` 并指向 `\r` 偏移；完整包含 `\r\n` 则下一行推进至 `line + 1`；保留原始换行符，末行不补伪换行。

### 2.3 `patch_file_atomic` 参数与资源边界

| 参数 | 严格类型 | 默认值 | 约束与语义 |
| :--- | :--- | :--- | :--- |
| `path` | `StrictStr` | 必填 | 绝对路径，须通过 Worker 权威策略、控制平面保护与 A5 全链校验 |
| `expected_sha256` | `StrictStr` | 必填 | 64 位小写 hex；**在匹配、预览或 noop 判定前校验**，不符返回 `sha256_mismatch` |
| `edits` | `list[FileEditSpec]` | 必填 | `1 <= len(edits) <= 64`，序列化总字节 `<= 4 MiB`；每项 `old_text` 非空、`1 <= expected_occurrences <= 10000`，合计 `<= 20000`，禁含 `\x00` 与孤立代理项 |
| `dry_run` | `StrictBool` | `False` | `True` 时不改目标、不建临时文件，仅返回预览摘要 |
| `max_file_bytes` | `StrictInt` | `2097152` | 钳位 `[1024, 4194304]`（4 MiB）；读前 `st_size`、流式累计读取字节与输出预算均受此硬上限约束 |
| `timeout_seconds` | `StrictInt` | `30` | 钳位 `[5, 120]` |
| `wait_seconds` | `StrictInt` | `10` | 钳位 `[0, 15]` |
| `client_request_id` | `StrictStr \| None` | `None` | 可选幂等键（`strip()` 后空串视为 `None`） |

- 每条 edit 扫描不重叠匹配，达到 `expected_occurrences + 1` 立即短路报错 `match_count_mismatch`；排序校验不相交（否则 `overlapping_edits`），单次 `bytearray` 构造输出；无论 `dry_run` 真假，输出字节不变统一返回 `file_state="noop"`（`replacements_count=0`, `diff_preview=""`, `diff_truncated=False`）；`diff_preview` 仅取变更行上下各 3 行上下文，硬上限 `16 KiB`。

### 2.4 完整响应 Schema 与 `cleanup_status` 单一数据源
即时返回、`_wait_for_task_async()`、幂等去重返回与 `get_task_status(task_id)` 统一调用 `db.get_task_with_file_result(task_id)`（单条 `LEFT JOIN` 快照）：
- `tasks.prompt` 存脱敏摘要 `"read_file_slice:<basename>"` / `"patch_file_atomic:<basename>"`；`tasks.log_path` DB 存 `""`，响应统一输出 `"log_path": null`，跳过日志读取；
- **固定 `file_result` 键集**（非终态永不为 `null`）：共用键 `op`/`ok`/`applied`/`file_state`/`path`/`dry_run`/`cleanup_status`/`error_detail`；`read` 扩展键 `content`/`start_line`/`end_line`/`bytes_returned`/`line_truncated`/`eof`/`next_cursor`/`sha256`/`file_size`；`patch` 扩展键 `old_sha256`/`new_sha256`/`replacements_count`/`bytes_before`/`bytes_after`/`diff_preview`/`diff_truncated`；
- **`cleanup_status` 单一数据源**：以 `file_tasks.cleanup_status` 独立列为唯一权威来源，响应构造层始终用 `row["cleanup_status"]` 投影覆盖 `file_result["cleanup_status"]`。

| `file_state` | `tasks.status` | `exit_code` | `failure_class` | `ok` | `applied` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `queued` / `ready` | `pending` | `null` | `null` | `null` | `null` |
| `reading` / `dry_running` / `preparing` / `committing` | `running` | `null` | `null` | `null` | `null` |
| `read_ok` / `dry_run_ok` / `noop` | `done` | `0` | `"ok"` | `true` | `false` |
| `applied` | `done` | `0` | `"ok"` | `true` | `true` |
| `applied_durability_unknown` | `failed` | `1` | `"applied_durability_unknown"` | `false` | `true` |
| `outcome_unknown` | `failed` | `1` | `"outcome_unknown"` | `false` | `null` |
| `failed`（`failure_class == "timeout"`） | `failed` | `124` | `"timeout"` | `false` | `false` |
| `failed`（其余错误类） | `failed` | `1` | 具体错误类 | `false` | `false` |
| `cancelled` | `cancelled` | `-15` | `"cancelled"` | `false` | `false` |

允许的 `failure_class`：`ok`、`policy_denied`、`symlink_rejected`、`parent_rebound`、`path_rebound`、`invalid_cursor`、`file_changed`、`sha256_mismatch`、`match_count_mismatch`、`overlapping_edits`、`binary_or_non_utf8`、`size_limit_exceeded`、`tmp_identity_mismatch`、`timeout`、`cancelled`、`crash_recovery`、`outcome_unknown`、`applied_durability_unknown`、`io_error`、`runtime_error`。

---

## 3. 安全模型：Python 执行闭包、分层 SBPL、全 Runner 重验与 A5 替换

### 3.1 控制平面完整 Python 执行依赖闭包与分层 SBPL
1. **`ProtectedPaths` 完整闭包（Worker 初始化一次性冻结为不可变 dataclass，覆盖已存在与未创建路径）**：

| 保护集合 | 覆盖对象（完整执行依赖闭包） | 与 `allowed_project_roots` 关系 |
| :--- | :--- | :--- |
| `bus_and_runner_roots` | `current_bus_dir`（含 `$BUS_DIR/bin/` 与 `$BUS_DIR/scripts/`）、默认 `~/.gcmcp`、全部已注册 Runner 的 `sensitive_paths(env)`（如 `~/.gemini/antigravity-cli`、`~/.codex`、`~/.cache/gcmcp/codex-home`） | **严格双向不相交** |
| `protected_runtime_subtrees` | **整个 `<install_root>/src`**（覆盖 editable `.pth` 导入路径与潜在 `sitecustomize.py` 注入面）、启动时审计发现的位于 `<install_root>` 或授权根内的全部 `sys.path`/`.pth` 目录、`<install_root>/.venv`、`<install_root>/scripts`（含 `launcher.py`、`maintenance_gate.py`、plist 模板、`wait_pr_ci.sh`）、`<install_root>/.git` | 允许位于 `allowed_root` 之下（兼容默认 `~/Projects`），但 `allowed_root` 本身不得等于或位于其内 |
| `protected_exact_files` | `<install_root>/pyproject.toml`、`<install_root>/uv.lock`、`<install_root>/install.sh`、`<install_root>/.gcmcp-install-id`、`<install_root>/.gcmcp-maintenance.lock`、`<install_root>/.gcmcp-maint-coord.lock`、`$BUS_DIR/bin/{gcmcp,gcmcp-worker,gcmcp-mcp}`、`$BUS_DIR/scripts/wait_pr_ci.sh`、`~/.local/bin/{gcmcp,gcmcp-worker,gcmcp-mcp}`、`~/Library/LaunchAgents/com.local.gcmcp.worker.plist` | 允许位于 `allowed_root` 之下 |

   - **Runner 二进制解释器闭包保护**：若任一已配置 Runner 二进制（`agy_bin`/`codex_bin`）或其 `realpath` 位于 `allowed_project_roots` 内（如 npm 管理的 `codex.js` 与 `node_modules` 闭包），`validate_file_roots()` 直接拒绝该配置（非致命禁用 `file_tools` 并返回明确原因），不依赖仅保护单文件二进制的脆弱假设。

2. **File 绝对禁区 vs Runner 分层 SBPL 精确发射顺序（Seatbelt last-match-wins 纵深防御）**：
   - **File 工具**：对上述三个集合全部执行硬拒绝（`policy_denied`）；
   - **受限 Runner（`readonly` / `workspace`）前置硬拒绝**：`resolve_execution_policy()` 与 `build_sbpl_profile()` **fail-closed 硬拒绝** `project_root` 与 `protected.bus_and_runner_roots` 存在任何 `paths_overlap`（与现有测试及 `verify_isolation_macos.py` 中 `proj_a` 均不相交，无回归）；
   - **受限 Runner SBPL 严格 5 段发射顺序**（杜绝 `project_root` 反覆写总线或 Runner 控制目录）：
     1. **基底默认拒绝**：`(deny file-write*)`；
     2. **项目工作区写权限（仅 `policy == "workspace"`）**：`(allow file-write* (subpath project_root))`；
     3. **总线与 Runner 状态根拒绝（位于 `project_root` 之后）**：`(deny file-write* ...)` 覆盖 `protected.bus_and_runner_roots`；
     4. **任务级最小合法写例外（完整保留架构 §3.1.2 与 `verify_isolation_macos.py`）**：通用化编译自当前任务私有临时目录 `bus_dir/task_tmp/<task_id>`、`plan.sandbox_write_spec`（`subpaths`/`literals`，涵盖 Agy `conversations/`、`brain/`、`cache/`、`conversation_summaries.db*` 及 Codex 分桶目录等）与 `writable_cache_dirs`；**编译前执行双重断言**：(a) 任意例外路径不得等于 `bus_and_runner_roots` 中的任意根目录；(b) 任意例外路径不得等于或位于 Layer 3 任意 deny 路径之下（显式允许 Layer 3 deny 嵌套于合法写例外或 `project_root` 内部，如 Codex `deny_literals` 或 `RUNNER-CONTROL-01` 中的 `<install_root>/src`）；
     5. **Layer 3 不可覆盖最终控制平面与凭据禁写（必须最后发出）**：`(deny file-write* ...)` 覆盖 `protected_runtime_subtrees`、`protected_exact_files`（含 `$BUS_DIR/scripts/wait_pr_ci.sh`）、源凭据（`~/.codex/{auth.json,config.toml}`、`~/.gemini/antigravity-cli/settings.json`）及 `plan.sandbox_write_spec.deny_literals`——**无条件生效，移除 `real_deny != real_project` 对安装控制平面的豁免**（安装仓库自维护须走离线维护或显式宿主机工作流）。
3. **权限裁决、非致命降级与能力暴露**：
   - `IsolationConfig.from_env()` 保留 `config.config_error`；`isolation.validate_config(config)` 非法时抛 `IsolationError`；
   - `isolation.validate_file_roots(config, protected)` 校验 `allowed_project_roots` 非空、无过宽根、词法合法、与 `bus_and_runner_roots` 双向不相交、不落入受保护子树/文件，且已配置 Runner 二进制及其真实目标不落入 `allowed_project_roots`；**校验失败对 Worker 启动为非致命**：仅禁用 `file_tools`（`read_enabled=False, patch_enabled=False` 并记录 `disabled_reason`），Worker 仍正常启动服务 Shell/Agent 与既有测试 / `verify_isolation_macos.py`；
   - `isolation.resolve_file_execution_policy(op, dry_run, config, protected)` 校验 `POLICY_RANK[required] <= POLICY_RANK[config.effective_max_policy()]`（`read`/`dry_run` 需 `readonly`，真实 `patch` 需 `workspace`，永不升至 `host`）；
   - `get_capabilities()` 暴露 `capabilities["file_tools"]`。

### 3.2 统一严格路径身份与全 Runner 执行前身份重验
- 原始路径词法校验 `validate_lexical_path(raw)`（拒 `\x00`、`.`、`..`、首段 `.lower() == "system"`）→ 逐级 `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` + `fcntl.F_GETPATH` + `os.fpathconf(fd, _DARWIN_PC_CASE_SENSITIVE)` 生成比较键（不敏感卷 `.lower()`，保留 Unicode `ß`）；未创建路径用最近已存在祖先 FD + 词法后缀验证；
- **入队与执行前共享同一纯 Python 项目根探测器**：`db.resolve_project_root()` 与执行前重验统一复用同一个纯 Python `.git` 向上扫描函数（同时识别 `.git` 目录与 worktree/submodule `.git` 文件，不调用外部 `git rev-parse` 子进程，避免因 `GIT_DIR`/`GIT_CEILING_DIRECTORIES` 差异产生误报 `path_rebound`）；
- **全 Runner 执行前统一身份重验**：
  - `claim_next_task()` 保持零文件系统探测，直接使用冻结 `mutex_key`；
  - **File、Shell、Agy、Codex 所有受限任务在认领后、执行任何准备写入或子进程启动之前**，统一通过严格 `O_NOFOLLOW` + `F_GETPATH` 重验当前 `project_root` 与 `cwd`（File 同步重验 `resolve_file_execution_policy()`）：确认 `cwd` 仍在 `project_root` 内、仍在 `allowed_project_roots` 内且重算出的 `mutex_key` 严格等于认领时冻结的 `tasks.mutex_key`；任一项不符立即 fail-closed（`path_rebound` / `policy_denied`），杜绝排队期间目录重绑定导致同项目并发执行；
  - 互斥与 POSIX TOCTOU 诚实声明：`readonly`/`workspace` 与 File 保证已验证项目树内严格读写/写写互斥（`host` 无外层 Seatbelt，不在强隔离互斥范围内）；对外部非受控宿主机进程，Runner 执行前重验到 `Popen` 启动之间同样存在 POSIX 路径级微秒 TOCTOU 窗口，不声称内核级绝对免疫。

### 3.3 A5 逐级打开、8 元组元数据指纹屏障、两步清理与诚实 POSIX 边界
- 首次打开目标即用 `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`，强校验 `S_ISREG`、`st_uid == euid`、`st_nlink == 1`、`F_GETPATH` 归属；`read`/`dry_run` 允许 `0o444` 只读文件，真实 `patch` 拒绝特殊权限位（`st_mode & 0o7000 != 0`）、属主不可写（`not (st_mode & 0o200)`）以及 BSD 不可变标志（`getattr(st, "st_flags", 0) & (UF_IMMUTABLE | SF_IMMUTABLE) != 0`，统一返回 `policy_denied`）；
- 显式 8 元组元数据指纹（禁止直接 `os.stat_result ==`）：
  ```python
  def _stat_fingerprint(st: os.stat_result) -> tuple[int, ...]:
      return (st.st_dev, st.st_ino, st.st_size, st.st_mode, st.st_uid, st.st_nlink, st.st_mtime_ns, st.st_ctime_ns)
  ```
- **`patch_file_atomic(dry_run=False)` 紧邻步骤**：
  1. `preparing`：流式校验 `<= max_file_bytes`、NUL/UTF-8、`old_sha256 == expected_sha256`、有界匹配与 `output_bytes <= max_file_bytes`，构造输出字节、`new_sha256` 与有界 `prepared_result_json`（字节不变则 `noop`）；
  2. 先在 `preparing` 事务持久化 `(root_dev, root_ino, parent_dev, parent_ino, rel_dir_path, tmp_name, new_sha256)` → 紧邻 `reverify_parent_dir()` → 立即 `os.open(tmp_name, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600, dir_fd=parent_fd)` → **建完即 `fstat(tmp_fd)` 并立刻在 `preparing` 事务持久化 `(tmp_dev, tmp_ino, tmp_ctime_ns)`（此时 `tmp_size=NULL`，将无记录孤儿窗口压缩至 `O_EXCL` 到立即写库之间的微秒级，极端崩溃下恢复期保守置 `skipped_unverified` 绝不误删）**；
  3. 写入输出字节、`os.fsync(tmp_fd)`、`os.fchmod(tmp_fd, final_mode)`、`os.fsync(tmp_fd)` → 再次 `tmp_st = os.fstat(tmp_fd)` 并更新持久化 **`(tmp_ctime_ns, tmp_size)`**（反映 `fchmod` 后的最终 `ctime_ns` 与字节数）；
  4. 通过 §4.3.4 唯一线性化点进入 `transition_file_to_committing()` 联合 CAS（持久化 `target_dev/target_ino/old_sha256/new_sha256/prepared_result_json` 并置 `file_state='committing'`）；
  5. 哈希前后双 8 元组指纹校验（分别重算 `tmp_fd == new_sha256` 与重开目标 `tgt_fd == old_sha256`）→ 紧邻 `os.replace` 前最终元数据屏障（`reverify_parent_dir()` + `fstat/lstat(tmp)` == `tmp_fp_after` + `fstat/lstat(target)` == `tgt_fp_after`）→ 立即 `os.replace(tmp_name, basename, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)` → `os.fsync(parent_fd)`；
- **在线与恢复统一两步清理**：`tmp_name` 创建之后任何可确证未替换的失败路径（含 `preparing` 与 `committing`），必须**先原子落盘终态 + `cleanup_status='pending'`，再执行 `_safe_unlink_tmp()` 并更新 `cleanup_status`**；严禁按前缀或超时批量删除未知临时文件；
- **诚实 POSIX 边界声明**：(1) 对外部非受控宿主机进程，POSIX `renameat`/`unlinkat` 均不提供按 inode/内容条件执行的原子系统调用，显式 8 元组指纹、`ctime_ns` 与紧邻屏障将窗口压缩至微秒级，但不声称对抗恶意外部进程微秒级置换或 `utimensat` 伪造时间戳时的绝对免疫；(2) `os.replace` 仅保留普通 POSIX 权限位（`0o777`），不保留扩展属性（`xattr`）、POSIX ACL 及非不可变 BSD 文件标志（如 `com.apple.quarantine`）。

### 3.4 `RunnerAdapter` 完整协议与桶锁内重验
- **正式 `RunnerAdapter` Protocol 声明（严格对齐 `src/gcmcp/runners/base.py` 现有成员与真实类型）**：
  - `name: str`、`pool_type: PoolType`（`Literal["shell", "agent"]`）
  - `probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities`
  - `create_stream_parser(self) -> StreamEventParser`
  - `classify_failure(self, *, exit_code: int | None, parsed: ParsedRunResult, stderr_tail: str) -> FailureClassification`
  - `sensitive_paths(self, env: Mapping[str, str]) -> tuple[Path, ...]`
  - `validate_task(self, task: TaskSpec, policy: ResolvedExecutionPolicy) -> None`
  - `plan_preparation(self, task: TaskSpec, policy: ResolvedExecutionPolicy, task_tmp_dir: Path, env: Mapping[str, str]) -> RunnerPreparationPlan`（显式传入 `env`，保证 `plan.sensitive_paths == tuple(runner.sensitive_paths(env))` 且 `plan.child_env` 完整无漂移）
  - `prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None`
  - `build_command(self, task: TaskSpec, policy: ResolvedExecutionPolicy, task_tmp_dir: Path, plan: RunnerPreparationPlan) -> BuiltCommand`
  - 原 `sandbox_write_spec()` 由 `RunnerPreparationPlan.sandbox_write_spec` 取代（从 Protocol 移除）；同步更新测试中所有 Fake Runner 以适配 4 参 `build_command` 与新 Protocol 成员。
- `RunnerPreparationPlan` 冻结不可变（含 `prep_mkdir_dirs`、`prep_chmod_dirs`、`prep_lock_files`、`prep_write_files`、`prep_symlinks: tuple[SymlinkOp, ...]`、`prep_stale_unlink_entries`、`sandbox_write_spec`、`sensitive_paths`、`child_env` 须完整含 `TMPDIR`/`GOTMPDIR`/`GIT_OPTIONAL_LOCKS`/`CODEX_HOME`）；
- **桶锁内重验与同桶并发幂等**：`CodexRunner.prepare_runtime_state(plan)` 获取进程内桶锁与 `.bucket.lock` 后，**在锁内重新验证**源凭据身份/存在性及桶内目录项状态——目录与有效符号链接创建保持同桶并发幂等；执行 `prep_stale_unlink_entries` 前在锁内复核该条目仍为陈旧无效符号链接（绝不误删并发任务刚建立的有效链接）；若源凭据或目录身份相对规划时发生漂移，立即 fail-closed（或重新规划并复检）。

---

## 4. SQLite 增量 Schema、零 I/O 事务、受监督子进程与停机/恢复模型

### 4.1 SQLite 基线、可配置 `busy_timeout` 与增量 DDL
- 支持基线：`SQLite >= 3.35.0`；`_db_conn(bus_dir, busy_timeout_ms: int = 15000)` 启用 `PRAGMA foreign_keys=ON;` 并按参设置 `PRAGMA busy_timeout={busy_timeout_ms};`。

```sql
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

ALTER TABLE tasks ADD COLUMN request_digest TEXT;
ALTER TABLE tasks ADD COLUMN mutex_key TEXT;

CREATE TABLE IF NOT EXISTS file_tasks (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    op TEXT NOT NULL CHECK (op IN ('read', 'patch')),
    target_path TEXT NOT NULL,
    canonical_root TEXT,
    root_dev INTEGER,
    root_ino INTEGER,
    parent_dev INTEGER,
    parent_ino INTEGER,
    rel_dir_path TEXT,
    dry_run INTEGER NOT NULL DEFAULT 0 CHECK (dry_run IN (0, 1)),
    request_json TEXT NOT NULL,
    file_state TEXT NOT NULL CHECK (
        file_state IN (
            'queued', 'ready', 'reading', 'dry_running', 'preparing', 'committing',
            'read_ok', 'dry_run_ok', 'noop', 'applied',
            'applied_durability_unknown', 'outcome_unknown', 'failed', 'cancelled'
        )
    ),
    cleanup_status TEXT NOT NULL DEFAULT 'none' CHECK (
        cleanup_status IN ('none', 'pending', 'cleaned', 'skipped_unverified', 'failed')
    ),
    timeout_requested INTEGER NOT NULL DEFAULT 0 CHECK (timeout_requested IN (0, 1)),
    expected_sha256 TEXT,
    old_sha256 TEXT,
    new_sha256 TEXT,
    tmp_name TEXT,
    tmp_dev INTEGER,
    tmp_ino INTEGER,
    tmp_ctime_ns INTEGER,
    tmp_size INTEGER,
    target_dev INTEGER,
    target_ino INTEGER,
    prepared_result_json TEXT,
    result_json TEXT,
    deadline_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_file_tasks_state_deadline
    ON file_tasks(file_state, deadline_ms)
    WHERE file_state IN ('queued', 'ready', 'reading', 'dry_running', 'preparing', 'committing');

CREATE INDEX IF NOT EXISTS idx_file_tasks_cleanup_pending
    ON file_tasks(cleanup_status)
    WHERE cleanup_status = 'pending';
```

### 4.2 并发安全三阶段 `init_db()` 与零 I/O 写事务
1. **三阶段 `init_db()`**：
   - **阶段 1**：`executescript(SCHEMA_SQL)` 幂等建表；
   - **阶段 2（写锁内检列 DDL）**：先获取 `BEGIN IMMEDIATE`，再在锁内查 `PRAGMA table_info` 按需添加缺失列：
     - 既有 Phase 2 库已具 `policy_domain TEXT NOT NULL DEFAULT 'restricted'`（无需改动）；仅对 pre-Phase-2 旧库缺失该列时执行 `ALTER TABLE session_bindings ADD COLUMN policy_domain TEXT`（过渡可空，精确区分“本次待推断旧行 `IS NULL`”与“已被裁定 fail-closed 行 `= 'unknown'`”）；
     - 按需添加 `tasks.request_digest`、`tasks.mutex_key`，并建 `schema_meta`、`file_tasks` 与索引；
   - **阶段 3（事务外回填与约束收敛）**：若 `schema_meta['backfill_v3_done'] != '1'`，事务外只读快照 `session_bindings WHERE policy_domain IS NULL`（**永不重判 `'unknown'`**；回填窗口内 `_validate_session_binding_conn` 对 `NULL` 走临时推断而不误拒）及非 `queued` File 的历史 `tasks WHERE mutex_key IS NULL`（**排除 `runner='file' AND file_state='queued'`**），计算键与可信策略域（不可信置 `'unknown'`）后入 `BEGIN IMMEDIATE` 条件写回；若当前库来自 pre-Phase-2 可空过渡列，在所有 `NULL` 归零后于单次 `BEGIN IMMEDIATE` 内重建 `session_bindings` 恢复 `NOT NULL DEFAULT 'restricted'`（消除永久 Schema 分叉）；确认两类待迁移记录均归零后写入 `schema_meta['backfill_v3_done'] = '1'`。
2. **全入口零外部 I/O**：
   - `enqueue_task()`、`complete_task()`、`register_session_binding()`、`validate_session_binding()` 均在事务外构建不可变 `BindingPrecomputation`，事务内复核快照一致后纯内存比对与写回（冲突则重试）；
   - `claim_next_task()` 零文件系统探测：扫描时对 `now_ms >= deadline_ms` 的 `queued`/`ready` 文件任务在事务内**就地落盘 `timeout` (`124`)** 且不计入 `barrier_watermark` / `writer_waiting_projects`；未过期 `queued` File 仅用于计算 `barrier_watermark`；`ready` File/`running`/新入队任务均用持久化冻结 `mutex_key` 做纯内存 `paths_overlap_keys()` 比对；若存在尚未完成阶段 3 回填的遗留非 `queued` 任务（`mutex_key IS NULL`），在回填完成前将其按全局写屏障（或 `pending` 态 fail-closed）保守处理，绝不并发放行；
   - **幂等冲突语义兼容既有测试**：严格全参 `request_digest` 冲突校验用于 `runner='file'`（覆盖正常预查与 `IntegrityError` 回查）；非 File 任务复用 `client_request_id` 时仅拒绝跨 `file`/非 `file` 或跨 `runner` 碰撞，保留同 `runner` 既有幂等去重语义（兼容 `tests/test_runners_and_mcp.py:474-497`）；
   - 双表联合 CAS 覆盖认领、取消（`committing` 拒取消）、`transition_file_to_committing()` 与派发异常（`dispatch_ready`/`dispatch_aborted` 防 `Thread.start()` 残留）；
   - `LockLease.release_once()` + `_retry_inflight_ids` + `db.prune_tasks()` SQL 层无条件排除非终态与 `cleanup_status='pending'`，覆盖 Worker 与独立 `gcmcp clean`。

### 4.3 唯一信号拥有者停机协调、全任务受监督启停与唯一仲裁表
1. **唯一 `signal.set_wakeup_fd()` 拥有者停机协调线程（消除与 `WakeWatcher` 冲突）**：
   - Worker 构造 `WakeWatcher(..., register_signals=False)`，由停机协调机制作为进程内 **`signal.set_wakeup_fd(_sig_w, warn_on_full_buffer=False)` 与 `SIGINT`/`SIGTERM` 处理器的唯一拥有者**；
   - 主线程创建专用非阻塞信号管道 `(_sig_r, _sig_w)` 与 `_stop_r/_stop_w`；独立停机协调线程阻塞 `poll([_sig_r, _stop_r])`：**仅当从 `_sig_r` 读出信号字节属于 `{signal.SIGINT, signal.SIGTERM}`（或 `_stop_r` 可读）时才触发停机**（忽略其他无关信号）；即使主线程正阻塞于 SQLite C 调用或原生调用，内核收到 `SIGTERM` 立即写入 `_sig_w` 唤醒协调线程（在正常可调度宿主机条件下兑现 `< 200ms` 信号传播 SLA），协调线程立即置 `_shutting_down`、向活跃子进程组发 `SIGTERM`、调用 `watcher.mark_signal_received()` 与 `watcher.notify_internal()`（确保 kqueue 与 poll 模式均在 `< 100ms` 内醒来退出）；
   - **严格退出拆解时序**：先恢复 `signal.set_wakeup_fd(prev_fd)` 与原始 `SIGINT`/`SIGTERM` 处理器 → 向 `_stop_w` 写 1 字节并 `join()` 停机协调线程 → 最后关闭 `(_sig_r, _sig_w, _stop_r, _stop_w)`。
2. **全任务受监督子进程启动门控（零未登记 PGID 副作用窗口）**：
   - 对**所有** Worker 任务子进程（`readonly`、`workspace` 与 `host`）统一注入 `GCMCP_WORKER_CHILD=1` 并套用 1 字节 `gate_r`/`gate_w` 同步管道（受限任务置于 `sandbox-exec` 外层）：子进程（`start_new_session=True`, `pass_fds=(gate_r,)`）先通过轻量 exec 包装器阻塞等待 `read(gate_r, 1)`（**零任务副作用**）；
   - 包装器契约：**若读到 EOF（0 字节）或任意非 `b"G"` 字节，必须立即以非零状态退出、严禁调用 `exec`；收到 `b"G"` 后必须先 `os.close(gate_r)` 再执行 `os.execvp`**（按 `task_env["PATH"]` 解析，兼容 `ShellRunner` 裸白名单命令如 `["git", "status"]` / `["pwd"]`）；
   - 父线程在 `_pgid_lock` 登记 `pgid` **并同步持久化 `child_pgid` 至 SQLite（不忽略写库失败）**：若 `_shutting_down` 已置位或写库失败，父线程直接关闭 `gate_w` 并 `os.killpg(pgid, SIGKILL)`；仅当内存与 DB 均登记成功后才写入 `b"G"` 放行。
3. **双层停机预算、无隐式 join 与强制退出保锁**：
   - 保留 `shutdown_grace_seconds = 3.0s`（子进程组 `SIGTERM → SIGKILL` 宽限，对齐架构 §3.3.3 与 `test_worker_e2e.py`），另设全局总预算 `shutdown_total_budget_seconds = 5.0s`（单调时钟 `shutdown_deadline` 监督全过程）；
   - 正常调度主循环 SQLite 调用统一使用短超时 `busy_timeout_ms = 1000`；停机阶段按剩余预算钳位 `min(500ms, remaining)`；
   - 移除 `with ThreadPoolExecutor(...)` 隐式阻塞退出，改为显式 `concurrent.futures.wait(active_futures, timeout=remaining)` + `shutdown(wait=False, cancel_futures=True)`；
   - 超出 `shutdown_deadline` 仍有线程卡死在不可中断 OS 系统调用时：先确保所有存活子进程组已发 `SIGKILL`，**严禁提前释放 `worker.lock` 与 `.gcmcp-maintenance.lock`**，直接 `os._exit(0)` 由内核在进程彻底消亡后原子释放锁，杜绝新旧 Worker 并发写盘。
4. **`_entering_committing` 唯一仲裁真值表（统一两步先落盘后清理）**：
   登记 `_entering_committing` **仅裁决停机准入**（告知停机线程跳过对该任务的预防性取消），`transition_file_to_committing()` 返回后立即在 `finally` 移除登记：

| 交错情形 | `transition_file_to_committing` 结果 | 最终状态与两步清理动作 |
| :--- | :--- | :--- |
| 登记成功 + CAS 成功 | 进入 `committing` | 继续完成替换，停机在预算内等待自然结束 |
| 登记成功 + 用户 `cancel_task` 抢先 | CAS 失败（`cancel_requested=1`） | 移除登记 → **先落盘 `cancelled` (`-15`) + `cleanup_status='pending'`** → 再清理临时文件并更新 `cleanup_status` |
| 登记成功 + 超时/清扫抢先（即使同时停机） | CAS 失败（`deadline_ms`/`timeout_requested=1`） | 移除登记 → **先落盘 `timeout` (`124`) + `cleanup_status='pending'`** → 再清理临时文件并更新 `cleanup_status` |
| 登记成功 + DB 提交异常不确定 | 重读 DB | 若 DB 为 `committing` 则继续/恢复；若仍 `preparing` 则**先落盘 `cancelled`（若已停机）或 `io_error` + `cleanup_status='pending'`** 再清理；**若重读 DB 本身也失败，严禁删除临时文件，保留原样交由重启崩溃恢复裁决** |
| 登记被拒（`_shutting_down` 已为 `True`） | 不调用 CAS | **先落盘 `cancelled` (`-15`) + `cleanup_status='pending'`** → 再清理临时文件并更新 `cleanup_status` |

5. **进程崩溃恢复模型与诚实断电边界**：
   - **孤儿恢复分流隔离**：`db.list_running_tasks()`（孤儿 PGID 清理路径）与 `db.recover_orphaned_tasks()` 必须追加 **`AND runner != 'file'`** 过滤；`runner = 'file'` 的全部启动恢复唯一归口 `recover_file_tasks()`，杜绝将 `committing` 文件任务提前覆写为 `crash_recovery (-9)`；
   - **故障模型诚实边界**：WAL + `PRAGMA synchronous=NORMAL` 的自动恢复强保证严格限定于**SQLite 数据库证据完整的应用/Worker 进程崩溃（`SIGKILL`/异常）**；宿主机突然断电/内核崩溃可能导致最近 WAL 提交（含 `committing` 乃至任务行本身）丢失，不在 Phase 3 自动强恢复保证范围内；
   - `recover_file_tasks()`：
     1. `ready` → 退回 `queued` 并清空 `canonical_root = NULL, mutex_key = NULL`；
     2. 续清 `cleanup_status='pending'` 的已终态任务（经当前 Worker 授权与持久化父目录身份重验）；
     3. `reading`/`dry_running`/`preparing`：先落盘 `crash_recovery` + `cleanup_status='pending'`，再按写入完成度执行严格校验后清理：
        - 若 `tmp_size IS NOT NULL`（已完成写入与 `fchmod`）：要求 `(dev, ino, ctime_ns, size)` 全量精确匹配、`S_ISREG`、`st_uid == euid`、`st_nlink == 1`、名称符合随机模式且 `sha256 == new_sha256`；
        - 若 `tmp_size IS NULL`（崩溃于 `O_EXCL` 之后、写入/`fchmod` 完成之前）：要求 `(dev, ino)` 精确匹配、`st_ctime_ns >= tmp_ctime_ns`、`st_size <= max_file_bytes`、`S_ISREG`、`st_uid == euid`、`st_nlink == 1`、名称符合随机模式；
        - 任一凭据缺失或不符统一保留并置 `cleanup_status='skipped_unverified'`；
     4. `committing`（经当前 Worker 授权与持久化父目录身份重验）：
        - **确证已替换**（严格判定为目标 `(st_dev, st_ino) == (tmp_dev, tmp_ino)` AND `st_size == tmp_size` AND `sha256 == new_sha256`，**显式排除 `ctime_ns`** 以兼容 APFS `rename` 更新 `ctime`）→ 补 `fsync(parent_fd)` 并由 `prepared_result_json` 完整重建响应落盘 `applied`/`applied_durability_unknown`；
        - **确证未替换**（目标为旧身份/旧哈希且临时文件通过上述 `tmp_size IS NOT NULL` 全量强凭据 + `sha256 == new_sha256` 验证）→ 先落盘 `crash_recovery` + `cleanup_status='pending'` 再清理；
        - 其余一切情况落盘 `outcome_unknown`（`applied=None`, `cleanup_status='skipped_unverified'`）。

---

## 5. 后台预解析回调顺序与独立可信启动器/全周期离线维护

### 5.1 后台预解析完成回调顺序与零忙轮询
- 维护唯一在途 `_presolve_future` 与 `_presolve_dirty` 标志（均受 `_lock` 保护）；
- 主循环仅在 `has_queued_file_tasks` 为真且 `_presolve_future is None` 时提交一次有界批次（`MAX_PRESOLVE_BATCH = 8`、软预算 `50ms`）；
- **完成回调严格顺序**：在 `done_callback` 中**先在 `_lock` 下置 `_presolve_future = None` 并读取/清零 `_presolve_dirty`**，随后**仅当 `resolved_count > 0` 或 `_presolve_dirty` 为真时调用 `wake_watcher.notify_internal()`**（空批次且无新任务绝不自唤醒；异常走日志 + 退避）；
- 主循环等待公式与 15s 清扫（`queued/ready` 落盘 `timeout` (`124`)，`reading/dry_running/preparing` 仅置 `file_tasks.timeout_requested = 1`，`committing` 排除）不变。

### 5.2 规范入口独立启动器、全周期维护协调与安全回退
1. **规范入口独立可信启动器（统一 `$BUS_DIR/bin/` 与 `~/.local/bin/`，路径空格安全，免 Xcode CLT 依赖）**：
   - **基础 Python 解析**：`install.sh` 优先从 `<install_root>/.venv/pyvenv.cfg` 的 `home` 目录定位 `<home>/python3`（位于 `<install_root>` 之外）；首次全新安装尚无 `.venv` 时优先使用 `uv python find '>=3.11'`（仅在均不可用时回退 `/usr/bin/python3`），保证 `launcher.py` 与 `maintenance_gate.py` 仅用标准库且兼容 Python 3.9+；
   - **2 行 POSIX 包装启动器**：在规范路径 **`$BUS_DIR/bin/{gcmcp,gcmcp-worker,gcmcp-mcp}`** 安装 2 行脚本（`#!/bin/sh` + `exec "<base_python>" -I -S "<install_root>/scripts/launcher.py" "<mode>" "$@"`），规避带空格路径与 shebang 多参数限制，启动器**完全不加载 `.venv`、`.pth` 或 `sitecustomize`**；并将 `~/.local/bin/{gcmcp,gcmcp-worker,gcmcp-mcp}` 符号链接至 `$BUS_DIR/bin/gcmcp*`；
   - LaunchAgent plist `ProgramArguments` 调用 `$BUS_DIR/bin/gcmcp-worker`，`cli.py:_cmd_doctor` 推荐 `$BUS_DIR/bin/gcmcp-mcp`，确保所有生产入口全部经过独立启动器；
   - **全入口禁止 Worker 子进程内自维护**：在 `$BUS_DIR/bin/gcmcp`、`scripts/maintenance_gate.py` 与 `install.sh` 三个入口均强制检查 `GCMCP_WORKER_CHILD=1`，命中立即报错拒绝；
   - **维护子命令直通**：`launcher.py` 识别 `gcmcp update` / `gcmcp restart` 时不获取共享锁，直接 `os.execv(base_python, [base_python, "-I", "-S", "<install_root>/scripts/maintenance_gate.py", ...])`；
   - **运行态入口先锁后 `-I` 隔离 `exec` + FD 接管清理**：`gcmcp-worker`、`gcmcp-mcp` 与非维护 `gcmcp` 子命令先对 `<install_root>/.gcmcp-maintenance.lock` 获取 `LOCK_SH | LOCK_NB`（失败立即快速退出），`os.set_inheritable(fd, True)` 并经 `GCMCP_MAINT_LOCK_FD` 传给 **`os.execv("<install_root>/.venv/bin/python", ["<install_root>/.venv/bin/python", "-I", "-m", "gcmcp.<module>", *args])`**（`-I` 隔离 `PYTHONPATH`/用户 site/`sys.path[0]=cwd` 同时保留 `.venv` `site-packages`）；`worker.main()`/`mcp_server.main()`/`cli.main()` 入口立即调用 `adopt_maintenance_lock_fd()` 从 `os.environ.pop("GCMCP_MAINT_LOCK_FD", None)` 接管该 FD、恢复 `os.set_inheritable(fd, False)`（`FD_CLOEXEC`）并全局持有至退出。直接运行 `.venv/bin/python -m gcmcp.*` 明确归为开发/测试入口。
2. **全周期维护协调锁、结构化防卡死 drain、驻留客户端预检与零损回退**：
   - `install.sh` 首次初始化时在 `<install_root>/.gcmcp-install-id` 生成并持久化唯一 UUID4（受 `protected_exact_files` 保护），Worker 心跳固定回显 `install_instance_id`；
   - **结构化防卡死 `maintenance_drain`**：`schema_meta['maintenance_drain']` 存 JSON `{target_worker_started_at, requested_by_pid, expires_at_ms}`：仅匹配当前 `worker_started_at` 的旧 Worker 响应；`gcmcp restart` 与 `update` 均在 `try/finally` 显式清除；Worker 检测到过期或 `.gcmcp-maint-coord.lock` 未被持有时自动清理陈旧标志；新启动 Worker 启动时直接忽略/清理指向旧 `worker_started_at` 的标志；
   - **排空即时刷新心跳**：Worker 进入 `draining` 时与每次任务结束使 `active_tasks` 降至 `0` 时，均立即调用一次 `_write_capabilities_atomic()`（不等待 20s 心跳周期）；
   - **每次版本变更维护操作前提**：明确将“关闭/断开所有驻留 MCP 客户端（如 Gemini Desktop）”作为**每一次**版本变更（`install.sh` / `gcmcp update`）的操作前提；
   - `scripts/maintenance_gate.py` 入口立即获取并**全程持有 `<install_root>/.gcmcp-maint-coord.lock`（`LOCK_EX`）直至新 Worker 心跳验证完毕后才释放**；通过 `launchctl print gui/$(id -u)/com.local.gcmcp.worker` 区分 `not_installed`、`installed_unloaded`、`loaded`；
   - **`gcmcp restart`（纯恢复重启）**：持协调锁 → 写入结构化 drain 并等待排空/卸载 → 获 `worker.lock` 确认退出（允许 `committing`/`cleanup_status='pending'` 以便重启恢复）→ **`try/finally` 清除 drain 标志** → `launchctl load -w` → 验证新鲜心跳 → 释放协调锁；
   - **`install.sh` / `gcmcp update`（含 `--no-restart`，版本变更）**：
     1. 持 `.gcmcp-maint-coord.lock` → **卸载 LaunchAgent 之前先检测非 Worker 持锁者**（如驻留 `gcmcp-mcp` 持有 `.gcmcp-maintenance.lock`）：若发现任意非 Worker 持锁进程，直接报错列出 PID 提示关闭 MCP 客户端并中止，**绝不触碰 LaunchAgent**；
     2. 若 Worker 运行中，写入结构化 `schema_meta['maintenance_drain']` 并唤醒 Worker，等待心跳确认 `draining == true` 且 `active_tasks == 0`（超时则在 `finally` 清 drain 中止，不强杀活跃任务）；核验无未恢复 `committing`/`cleanup_status='pending'`（若有则提示先 `gcmcp restart` 恢复）且 `GCMCP_BUS_DIR` 一致；
     3. 记录卸载前状态 `was_loaded = (state == "loaded")`；若 `was_loaded` 则 `launchctl unload -w` → 6s 内获取并持续持有 `.gcmcp-maintenance.lock`（`LOCK_EX`）与 `worker.lock`（`LOCK_EX`）→ **若因竞态获锁失败（尚未开始任何变更），在 `finally` 清除 drain 标志，且仅当 `was_loaded` 为真时自动 `launchctl load -w` 恢复服务后报错退出**；获双锁后二次核验 `running == 0` 与无未恢复记录；
     4. 在双锁内执行 `git pull --ff-only`（仅 `update`）、`uv sync`、校验 `.venv/bin/python` SQLite `>= 3.35.0`、更新 `$BUS_DIR/bin/gcmcp*` 独立启动器与 `~/.local/bin/gcmcp*` 软链、原子写入 plist（`preserve_keys` 新增 `GCMCP_MAX_FILE_WORKERS`）；若变更中途失败，释放双锁与协调锁、清除 drain 标志并输出明确手动恢复命令（不静默加载破损服务）；
     5. 清除 drain 标志、释放双锁 → 非 `--no-restart` 时 `launchctl load -w` → 5s 内验证新心跳（`worker_started_at != OLD_STARTED_AT`、`worker_pid` 匹配 LaunchAgent PID、`install_instance_id` 匹配且 `isinstance(caps.get("file_tools"), dict)`，兼容合法降级配置）→ 释放 `.gcmcp-maint-coord.lock`。
3. **Phase 2 → Phase 3 首次切换协议**：
   - **首次切换判定条件**：缺失 `<install_root>/.gcmcp-install-id` 或 `$BUS_DIR/bin/gcmcp-worker` 为指向 `.venv` 的符号链接；**明确声明首次升级必须执行 `./install.sh`**（Phase 2 旧版 `gcmcp update` 不调用新协调器）；
   - 在卸载旧 LaunchAgent **之前**先查询 `tasks WHERE status='running'`（非空则拒绝中止、绝不强杀活跃 Phase 2 任务），跳过对 Phase 2 Worker 的 `schema_meta` drain 握手；随后卸载旧 LaunchAgent 并将 `$BUS_DIR/bin/gcmcp*`（及 `~/.local/bin/gcmcp*`）切换为维护阻断占位脚本，再执行遗留进程补充检测（发现指向 `<install_root>/.venv` 的残留进程则恢复入口并按 `was_loaded` 恢复 LaunchAgent，报错提示关闭客户端）；同时在升级输出中提示：若客户端自定义配置曾直接指向 `.venv/bin/gcmcp-mcp`，需改为 `$BUS_DIR/bin/gcmcp-mcp`。

---

## 6. 分步实施计划、全量迁移清单与强制验收矩阵

### 6.1 分步实施计划（独立分支 `feat/phase3-controlled-file-tools`）
- **Step 3A（底座、执行闭包、Runner 协议与数据库）**：`pyproject.toml`（锁定 `mcp>=1.30.0,<2.0.0`）、`config.py`、`isolation.py`（`ProtectedPaths` 完整闭包、Runner 二进制闭包校验、`project_root` 与 `bus_and_runner_roots` 硬拒绝、5 段 SBPL 编译器含双重断言、非致命 `validate_file_roots`、`resolve_file_execution_policy`、共享纯 Python `.git` 项目根探测、`paths_overlap_keys`）、`runners/`（完整对齐 `base.py` 真实签名的 `RunnerAdapter` Protocol、`RunnerPreparationPlan` + `SymlinkOp`、Codex 桶锁内重验）、`db.py`（SQLite `>= 3.35.0`、可配置 `busy_timeout_ms`、`PRAGMA foreign_keys=ON`、`schema_meta`、`file_tasks`、写锁检列三阶段 `init_db()` 含 pre-Phase-2 可空过渡列与表重建收敛、4 入口 `BindingPrecomputation`、零探测 `claim_next_task()` 含超时就地落盘与未回填保守屏障、兼容非 File 测试的 `request_digest` 幂等策略、`list_running_tasks()`/`recover_orphaned_tasks()` 排除 `runner='file'`、双表联合 CAS、SQL 级裁剪保护）。
- **Step 3B（File 引擎、Worker、MCP 与独立维护启动器）**：`src/gcmcp/file_ops.py`、`wake.py`（支持 `register_signals=False` 与 `mark_signal_received()`）、`worker.py`（全 Runner 共享纯 Python 根探测执行前重验、全任务 `gate_r/gate_w` + `os.execvp` + `GCMCP_WORKER_CHILD=1`、单实例 `presolve_executor` + 先清状态后唤醒回调、唯一 `signal.set_wakeup_fd` 停机协调线程含信号过滤与严格拆解时序 + 3s/5s 双层预算 + `os._exit` 保锁、`_entering_committing` 唯一仲裁表、`LockLease` + `_retry_inflight_ids`、结构化 drain 响应与进入/`active_tasks==0` 即时刷心跳、`install_instance_id` 回显、两步幂等 `recover_file_tasks()`、`adopt_maintenance_lock_fd()`）、`mcp_server.py`（绕过 `pre_parse_json` 严格校验 + Pydantic `model_json_schema()`、`cleanup_status` 独立列投影、`adopt_maintenance_lock_fd()`）、`scripts/launcher.py` + `scripts/maintenance_gate.py` + `install.sh`（2 行 POSIX 包装启动器 + `$BUS_DIR/bin/gcmcp*` + `~/.local/bin/gcmcp*` 软链 + `.gcmcp-install-id` + Phase 2→3 切换）+ `cli.py`（`adopt_maintenance_lock_fd()`）。
- **Step 3C（全量迁移、语义对齐与文档同步）**：
  - 迁移 **6 个测试文件 + `scripts/verify_isolation_macos.py`**（同步更新全部 Fake Runner 4 参 `build_command` 与新 Protocol），并保留 `tests/test_wake.py` 回归门槛：
    - `test_phase2_r2_regressions.py`（含 `test_r9_p1_1_single_bad_project_path_probe_does_not_block_other_projects`）：更新为验证 `claim_next_task()` 路径探测次数为 **0**、坏任务在执行前重验或后台预解析失败、健康项目永不阻塞；
    - `test_phase2_review_regressions.py`（含 `test_p1_6` 与 `test_p2_2`）：迁移至 `plan_preparation()` + `prepare_runtime_state()` + 4 参 `build_command()`；
    - `test_db_and_isolation.py`（Agy SBPL 测试）：改为分别验证 5 段 SBPL（`project_root` → `bus_and_runner_roots` deny → 任务最小例外 → Layer 3 最终控制平面 deny），并保留全部真实 Seatbelt 读写验证；
    - `test_codex_runner.py:171-182`：调用入口迁至 `plan_preparation()`，保留 `IsolationError` 类型、原因与零写入断言；
    - 同步迁移 `pathconf` → `fpathconf` 注入点与 `scripts/verify_isolation_macos.py` 两阶段准备；
  - 新增 `tests/test_file_ops.py`、`tests/test_file_e2e.py`、`tests/test_phase3_migrations.py`；同步更新 `README.zh-CN.md` 与 `docs/ARCHITECTURE.zh-CN.md`。

### 6.2 强制验收矩阵

| 用例编号 | 覆盖目标与强制断言 |
| :--- | :--- |
| `FILE-PROTECTED-RUNTIME-01` / `FILE-PROTECTED-INSTALL-02` / `FILE-ROOT-RULES-02` | editable 安装下 `<install_root>/src`（含 `sitecustomize.py` 注入面）、`.venv`、`scripts/`、`.git/`、`install.sh`、`pyproject.toml`、`uv.lock`、`.gcmcp-install-id`、双维护锁、`$BUS_DIR/bin/*`、`$BUS_DIR/scripts/wait_pr_ci.sh`、`~/.local/bin/*`、plist 一律 `policy_denied`；Runner 二进制落入授权根时非致命禁用 `file_tools`；`~/Projects` 普通项目可用 |
| `RUNNER-CONTROL-01` / `RUNNER-PROTOCOL-01` / `RUNNER-PLAN-03..05` | `project_root` 与 `bus_and_runner_roots` 重叠硬拒绝；5 段 SBPL 防止 `project_root` 反覆写总线/Runner 状态根，完整保留 `task_tmp`/Agy `conversations`/`brain`/`cache`/Codex 桶合法写，且在 `cwd` 为安装仓库时阻断修改控制平面；`RunnerAdapter` 对齐 `base.py` 真实类型与 `env` 传参；桶锁内重验与并发同桶幂等 |
| `FILE-POLICY-01` / `FILE-REAUTH-01` / `RUNNER-REAUTH-01` | `DEFAULT=readonly & MAX=readonly` 拒绝真实 patch；重启收紧授权旧 `ready` 退回 `queued`；Shell/Agent/File 共享纯 Python `.git` 根探测（兼容 worktree/submodule）与执行前重验拦截排队期重绑定（`path_rebound`） |
| `FILE-PARENT-REBIND-01..02` / `FILE-TMP-IDENTITY-01..03` / `FILE-TMP-CONTENT-04` / `FILE-FLAGS-01` | 父目录重绑定、临时文件身份调包与目标重哈希期间同 inode 同长度修改在 8 元组指纹最终屏障处被拦截；`UF_IMMUTABLE`/`SF_IMMUTABLE` 拒绝（`policy_denied`） |
| `FILE-CLEANUP-01` / `FILE-RECOVERY-06..10` / `FILE-CRASH-01..03` / `FILE-CRASH-TMP-UNBOUND-01` | `recover_orphaned_tasks()`/`list_running_tasks()` 排除 `runner='file'`；所有 `tmp_name` 后失败与恢复期统一两步清理；`O_EXCL` 后即崩溃微秒窗保守置 `skipped_unverified`；二次 `SIGKILL` 不降级；`committing` 确证替换排除 `ctime_ns` 并由 `prepared_result_json` 重建响应；`tmp_ctime_ns`/`tmp_size` 识别 inode 复用并保守置 `skipped_unverified`；重启收紧授权禁越权清理 |
| `FILE-CLAIM-01` / `FILE-DISPATCH-03` / `FILE-SWEEP-01` / `FILE-COMMIT-ARB-01` | 双表联合 CAS（含 `deadline_ms` 过期就地落盘 `timeout (124)` 不计入屏障、`committing` 拒取消）；`Thread.start()` 防残留；`_entering_committing` 全部交错分支（含 CAS 模糊且重读 DB 失败保留临时文件）全覆盖 |
| `FILE-SHUTDOWN-03..08` | 唯一 `set_wakeup_fd` 拥有者（`WakeWatcher(register_signals=False)`）过滤非目标信号并在 kqueue 与 **poll 模式**下均 `<100ms` 响应 `SIGTERM`、阻塞 SQLite 时 `<200ms` 传播、严格逆序拆解；全任务（含 `host`）`gate_r/gate_w` + `os.execvp` 兼容裸命令且 EOF 不 `exec`；3s 宽限 + 5s 总预算与 `os._exit` 期间保锁 |
| `FILE-TERMINAL-04..05` / `FILE-FSYNC-01` / `FILE-PRUNE-03` | `os.replace` 后永不回退 `applied=False`；`LockLease` 准确释放；独立 `gcmcp clean` 与重试交错安全 |
| `FILE-WAIT-01` / `FILE-PRESOLVE-02..03` / `FILE-BARRIER-05` | 互斥阻塞零忙轮询；`done_callback` 先清 `_presolve_future` 再条件唤醒、空批次无自唤醒；FIFO 特殊文件不阻塞主调度；未解析写者 FIFO 水位屏障 |
| `FILE-MIGRATION-03` / `FILE-TX-01..03` | 双进程并发初始化无重复 `ALTER`、pre-Phase-2 可空过渡列回填后重建表恢复 `NOT NULL DEFAULT 'restricted'` 且不重判 `'unknown'`；未回填 `mutex_key IS NULL` 保守屏障；4 入口 `BindingPrecomputation` 与零探测 `claim_next_task()` 全写事务零外部 I/O |
| `FILE-MCP-STRICT-01..02` / `FILE-SCHEMA-01..02` / `FILE-IDEM-01..02` | 真实 FastMCP `call_tool()` 拒绝 `dryRun=True`/`bool`/`str`/JSON 字符串数组并保留 `"null"` 字面量，导出 `inputSchema` 含 `additionalProperties: false`；`file_result` 含 `applied` 且 `cleanup_status` 独立列投影一致；空文件/超 EOF/`\r\n`/增长文件上限/`dry_run` noop/兼容非 File `test_runners_and_mcp.py` 幂等全绿 |
| `INSTALL-OFFLINE-01..14` | 2 行 POSIX 启动器（空格路径安全、`<base_python> -I -S` + `.venv/bin/python -I` + `adopt_maintenance_lock_fd()` `FD_CLOEXEC`）全入口获共享锁；全入口 `GCMCP_WORKER_CHILD=1` 拒自维护（含 `host`）；驻留 MCP 预检不卸载服务；卸载后竞态获锁失败按 `was_loaded` 恢复；结构化 `maintenance_drain` 防永久卡死 + `active_tasks==0` 即时刷心跳；`isinstance(caps.get("file_tools"), dict)` 兼容降级；Phase 2→3 `./install.sh` 活跃任务保护全绿 |
| `MIGRATION-SCRIPT-01` / `MIGRATION-FIXTURE-02` / `A5-SYMLINK-01` / `FILE-LIMIT-01..02` | `scripts/verify_isolation_macos.py` 5 项真实 Seatbelt、全部 6 个迁移测试文件（含 `test_phase2_review_regressions.py` 与 Fake Runner 升级）与 `tests/test_wake.py` 全绿；Unicode `ß` 与有界资源全绿 |
