# GCmcp 在线安装脚本与纯运行时分发设计方案（v1.1.0）

> **适用基线**：远端 `main`（`76554ef`，`v1.0.0`，已包含 `.github/workflows/ci.yml`、`.gitignore` 忽略 `.gcmcp-maint-coord.lock` 以及 Phase 1–3 全套离线维护门禁与 5 段 SBPL 隔离）。实施前请先确保本地 `main` 已同步至远端最新提交。
> **目标**：新增优雅、安全、可维护的在线一键安装方式（仅安装运行必需文件，不含 `src/`、`tests/`、`docs/`、`.git/`、`pytest` 等开发期内容），同时 100% 保留本地 `git clone` + `./install.sh` 开发者安装模式，并补齐 `gcmcp uninstall` 与自动发布流水线。

---

## 1. 目标目录拓扑对比

### 1.1 核心架构决策：程序目录与总线状态分离 + 不可变版本子目录

在线纯运行时模式将默认 `install_root` 放在 **`~/.local/share/gcmcp`**（与 `~/.local/bin/`、`~/.cache/gcmcp/` 对齐 XDG 规范），与总线数据目录 **`~/.gcmcp`**（`GCMCP_BUS_DIR`）严格解耦，避免：
- 清理或重置 `~/.gcmcp` 任务数据库、排查 `gcmcp doctor` 体积时误混入 `.venv`；
- 在线安装目录落入默认授权根 `~/Projects` 造成边界混淆或误保护。

在 `<install_root>` 内采用 **稳定锁锚点 + 不可变版本子目录 `releases/<tag>/`**：
- 新版本可在**卸载旧 Worker 之前**完成下载、校验与 `.venv` 构建（构建路径即最终路径，无需搬迁 venv）；
- `.gcmcp-maintenance.lock`、`.gcmcp-maint-coord.lock`、`.gcmcp-install-id`、`.gcmcp-install-manifest.json` 跨升级 **inode 永久不变**。

### 1.2 双模式落盘清单对比

| 落盘位置 | 在线纯运行时模式（`release`） | 本地 Clone 源码模式（`editable`） | 职责与安全边界 |
| :--- | :--- | :--- | :--- |
| **`<install_root>` 默认路径** | `~/.local/share/gcmcp`（可 `--install-root`） | `<git_clone_dir>`（如 `~/Projects/GCmcp`） | 控制平面根；严禁过宽根或与 `bus_dir` 重叠 |
| **稳定控制锚点** | `<install_root>/.gcmcp-install-id`<br>`<install_root>/.gcmcp-maintenance.lock`<br>`<install_root>/.gcmcp-maint-coord.lock`<br>`<install_root>/.gcmcp-install-manifest.json` | `<repo>/.gcmcp-install-id`<br>`<repo>/.gcmcp-maintenance.lock`<br>`<repo>/.gcmcp-maint-coord.lock`<br>`<repo>/.gcmcp-install-manifest.json`（gitignore） | 跨版本固定 inode，承载共享/独占维护锁、实例 ID 与安装元数据 |
| **活动版本指向** | `<install_root>/current -> releases/vX.Y.Z`<br>`<install_root>/.staging/`（仅维护期临时存在，mode `0700`） | 无（`<repo>` 即 `runtime_root`） | `current` 为诊断与自检指针；升级验证通过后清理旧 `releases/*` |
| **可信脚本目录**（`<runtime_root>/scripts/`） | `releases/vX.Y.Z/scripts/`：**仅 4 个运行必需文件**：<br>• `launcher.py`<br>• `maintenance_gate.py`<br>• `com.local.gcmcp.worker.plist.example`<br>• `wait_pr_ci.sh` | `<repo>/scripts/`：含上述 4 文件 + `verify_isolation_macos.py` 等开发验证脚本 | 由外部 `<base_python> -I -S` 执行，严禁从 `.venv` 导入 |
| **版本标记文件** | `releases/vX.Y.Z/.gcmcp-release-meta.json` | 无 | 运行时自发现 `install_root` 与 `release` 模式的非符号链接锚点 |
| **Python 运行时**（`<runtime_root>/.venv/`） | `releases/vX.Y.Z/.venv/`：<br>• 仅含 `gcmcp-*.whl` 与锁定生产依赖（`mcp` 及其传递依赖）<br>• **无 `pytest` 等 dev 依赖** | `<repo>/.venv/`：<br>• editable 指向 `src/gcmcp`<br>• 含 `dev` 依赖组（`pytest` 等） | 生产入口一律经 `launcher.py` 以 `.venv/bin/python -I -m gcmcp.*` 启动 |
| **源码 / 测试 / 文档 / Git** | **全部不存在**（无 `src/`、`tests/`、`docs/`、`.git/`、`pyproject.toml`、`uv.lock`、`install.sh`） | 完整保留 | Release 构建采用**白名单显式打包**，从源头杜绝开发期文件落盘 |
| **总线与入口层**（两模式完全一致） | `$BUS_DIR/bin/{gcmcp,gcmcp-worker,gcmcp-mcp}`（2 行 POSIX 包装器）<br>`$BUS_DIR/scripts/wait_pr_ci.sh`<br>`$BUS_DIR/{bus.db*,capabilities.json,wake,worker.lock,logs/,task_tmp/}`<br>`~/.local/bin/{gcmcp,gcmcp-worker,gcmcp-mcp}`（软链至 `$BUS_DIR/bin/*`）<br>`~/Library/LaunchAgents/com.local.gcmcp.worker.plist` | **完全一致** | 100% 共享同一套 Phase 3 入口、LaunchAgent 与离线门禁协议 |

> **包装器指向细节**：在 `release` 模式下，`$BUS_DIR/bin/gcmcp*` 2 行包装器直接指向规范真实路径 `<install_root>/releases/<tag>/scripts/launcher.py`（在双独占锁下原子 `os.replace` 更新），避免运行时入口经过符号链接；同时保持 `<install_root>/current` 原子指向 `releases/<tag>` 便于审计与排错。

---

## 2. 分发制品与打包机制

### 2.1 分发形态权衡

不采用 PyInstaller/Nuitka 单二进制（会破坏 `worker.py` 的 `sys.executable -I -S -c _GATE_EXEC_SCRIPT` 受监督启动门控与 `base_python -I -S` 离线维护隔离，且引入双架构代码签名/公证成本）；也不采用“仅发 wheel + 拉取 raw 散文件”（无法原子校验且易受 `main` 飘移影响）。

采用 **轻量纯运行时 Bundle（`tar.gz`, ~150KB）+ 独立 Wheel + `install-online.sh` + `SHA256SUMS.txt`**：架构无关（一套制品通吃 Apple Silicon 与 Intel macOS），与 Phase 3 隔离架构天生契合。

### 2.2 GitHub Release 制品清单与 Bundle 内部结构

每次打标签 `vX.Y.Z` 发布以下 4 个顶层 Release Assets：
1. `gcmcp-runtime-vX.Y.Z.tar.gz`（在线安装与 `gcmcp update` 的唯一核心制品，确定性打包：排序归档、归零 mtime/uid/gid）
2. `gcmcp-X.Y.Z-py3-none-any.whl`（标准纯 Python wheel，供独立审计或高级集成）
3. `install-online.sh`（随 Release 冻结的引导脚本，避免 `curl | bash` 拉取可变 `main` 分支）
4. `SHA256SUMS.txt`（覆盖以上 3 个文件的标准 `shasum -a 256` 清单）

`gcmcp-runtime-vX.Y.Z.tar.gz` 内部仅包含白名单允许的运行必需文件：

```text
gcmcp-runtime-v1.1.0/
├── RELEASE_MANIFEST.json          # schema_version=1, version, tag, git_sha, requires_python, 每个内部文件的精确 sha256 与 size
├── requirements.txt               # uv export --frozen --no-dev --no-emit-project --generate-hashes --format requirements-txt
├── wheels/
│   └── gcmcp-1.1.0-py3-none-any.whl
└── scripts/
    ├── launcher.py
    ├── maintenance_gate.py
    ├── com.local.gcmcp.worker.plist.example
    └── wait_pr_ci.sh
```

### 2.3 三层供应链完整性与依赖锁定（全部 fail-closed）

1. **层 1（归档级）**：下载 `gcmcp-runtime-vX.Y.Z.tar.gz` 与 `SHA256SUMS.txt` 后，严格比对 tarball SHA-256（拒绝缺失、多行歧义或非 64 位 hex）。
2. **层 2（安全解包 + 文件级）**：禁止直接 `tar -xzf`；由 Python `tarfile` 逐项预检成员路径，**拒绝任何绝对路径、`..` 穿越、符号链接/硬链接/设备/FIFO 成员**；解包后逐一核验 `RELEASE_MANIFEST.json` 中每个文件（wheel、`requirements.txt`、4 个脚本）的 SHA-256 及 `manifest["tag"] == expected_tag`、`manifest["schema_version"] <= SUPPORTED_SCHEMA_VERSION`。
3. **层 3（传递依赖哈希锁定）**：在 `releases/<tag>/.venv` 中执行：
   ```bash
   uv venv --python ">=3.11,<3.15" "$RELEASE_DIR/.venv"
   uv pip install --python "$RELEASE_DIR/.venv/bin/python" \
     --require-hashes --no-deps --only-binary :all: -r "$STAGE/requirements.txt"
   uv pip install --python "$RELEASE_DIR/.venv/bin/python" \
     --no-deps "$STAGE/wheels/gcmcp-${VERSION}-py3-none-any.whl"
   uv pip check --python "$RELEASE_DIR/.venv/bin/python"
   ```
   `--require-hashes --no-deps` 确保所有传递依赖严格匹配 `uv.lock` 审计过的 SHA-256；`--only-binary :all:` 杜绝在无 Xcode CLT 的宿主机上意外触发 sdist 编译。

### 2.4 版本号单一真相源与 Workflow 自动化

- **版本号单一真相源**：`pyproject.toml` 维护正式版本号，`src/gcmcp/__init__.py` 改为优先通过 `importlib.metadata.version("gcmcp")` 读取（未安装开发态回退兜底）；Release CI 硬校验 `tag.lstrip("v") == pyproject.toml version`。
- **扩展 `.github/workflows/ci.yml`**：在现有 `pytest` + `verify_isolation_macos.py` 基础上，增加 `scripts/build_release_bundle.py` 构建测试 bundle → `scripts/install-online.sh --bundle-file ... --checksums-file ... --no-launchagent` 安装到临时目录 → 断言无 `src/`/`tests/`/`docs/`/`.git/`/`pytest`，校验 `doctor --json`、5 段 SBPL 隔离与卸载闭环。
- **新增 `.github/workflows/release.yml`**（`push: tags: ["v*"]`）：`verify`（单测 + Seatbelt + tag/version 一致性校验）→ `build-and-smoke`（`uv build --wheel` + `uv export` + `build_release_bundle.py` + 离线安装冒烟测试）→ `publish`（`actions/attest-build-provenance@v2` 生成 SLSA 证明 + `softprops/action-gh-release@v2` 发布 4 个 Release Assets）。

---

## 3. 在线安装脚本（`scripts/install-online.sh`）流程与参数设计

### 3.1 独立薄引导脚本，零维护逻辑分叉

保留仓库根目录 `install.sh` 服务本地 `git clone` 开发者，新增 `scripts/install-online.sh`（同步作为 Release Asset 发布）作为在线安装入口：
- 若有人误对根目录 `install.sh` 执行 `curl | bash`（无本地 `pyproject.toml`/`src/gcmcp`），`install.sh` 立即 fail-closed 报错并打印正确的 Release 安装命令；
- `scripts/install-online.sh` 仅做薄引导（环境校验、版本解析、下载校验、提取可信 `maintenance_gate.py`），随后直接移交 `<BASE_PYTHON> -I -S <staged>/maintenance_gate.py install-release ...`，与 `./install.sh`、`gcmcp update` **100% 共享同一套 Phase 3 离线维护门禁**。

### 3.2 调用方式与参数设计

- 最新稳定版：从 GitHub Release `releases/latest/download/install-online.sh` 拉取并通过管道交由 `bash` 执行。
- 固定版本 / 自定义路径：从 `releases/download/v1.1.0/install-online.sh` 拉取，配合 `bash -s -- --version v1.1.0 --install-root "$HOME/.local/share/gcmcp" --bus-dir "$HOME/.gcmcp"`。

| 参数 | 环境变量兜底 | 默认值 | 约束与语义 |
| :--- | :--- | :--- | :--- |
| `--version <tag\|latest>` | `GCMCP_VERSION` | `latest` | 严格校验 `^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?$` |
| `--install-root <dir>` | `GCMCP_INSTALL_ROOT` | `~/.local/share/gcmcp` | 拒绝过宽根、拒绝与 `bus_dir` 重叠、拒绝已有 `.git`/`src/gcmcp`/`pyproject.toml` 的源码目录 |
| `--bus-dir <dir>` | `GCMCP_BUS_DIR` | `~/.gcmcp` | 拒绝过宽根与网络文件系统（SQLite WAL 要求） |
| `--repo <owner/repo>` | `GCMCP_RELEASE_REPO` | `ctrlshiftaltdel/GCmcp` | 仅允许 `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$` |
| `--bundle-file <path>` + `--checksums-file <path>` | — | 无 | 本地离线包模式（供 CI 冒烟与离线内网部署，仍强制校验 SHA-256） |
| `--switch-install-root` | — | 关闭 | 显式确认将现有 `bus_dir`/LaunchAgent 从另一个 `install_root`（如本地 clone）迁移至当前目标 |
| `--no-restart` | — | 关闭 | 完成安装切换但不启动/重载 LaunchAgent |
| `--no-launchagent` | — | 关闭 | 仅安装运行时与 `$BUS_DIR/bin/*`，不写入 `~/Library/LaunchAgents/`（供 CI / 手动管理） |
| `--dry-run` | — | 关闭 | 解析版本、校验路径与锁状态后输出计划即退出，零磁盘写入 |

### 3.3 端到端安全执行流程与关键细节

1. **`curl | bash` 截断防护**：脚本全部逻辑封装在 `main() { ... }; main "$@"` 末尾调用，`set -euo pipefail` + `umask 077`，硬拒绝 `GCMCP_WORKER_CHILD=1`（exit 2）。
2. **免 Xcode CLT 弹窗的外部 `BASE_PYTHON` 解析**：若已有活跃 `runtime_root/.venv/pyvenv.cfg` 先读其 `home/python3`；否则 `uv python find '>=3.11'`；仍为空时执行 `uv python install 3.12` 再 `uv python find`；最后验证 `$BASE_PYTHON -I -S -c 'import sys; assert sys.version_info >= (3, 9)'` 且 `realpath` 严格位于 `install_root` 之外。
3. **不触发 GitHub API 匿名限流**：`latest` 解析采用 `curl -fsSI --proto '=https' --tlsv1.2 --proto-redir '=https'` 请求 `<repo>/releases/latest`，从 302 `Location` 头部提取精确 `vX.Y.Z` tag，再固定拉取 `/releases/download/vX.Y.Z/...`。
4. **规避 `-I -S` 下 Python SSL 证书坑**：`maintenance_gate.py` 在 `gcmcp update`（release 模式）下载制品时，统一调用 `/usr/bin/curl -fsSL --proto =https --tlsv1.2 --proto-redir =https ...` 借助 macOS Keychain 证书并兼容代理，再用 Python `hashlib.sha256` 校验。
5. **预构建 + 离线门禁切换**：
   - **预构建阶段（旧 Worker 零中断）**：持 `install_root/.gcmcp-maint-coord.lock` → 校验与现有 plist/`bus_dir`/旧 `install_root` 一致性 → 复核归档与 `RELEASE_MANIFEST.json` 全部文件 SHA-256 → 解包至 `releases/vX.Y.Z/` → `uv venv` + `uv pip install --require-hashes --no-deps --only-binary :all:` → 校验 SQLite `>= 3.35.0` & `import gcmcp` 冒烟（任一步失败仅删 `releases/vX.Y.Z/`，旧 Worker 零中断）。
   - **离线切换阶段**：`lsof` 预检非 Worker 持锁者（遇驻留 MCP 直接 fail-closed 不卸载）→ 结构化 `maintenance_drain` 排空活跃任务 + 核验无 `committing`/`cleanup_status='pending'` 文件任务 → 卸载 LaunchAgent（记录 `was_loaded`）→ 6s 获双独占锁 → 原子更新 `current` / `$BUS_DIR/bin/gcmcp*` / `~/.local/bin/*` / plist / manifest → 释放双锁 → reload LaunchAgent → 5s 验证新心跳与 `install_instance_id` → 心跳通过后清理旧 `releases/*` → 释放 coord 锁 → 运行 `$BUS_DIR/bin/gcmcp doctor`。

---

## 4. 运行时自发现与核心模块适配细节

### 4.1 关键坑点：`get_install_root()` 在 Wheel 模式下的 5 处断链

当前代码库中存在 **3 处硬编码 `Path(__file__).resolve().parents[N]`**：
- `src/gcmcp/config.py`：`get_install_root()` 返回 `Path(__file__).resolve().parents[2]`
- `src/gcmcp/cli.py`：`PROJECT_ROOT = Path(__file__).resolve().parents[2]`
- `src/gcmcp/runners/shell.py`：`_PROJECT_ROOT = Path(__file__).resolve().parents[3]`

当 `gcmcp` 作为 wheel 安装到 `<install_root>/releases/vX.Y.Z/.venv/lib/python3.12/site-packages/gcmcp/` 时，`parents[2]` 会错位到 `.../.venv/lib/python3.12`，引发 5 个致命故障：
1. `read_install_instance_id()` 找不到 `.gcmcp-install-id`，新 Worker 心跳校验必败；
2. `worker._is_maint_coord_lock_held()` 探测错位的 `.gcmcp-maint-coord.lock`，导致 `maintenance_drain` 被误判过期而立刻删除；
3. `isolation.build_protected_paths()` 将保护路径拼在 `.../.venv/lib/python3.12/...` 下，导致真实 `<install_root>`、脚本、锁文件与 `.venv/bin/` 全部裸奔；
4. 直接运行 `.venv/bin/gcmcp restart|update` 时 `PROJECT_ROOT / "scripts/maintenance_gate.py"` 不存在，且原 `cli.py` 用 `sys.executable`（`.venv/bin/python`）启动 `maintenance_gate.py`，违背“维护协调器不从 `.venv` 运行”的不变量；
5. `shell.py` 的 `_PROJECT_ROOT / "scripts/wait_pr_ci.sh"` 信任判定失效。

### 4.2 确定性自发现解法（零环境变量信任）

在 `src/gcmcp/config.py` 中引入只读结构体 `InstallLayout(install_root, runtime_root, install_mode, release_tag)` 并缓存（**绝不信任外部环境变量 `GCMCP_INSTALL_ROOT` 覆写已运行的包归属，防止环境注入绕过控制面自保护**）：

```python
def resolve_install_layout() -> InstallLayout:
    pkg_file = Path(__file__).resolve()
    venv_parent: Path | None = (
        Path(sys.prefix).resolve().parent if sys.prefix != sys.base_prefix else None
    )

    # 1. Release 模式（版本化子目录）：<install_root>/releases/<tag>/.venv
    #    使用 O_NOFOLLOW + S_ISREG + st_uid==euid 读取 .gcmcp-release-meta.json
    if venv_parent is not None:
        meta = _read_trusted_json_marker(venv_parent / ".gcmcp-release-meta.json")
        if (
            meta is not None
            and meta.get("install_mode") == "release"
            and venv_parent.parent.name == "releases"
            and (venv_parent / "scripts" / "launcher.py").is_file()
        ):
            inst_root = venv_parent.parent.parent
            return InstallLayout(
                install_root=inst_root,
                runtime_root=venv_parent,
                install_mode="release",
                release_tag=meta.get("tag"),
            )

    # 2. Editable / 本地源码模式：src/gcmcp/config.py
    if (
        len(pkg_file.parents) >= 3
        and pkg_file.parents[1].name == "src"
        and (pkg_file.parents[2] / "pyproject.toml").is_file()
        and (pkg_file.parents[2] / "scripts" / "launcher.py").is_file()
    ):
        root = pkg_file.parents[2]
        return InstallLayout(install_root=root, runtime_root=root, install_mode="editable")

    # 3. 本地源码仓库内的非 editable 安装（如 CI 中 uv sync --no-editable）
    if (
        venv_parent is not None
        and (venv_parent / "pyproject.toml").is_file()
        and (venv_parent / "scripts" / "launcher.py").is_file()
    ):
        return InstallLayout(install_root=venv_parent, runtime_root=venv_parent, install_mode="editable")

    # 4. 兜底（如单元测试隔离临时 venv）
    fallback = pkg_file.parents[2] if len(pkg_file.parents) >= 3 else pkg_file.parent
    return InstallLayout(install_root=fallback, runtime_root=fallback, install_mode="editable")
```

独立运行的 `scripts/launcher.py` 与 `scripts/maintenance_gate.py`（仅标准库）采用完全对称的 10 行判定：
- `runtime_root = Path(__file__).resolve().parent.parent`；
- 若 `runtime_root / ".gcmcp-release-meta.json"` 为可信普通文件（`O_NOFOLLOW`）且 `runtime_root.parent.name == "releases"` → `install_root = runtime_root.parent.parent`、`install_mode = "release"`；否则 `install_root = runtime_root`、`install_mode = "editable"`；
- `launcher.py` 始终对 `install_root / ".gcmcp-maintenance.lock"` 加 `LOCK_SH`，始终用 `runtime_root / ".venv/bin/python"` 启动运行时，始终用 `runtime_root / "scripts/maintenance_gate.py"` 转发维护命令。

### 4.3 `ProtectedPaths` 与 Stage 5 SBPL 精确适配（`src/gcmcp/isolation.py`）

| 检查点 | `editable` 模式（保持现有测试 100% 兼容） | `release` 模式（纯运行时全量锁定） |
| :--- | :--- | :--- |
| **`protected_runtime_subtrees`** | `<install_root>/src`、`.venv`、`scripts`、`.git`、`sys.path` / `.pth` 审计目录 | **整个 `<install_root>`**（覆盖 `releases/`、`current`、`.venv/`、`scripts/`、`.staging/`、`.gcmcp-*`）+ `<runtime_root>/.venv`、`scripts`、`sys.path` / `.pth` 审计目录 |
| **`protected_exact_files`** | 原清单 + `<install_root>/.gcmcp-install-manifest.json` | `<install_root>/.gcmcp-{install-id,maintenance.lock,maint-coord.lock,install-manifest.json}`、`current`、`<runtime_root>/.gcmcp-release-meta.json`、`$BUS_DIR/bin/gcmcp*`、`$BUS_DIR/scripts/wait_pr_ci.sh`、`~/.local/bin/gcmcp*`、LaunchAgent plist |
| **防误伤其他目录** | 仅锁控制面子目录，`docs/`/`tests/` 仍可开发编辑 | 安装期与 `build_protected_paths()` 均强制拒绝过宽根及 `~/.local`、`~/.local/share`、`~/Projects` 等共享父目录（否则抛 `IsolationError` fail-closed）；默认 `~/.local/share/gcmcp` 仅锁自身子树 |
| **`_audit_sys_path_and_pth()`** | 审计 `inst_root/.venv/lib` 与 `Path(sys.prefix)/lib` | 审计 `runtime_root/.venv/lib`（即 `Path(sys.prefix)/lib`），不再错找 `inst_root/.venv/lib` |

> 当测试显式传入 `build_protected_paths(install_root=custom_dir)` 时，仅当 `custom_dir` 存在可信 `release` 锚点（`.gcmcp-install-manifest.json` 声明 `"install_mode": "release"`，或存在 `releases/` 且无 `src/` 与 `.git/`）时启用整目录锁定，否则走 `editable` 细粒度锁定，确保既有测试零回归。

### 4.4 `launcher.py` / `maintenance_gate.py` / `cli.py` / `shell.py` 适配要点

1. **`scripts/launcher.py`**：维护直通子命令扩展为 `("update", "restart", "uninstall")`，三者均拒绝 `GCMCP_WORKER_CHILD=1`、跳过 `LOCK_SH`，直接 `os.execv(sys.executable, [sys.executable, "-I", "-S", str(runtime_root / "scripts" / "maintenance_gate.py"), ...])`。
2. **`src/gcmcp/cli.py`**：
   - 删除顶部 `PROJECT_ROOT` 硬编码，改用 `config.get_install_root()` / `config.get_runtime_root()`；
   - 直接通过 `.venv/bin/gcmcp restart|update|uninstall` 调用时，从 `Path(sys.prefix) / "pyvenv.cfg"` 解析位于 `.venv` 之外的 `base_python` 再以 `-I -S` 启动 `maintenance_gate.py`（无法解析则 fail-closed）；
   - `gcmcp update` 增加 `--version`、`--check`、`--force`、`--no-restart`；新增 `gcmcp uninstall` 子命令（`--purge-bus`、`--purge-cache`、`--remove-venv`、`--yes`、`--force`）；
   - `gcmcp doctor` 增补输出：`version`、`install_mode`、`install_root`、`runtime_root`、`release_tag`、本地与活跃 Worker `install_instance_id` 一致性告警、`$BUS_DIR/bin/gcmcp*` 及 `base_python` 可执行性检查。
3. **`src/gcmcp/runners/shell.py`**：移除 `_PROJECT_ROOT = Path(__file__).resolve().parents[3]`，改为 `config.get_runtime_root() / "scripts" / "wait_pr_ci.sh"`。
4. **`gcmcp update` 双模式分流**：
   - `release` 模式：通过 `/usr/bin/curl` 解析 `latest` 或指定 `--version vX.Y.Z`，同版本无 `--force` 时直接退出 0 不扰动 Worker；预构建失败零中断旧 Worker；切换后心跳失败保留旧 `releases/<old>` 不自动降级（防 DB schema 逆行）。
   - `editable` 模式：拒绝 `--version`（提示用 `git checkout <tag> && ./install.sh`）；`--check` 只读展示分支/commit；升级继续走 `git pull --ff-only` + `uv sync`。

---

## 5. 双模式共存、迁移防呆与卸载清理范围

### 5.1 共存与切换防呆规则

1. **防误覆写源码目录**：`install-online.sh` 与 `maintenance_gate.py install-release` 检查目标 `--install-root` 若含 `.git` / `src/gcmcp` / `pyproject.toml`，直接 fail-closed 拒绝。
2. **检测活跃安装来源（防止脑裂）**：通过解析现有 `$BUS_DIR/bin/gcmcp-worker` 包装器中的 `launcher.py` 路径反推当前活跃 `prev_install_root`：
   - `prev_install_root == target_install_root`：正常原地升级/重装；
   - `prev_install_root != target_install_root` 且未传 `--switch-install-root`：**fail-closed 拒绝**，提示加 `--switch-install-root` 或先运行 `gcmcp uninstall`；
   - 显式传 `--switch-install-root` 时执行**跨安装根安全迁移协议**：
     1. 按**规范字典序**同时获取 `prev_install_root/.gcmcp-maint-coord.lock` 与 `target_install_root/.gcmcp-maint-coord.lock`（杜绝 AB-BA 死锁）；
     2. 卸载旧 LaunchAgent 前对 `prev_install_root/.gcmcp-maintenance.lock` 执行 `lsof` 驻留客户端预检（若为 Phase 2 旧直连安装则触发既有 Phase 2→3 切换保护）；
     3. 触发 `maintenance_drain` 排空旧 Worker；
     4. 卸载 LaunchAgent 后获取三把独占锁（`prev` 维护锁、`target` 维护锁、`bus_dir/worker.lock`），原子切换 `$BUS_DIR/bin/gcmcp*`、`~/.local/bin/gcmcp*` 与 plist 至 `target_install_root`，释放锁并验证新心跳匹配 `target_install_root/.gcmcp-install-id`；
     5. **绝不删除 `prev_install_root`**。

### 5.2 `gcmcp uninstall` 清理范围与安全边界

遵守与 `update` 同等级前置门禁（拒 `GCMCP_WORKER_CHILD=1`、持 coord 锁、`lsof` 拒驻留客户端、排空活跃任务并拒绝未恢复 `committing`/`cleanup_status='pending'` 任务）：

| 目标对象 | 默认 `gcmcp uninstall` | 加 `--purge-bus`（需 `--yes` 或 TTY 确认） | 加 `--purge-cache` / `--remove-venv` | 安全边界 |
| :--- | :--- | :--- | :--- | :--- |
| LaunchAgent plist | `launchctl unload -w` 并删除 | 同左 | 同左 | 仅操作固定 label |
| `$BUS_DIR/bin/gcmcp*` & `$BUS_DIR/scripts/wait_pr_ci.sh` | 删除（空 `bin/` 一并清理） | 随 `$BUS_DIR` 删除 | 同左 | 仅删白名单文件 |
| `~/.local/bin/gcmcp*` | **仅当软链指向 `$BUS_DIR/bin/gcmcp*` 时删除** | 同左 | 同左 | 绝不误删非 GCmcp 文件 |
| `release` 模式 `<install_root>` | `chdir($HOME)` 后整目录删除 | 同左 | 同左 | 校验 manifest 为 `release`、非过宽根、无 `.git`/`src/` |
| `editable` 模式 `<install_root>` | **仅删 `.gcmcp-{install-id,maintenance.lock,maint-coord.lock,install-manifest.json}`** | 同左 | `--remove-venv` 额外删 `.venv/` | 永不删除源码与 `.git` |
| `$BUS_DIR` 数据（`bus.db*`、`logs/`、`wake` 等） | **保留** | 校验非过宽根后整目录删除 | 同左 | 防误删历史任务与审计日志 |
| `~/.cache/gcmcp` | **保留** | **保留** | `--purge-cache` 删除 | **永不触碰** `~/.codex` / `~/.gemini/antigravity-cli` |

---

## 6. 分步实施计划与强制验证矩阵

### 6.1 分步实施清单

- **Step 1（自发现与隔离底座）**：
  - `src/gcmcp/__init__.py`（优先 `importlib.metadata.version("gcmcp")`）
  - `src/gcmcp/config.py`（新增 `InstallLayout`、`resolve_install_layout()`、`get_runtime_root()`、`get_install_mode()`、`read_install_manifest()`，重写 `get_install_root()`）
  - `src/gcmcp/isolation.py`（`build_protected_paths()` 区分 `release` 整目录锁定与 `editable` 细粒度锁定，修正 `_audit_sys_path_and_pth()`）
  - `src/gcmcp/runners/shell.py`（用 `config.get_runtime_root()` 替换 `_PROJECT_ROOT`）
  - `.gitignore`（补充 `.gcmcp-install-manifest.json`）
- **Step 2（启动器、维护门禁与 CLI）**：
  - `scripts/launcher.py`（区分 `install_root` / `runtime_root`，`uninstall` 加入维护直通列表）
  - `scripts/maintenance_gate.py`（新增 `install-release`、`uninstall`、`release` 模式 `update`、跨 `install_root` 双 coord 锁字典序迁移协议）
  - `src/gcmcp/cli.py`（移除 `PROJECT_ROOT` 硬编码、外部 `base_python -I -S` 转发、扩展 `update`、新增 `uninstall`、增强 `doctor`）
  - `install.sh`（本地源码仓防呆检测、透传 `--switch-install-root` / `--no-launchagent`）
- **Step 3（打包与在线引导）**：
  - 新增 `scripts/build_release_bundle.py`（白名单确定性组装 `gcmcp-runtime-vX.Y.Z.tar.gz`、`RELEASE_MANIFEST.json`、`SHA256SUMS.txt`）
  - 新增 `scripts/install-online.sh`（薄引导在线安装脚本）
- **Step 4（CI/CD、测试与文档）**：
  - 扩展 `.github/workflows/ci.yml`（增加 bundle 构建与纯运行时冒烟验证）
  - 新增 `.github/workflows/release.yml`（Tag 校验、构建、冒烟、SLSA 证明、发布 4 个 Release Assets）
  - 新增 `tests/test_release_distribution.py`（覆盖下方全量验证矩阵）
  - 更新 `README.zh-CN.md`（补充在线安装、固定版本、升级、卸载与双模式切换说明）

### 6.2 强制验证矩阵

| 用例编号 | 验证场景与强制断言 |
| :--- | :--- |
| `DIST-LAYOUT-01` | 从真实构建的 `gcmcp-runtime-vX.Y.Z.tar.gz` 离线安装到临时 `install_root`：断言不存在 `src/`、`tests/`、`docs/`、`.git/`、`pyproject.toml`、`pytest`；仅存在 4 个运行脚本、`.venv`、manifest 与稳定锁锚点 |
| `DIST-DISCOVERY-01..03` | wheel 安装进 `releases/vX.Y.Z/.venv/lib/python*/site-packages/gcmcp/` 后，分别经 `$BUS_DIR/bin/gcmcp` 与直接 `.venv/bin/python -m gcmcp.*` 验证：`get_install_root()`、`get_runtime_root()`、`get_install_mode() == "release"`、`read_install_instance_id()`、`worker._is_maint_coord_lock_held()`、`shell._is_trusted_wait_pr_ci_script()` 全部精确无错位 |
| `DIST-SBPL-01..02` | `release` 模式下运行真实 macOS `sandbox-exec` 探测：写入 `<install_root>` 任意路径均被 Stage 5 阻断；同级无关目录正常可写；过宽 `install_root` 触发 fail-closed `IsolationError` |
| `DIST-INTEGRITY-01..03` | 篡改 tarball 1 字节、篡改 `RELEASE_MANIFEST.json` 内单个脚本、构造含 `../` 或符号链接成员的恶意 tar 包：安装器与 `maintenance_gate.py` 均在卸载旧服务前 fail-closed 中止且零残留 |
| `DIST-PREBUILD-FAIL-01` | 模拟 `uv pip install` 失败或 SQLite 版本不达标：旧 `releases/v1.0.0` Worker 全程未被卸载或中断，`current` 与 `$BUS_DIR/bin/*` 保持原样，临时 `releases/v1.1.0` 被清理 |
| `DIST-GATE-01..04` | `GCMCP_WORKER_CHILD=1` 在 `install-online.sh` / `update` / `restart` / `uninstall` 全入口被拒；驻留 `gcmcp-mcp` 持锁时均在卸载前 fail-closed；带空格路径正常工作；升级后 `.gcmcp-install-id` 不变且旧 `releases/*` 已清理 |
| `DIST-COEXIST-01..03` | 1. 对含 `.git`/`src/gcmcp` 的目录运行 `install-online.sh` 被拒；2. 已有 `editable` 活跃安装时，无 `--switch-install-root` 被拒，带 `--switch-install-root` 正确预检旧锁并切换且不删原仓；3. `editable` 模式运行 `gcmcp update --version v1.0.0` 被拒 |
| `DIST-UNINSTALL-01..03` | 1. `release` 默认卸载删 plist、`$BUS_DIR/bin/*`、匹配软链及 `install_root`，保留 `bus.db` 与无关软链；2. `--purge-bus --yes` 清理 `$BUS_DIR`，绝不触碰 `~/.codex` / `~/.gemini/antigravity-cli`；3. `editable` 卸载绝不删源码与 `.git` |
| `REGRESSION-01` | 现有全量 `.venv/bin/pytest -q` 与 `.venv/bin/python scripts/verify_isolation_macos.py` 100% 通过，本地 `git clone` + `./install.sh` 行为零退化 |
