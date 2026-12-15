# SkillGuard P2-1 实施方案：PyPI 分发、`uvx` 一行启动与 OIDC 自动发版 (`PLAN_P2_1.md`)

> 目标：将 `yuchen-dao/skillguard` 改造为可脱离 Git 仓库独立运行的标准 Python Wheel 包，通过 GitHub Actions Trusted Publishing (OIDC) 自动发布至 TestPyPI / PyPI，实现全新环境下的 `uvx skillguard-mcp` 一行命令零配置启动，并保证内置快照、规则资产与 7 个 MCP 工具完整可用。

---

## 一、P2 主体路线审视与微调结论
1. **保持 `P2-1 → P2-2 → P2-3` 主顺序**，先行降低接入与安装门槛。
2. **锁定包名 `skillguard-mcp`**（规避 PyPI 已有 `skillguard-cli` 混淆），直接对齐 `uvx skillguard-mcp` 一行启动，并保留 `skillguard` CLI 入口（支持 `skillguard mcp`、`skillguard doctor`）。
3. **前置三道 Wheel 工程闸门**：
   - 使用 `importlib.resources`（`skillguard/paths.py`）统一寻址只读内置资产（`skillguard/_assets/...`），缓存严格写入用户可写目录；
   - 保持主依赖轻量（仅 `PyYAML>=6.0`），确保 `uvx` 毫秒级冷启动，重型向量模型维持可选 extra；
   - MCP `stdio` 启动前置环境变量与 `stderr` 日志静默，确保 `stdout` 100% 纯净。
4. **发版与推广节奏**：P2-1 在本地与 TestPyPI 冒烟验通后通过 GitHub Release 触发 PyPI OIDC 自动发布，待 P2-2（多端 Hook/Rules 一键初始化）就绪后再启动 P2-3 对外推广。

---

## 二、具体改造清单

### 1. 统一资产与缓存路径：`skillguard/paths.py`
- `resolve_asset_path(rel_path)`：按优先级 `SKILLGUARD_ASSET_DIR` → `importlib.resources.files("skillguard").joinpath("_assets", rel_path)` → 开发态仓库根目录回退。
- `get_cache_dir()`：优先 `SKILLGUARD_CACHE_DIR`，否则返回 `%LOCALAPPDATA%/skillguard`（Windows）或 `$XDG_CACHE_HOME/skillguard`（POSIX），绝不写入只读 `site-packages`。
- 改造 `skillguard/online_discovery.py`（`public_skill_index.json.gz`）与 `skillguard/engine.py`（`vendor_rules`）接入 `resolve_asset_path`。

### 2. CLI 与 MCP `stdout` 纯净度护栏
- `skillguard/mcp_server.py`：`main()` 在启动前设置 `HF_HUB_DISABLE_PROGRESS_BARS=1`、`TOKENIZERS_PARALLELISM=false`、`TQDM_DISABLE=1`，并将 `logging` 定向到 `sys.stderr`。
- `skillguard/cli.py`：新增 `skillguard mcp`（启动 stdio MCP）与 `skillguard doctor`（打印版本、内置资产路径状态、可写缓存目录与 GitHub Token 探测结果）。

### 3. `pyproject.toml`（Hatchling Wheel）与 `.github/workflows/publish.yml`
- `pyproject.toml`：切换构建后端为 `hatchling>=1.25.0`，包名 `skillguard-mcp`，通过 `[tool.hatch.build.targets.wheel.force-include]` 将 `data/public_skill_index.json.gz`、`rules`、`vendor_rules` 打入 `skillguard/_assets/`。
- `.github/workflows/publish.yml`：构建 sdist + wheel → `twine check` + Wheel 资产清单断言 → 脱离源码仓 `/tmp` 虚拟环境执行 `skillguard doctor` 与 `skillguard-mcp` JSON-RPC 握手冒烟测试 → 通过 `pypa/gh-action-pypi-publish@release/v1` OIDC 发布至 `testpypi`（`workflow_dispatch`）与 `pypi`（`release: published`）。

### 4. 配套单测与验收标准
- 新增 `tests/test_packaging_assets.py`：校验内置快照/规则寻址、用户可写缓存目录隔离、以及导入 `skillguard.mcp_server` 零 `stdout` 污染。
- 验收底线：全部既有 + 新增单测全绿；本地离线打包 `.whl` 含完整 `_assets` 并在 `%TEMP%` 目录通过 `skillguard doctor` 与 `skillguard-mcp` 7 工具握手验证。
