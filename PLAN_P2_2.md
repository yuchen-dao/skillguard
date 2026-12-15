# SkillGuard P2-2 实施方案：`skillguard init` 多端自动调用初始化与 README 首屏模板 (`PLAN_P2_2.md`)

> 目标：新增 `skillguard init --client <antigravity|claude|cursor|codex|gemini|all>` 子命令，一次性完成「MCP Server 注册 + 自动调用规则 / Hook 注入」，解决「装了 MCP 但 Agent 忘调用」的落地痛点；全程遵循非破坏性合并、严格幂等、原子写入与 `--dry-run` 预览原则，并同步更新 `README.md` 首屏 `uvx` 极简接入模板。

---

## 一、CLI 接口与模块拆分
- **`skillguard/client_init.py`**：纯函数化两阶段规划/执行引擎（`plan_init(...) -> list[FileOp]` + `apply_ops(ops, dry_run=False)`）。
- **`skillguard/cli.py`**：挂载 `skillguard init` 子命令，支持 `--client`、`--scope <project|user>`、`--project-dir`、`--config-path`、`--with-hook`、`--dry-run`、`--uninstall`、`--force`。

## 二、5 大客户端默认路径映射
| 客户端 | MCP 注册配置 | 自动调用规则 / Hook |
| :--- | :--- | :--- |
| `claude` | `.mcp.json` / `~/.claude.json` (`mcpServers.skillguard`) | `CLAUDE.md` / `~/.claude/CLAUDE.md` 受管区块；`--with-hook` 写入 `.claude/settings.json` `hooks.UserPromptSubmit` |
| `cursor` | `.cursor/mcp.json` / `~/.cursor/mcp.json` (`mcpServers.skillguard`) | `.cursor/rules/skillguard.mdc`（`alwaysApply: true` + `managed-by` 标识） |
| `antigravity` | `~/.gemini/antigravity/mcp_config.json` (`mcpServers.skillguard`) | `.agent/rules/skillguard.md` / `~/.gemini/antigravity/global_rules.md` |
| `codex` | `.codex/config.toml` / `~/.codex/config.toml` (`[mcp_servers.skillguard]`) | `AGENTS.md` / `~/.codex/AGENTS.md` 受管区块 |
| `gemini` | `.gemini/settings.json` / `~/.gemini/settings.json` (`mcpServers.skillguard`) | `GEMINI.md` / `~/.gemini/GEMINI.md` 受管区块 |

## 三、四类安全幂等合并策略
1. **`json_merge`**：损坏 JSON 立即报 `error` 中止不写盘；保留兄弟 Server、其他顶层字段及用户已配 `env`（如 `GITHUB_TOKEN`）；Hook 去重不重复追加。
2. **`md_block`**：包裹在 `<!-- SKILLGUARD:BEGIN v1 -->` ... `<!-- SKILLGUARD:END -->` 之间，仅替换受管区块，前后用户文档原样保留。
3. **`toml_block`**：`tomllib` 语法校验 + `# SKILLGUARD:BEGIN v1` / `# SKILLGUARD:END` 注释块；保留用户注释与其他 Server，检测到手工 `[mcp_servers.skillguard]` 时自动 `skip` 避免重复定义。
4. **`standalone_rule`**：写入 `<!-- managed-by: skillguard-mcp -->` 标识；同名文件无受管标识时默认 `skip`，传 `--force` 方可覆写。

## 四、配套单测与验收（`tests/test_cli_init.py`）
覆盖冷创建、严格幂等、JSON 兄弟与 `env` 保留、损坏 JSON 中止、MD 前后文保留、TOML 注释与去重、独立规则保护、`--dry-run` 零写盘、`--uninstall` 精准卸载、Claude `--with-hook` 去重共 10 项离线测试。
