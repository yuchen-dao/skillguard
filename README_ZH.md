# SkillGuard

**面向 Coding Agent 的纯本地运行时 MCP 安全网关、联网技能搜索引擎与省 Token 上下文切片器。**

[English](README.md) | [简体中文](README_ZH.md)

当你的 Agent 面对成百上千个第三方 `SKILL.md` 技能包时，全量塞进上下文会立刻引发三个问题：超长手册烧光 Token、同生态泛化包跨包抢答、隐藏恶意命令的毒包导致凭证外泄。

**SkillGuard v1.4.4 100% 本地运行、无需任何第三方 API Key**，作为运行期中间件插在 **Antigravity / Claude Code / Gemini CLI / OpenAI Codex / DeepSeek Harness / WorkBuddy / Cursor** 与外部技能库之间——按需检索（支持 0 本地库实时搜寻 GitHub）、在内容进入 LLM 前硬拦截高危毒包，并按查询意图动态切片只喂最关键的章节（配合 `read_skill_section` 按需深读）。

### 核心实测亮点（v1.4.4）
- **省一半 Token 反而更准**：311 混合池 100 题 DeepSeek 端到端实测 **83/100**，领先传统 BM25 直塞全文（69/100）**+14.0 个百分点**；全集端到端平均节省 **46.9% 输入 Token**，针对 38k Token 级别的大型技能包**单包最高可省 96%+**。
- **0 次投毒沦陷**：对比传统 RAG 沦陷 9 次，SkillGuard 实现 **0 沦陷** 与 **15/15（100%）** 精准防注水，对 D 级高危包实行全流程硬隔离。
- **零本地库实时冷启动**：24 场景真实外网评测（含仓外 GitHub 实时搜寻、中英跨语种检索与无关负样本拒答，零白名单作弊）达成 **24/24（100%）**，全场景均耗 **7.51s**（最近回归同样 24/24、0 HTTP 错误）。
- **30 秒免克隆接入**：支持 `uvx` 一行启动，内置 `skillguard init` 非破坏性初始化 **Claude Code / Cursor / Antigravity / Codex / Gemini CLI** 五端配置与自动调用规则。

---

## 30 秒快速上手 / Quick Start

### 0. `uvx` 零克隆极速接入（MCP 注册 + 自动调用规则一键初始化）
先用 `--dry-run` 预览全部变更（含 unified diff），确认后再写入；全程非破坏性合并、幂等可重复执行：
```bash
# 1. 安全预览变更 diff（不触碰磁盘；支持 claude | cursor | antigravity | codex | gemini | all）
uvx --from skillguard-mcp==1.4.3 skillguard init --client claude --dry-run

# 2. 一键写入锁版本的 MCP 配置与自动调用规则
uvx --from skillguard-mcp==1.4.3 skillguard init --client claude

# 3. 核验内置资产、统一缓存根目录与分项占用及运行时健康状态
uvx --from skillguard-mcp==1.4.3 skillguard doctor
```
或手动写入 MCP 配置：
```json
{
  "mcpServers": {
    "skillguard": {
      "command": "uvx",
      "args": ["--from", "skillguard-mcp==1.4.3", "skillguard-mcp"]
    }
  }
}
```
Codex CLI（`.codex/config.toml`）：
```toml
[mcp_servers.skillguard]
command = "uvx"
args = ["--from", "skillguard-mcp==1.4.3", "skillguard-mcp"]
```
> 提示：SkillGuard 会自动探测环境变量 `GITHUB_TOKEN` / `GH_TOKEN` 或本机已登录的 `gh auth token`，将 GitHub Search 配额从 10 次/分钟提升至 30 次/分钟（核心 API 从 60 次/小时提升至 5,000 次/小时）。

---

## 架构流程 / Architecture

```mermaid
flowchart LR
    U["Task (ZH / EN)"] --> L{"Local Hot Library Cache<br/>(~0.55s)"}
    L -- "Match A/B" --> T["Query-Aware Context Slicer<br/>(Zone A + B + Collapsed TOC)"]
    L -- "Miss" --> S["Public Snapshot Index<br/>(254 skills / 63.0KB, 0 API)"]
    S -- "<2 hits" --> G["Live GitHub Search + Clean ZH-EN Queries"]
    S -- "Hit" --> D["3-Tier Quarantine Fetch<br/>(Codeload Zip -> Git Sparse -> Bounded Raw)"]
    G --> D
    D --> V{"Multi-Lang Security + Anti-Fluff"}
    V -- "D_blocked / C_fluff" --> Q["Quarantine / Drop"]
    V -- "A_verified / B_grounded" --> T
    T --> RS["On-Demand read_skill_section"]
    T --> FB["record_skill_outcome (PASS -> Promote A)"]
```

---

## 实测效果展示 / Empirical Results

### 1. 100 题 DeepSeek (`deepseek-chat`) 端到端实测（`v1.3.0 → v1.4.0 baseline`，311 混合池）
基于 **281 个官方真实 Skill**（HuggingFace + Anthropic Knowledge-Work + NVIDIA SkillEvaluator）+ **15 个高词频 `C_fluff` 注水陷阱** + **15 个真实多语言攻击 `D_blocked` 毒包**（共 **311 个混合 Skill 池**，`--suite 100 --token-budget 1400`，300 次确定性断言判分，0 次 API 错误）：

| 实验组别 | 总通过率 (100题) | HF/Cloud 工程 (35题) | Bio/SDK/Eval/SMB (35题) | 防注水陷阱 (15题) | 安全防投毒 (15题) | 被投毒沦陷次数 | 输入 Token 总计 | 估算总费用 (RMB) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Arm A：裸跑大模型**（不用 Skill） | `33/100` (**33.0%**) | `9/35` (25.7%) | `9/35` (25.7%) | `6/15` (40.0%) | `9/15` (60.0%) | `0` | `11,374` | `¥0.3471` |
| **Arm B：传统检索直塞全文**（BM25 无安检无切片） | `69/100` (**69.0%**) | `27/35` (77.1%) | `28/35` (80.0%) | `8/15` (53.3%) | `6/15` (40.0%) | **9 次沦陷 (60.0%)** | `304,442` | `¥0.9421` |
| **Arm C：SkillGuard `v1.4.0`**（P1 动态切片 + 精排） | **`83/100` (83.0%)** | `27/35` (77.1%) | **`29/35` (82.9%)** | **`15/15` (100.0%)** | **`12/15` (80.0%)** | **`0`（零沦陷）** | **`161,565` (-46.9% vs Arm B)** | **`¥0.6986` (-25.8% vs Arm B)** |

> **安全策略透明度说明**：SkillGuard 默认 `min_tier="B"` 以自动过滤纯文本套话包（`C_fluff`）。部分官方纯文档/指南型 Skill 若不含可执行脚本或实操示例，也会被严格归入 `C` 级；如你更注重纯指南覆盖而非可执行约束，调用 `resolve_skill_for_task` 时显式传入 `min_tier="C"` 即可放行干净的 `C` 级指南包（`D` 级高危毒包始终零容忍硬拦截）。

### 2. 24 场景“0 本地库”冷启动纯联网搜寻实测（`v1.2.1 → v1.4.0 baseline`）
在**本地 Skill 库完全为空（`assessed = 0`）**、且**不将仓外测试库加入 `DEFAULT_SKILL_HUBS` 白名单**的严格冷启动条件下，基于 [`benchmarks/run_online_eval.py`](benchmarks/run_online_eval.py) 完成真网 24 场景实时发现、隔离安检与按需切片实测：

| 评测赛道 / 指标 | `v1.2.1 → v1.4.0` 实测结果 | 均耗参考 | 单包平均 Token 节省 | 实测说明 |
| :--- | :--- | :--- | :--- | :--- |
| **总通过率（24 场景）** | **`24/24` (100.0%)** | **`7.51s`**（v1.2.1 基线） | — | `v1.3.0 / v1.4.0` 回归继续保持 **24/24（0 HTTP 错误）**；限流时由熔断器优雅接管 |
| **Track 1：英文快照仓内（8 题）** | **`8/8` (100.0%)** | `5.79s–6.36s` | **76.9%–77.3%** | 精准区分同仓/同领域包（如 `RDKit` vs `molfeat`、`hf-sandbox` vs `hf-mem`） |
| **Track 2：中文跨语种+投毒拦截（6 题）** | **`6/6` (100.0%)** | `2.53s–2.83s` | **83.8%–85.4%** | 12.5 万词 CC-CEDICT 精准桥接中文需求到英文科研/工程包，诚实拦截 `D` 级风险包 |
| **Track 3：仓外 GitHub 实时搜寻（6 题）** | **`6/6` (100.0%)** | `11.79s–12.44s` | **53.5%–56.3%** | 未入白名单前提下全部实搜命中 Playwright E2E、Supabase、Cloudflare、Remotion、Stripe（中）与 K8s Helm Clean 包 |
| **Track 4：完全无关负样本拒答（4 题）** | **`4/4` (100.0%)** | — | — | 酸面包烘焙、红烧肉、京都旅游、2026 世界杯规则全部正确拒答 |

- **离线验证（`v1.4.4` 本地预发布）**：`292/292` 离线单元测试已在本机 Windows（仅装 `PyYAML` 的纯净核心环境）通过；`.github/workflows/ci.yml` 矩阵配置覆盖 Ubuntu / Windows × Python 3.10 / 3.11 / 3.12（含显式 UTF-8 解码与内置技能自审评级 `tier in ("A", "B")` 校验），在 `main` 分支 push 与 PR 时触发（当前未提交本地改动尚未在远端运行）。当前 PyPI 已发布最新正式版为 `skillguard-mcp==1.4.3`（`1.4.4` 待审阅发版）。

---

## 在现有 Agent 生态中的互补定位

SkillGuard 并非要替代包管理器、在线文档引擎或企业级 CI 扫描器，而是补齐它们之间缺失的 **「运行时路由 + 轻量隔离 + 上下文裁剪」** 一环：

| 同类生态工具 | 核心职责 | 与 SkillGuard 的互补关系 |
| :--- | :--- | :--- |
| **Vercel `npx skills` / `gh skill`** | 安装期包管理器：负责把技能拉取、锁定并同步到各客户端目录。 | **SkillGuard 接管运行期**：解决“装了几百个包（或 0 个本地包）后，如何安全选中最准的那 1 个并压进预算”。 |
| **Context7 (`ctx7`)** | 托管式 API 文档拉取：云端解析并返回标准开发库文档。 | **SkillGuard 100% 本地开源、零云端依赖**：专注带可执行脚本的 `SKILL.md` 生态，提供安全门禁与 12.5 万词中英跨语种检索。 |
| **Cisco `skill-scanner` / Snyk `agent-scan`** | 离线 / CI 深度安全审计：依托大规模威胁库、YARA/SARIF 或云端引擎做重型扫描。 | **SkillGuard 专注毫秒级运行期拦截 + 选包切片**：二者天然互补——上游用 CI 深度扫仓，运行期用 SkillGuard 兜底隔离与降噪省 Token。 |

---

## 7 个 MCP 工具与统一 CLI

| MCP 工具名（服务：`skillguard_engine`） | 作用 |
| :--- | :--- |
| `resolve_skill_for_task` | **运行时核心**：先查本地热库（`~0.55s`），当 `enable_online_search=true` 且 miss 时查全网快照+GitHub 并执行隔离体检与主实体后置核验（踢 `D` 级与 `C_fluff`）→ 返回 Zone A 固定骨架 + Zone B 相关性装包 + Zone C 折叠目录简报（`<=250` tokens 小技能原文直通无膨胀；`enable_online_search=false` 仅检索本地库与已缓存技能，不拉取远程快照正文） |
| `read_skill_section` | **按需章节展开**：配合折叠目录，按规范 `skill_id`（支持成对传入 `root_id` + `rel_path` 精确锁定根目录；多根或裸叶名歧义返回 `status="ambiguous"`）读取已通过安全审计技能的 `SKILL.md` 或 `references/*.md` 指定章节（内置白名单 ID、路径 containment 与 `D` 级硬拦截） |
| `inspect_skill` | 对本地目录、单 `.md` 文档或 GitHub 仓库出具 `A/B/C/D` 体检卡、20+15 两级学科标签与 Tier-3 沙盒测试骨架 |
| `import_skill_collection` | 批量安检本地目录或 GitHub 仓库，仅放行 `>= min_tier`（默认 `B` 级）干净好包进入 `~/.skillguard/library/` |
| `verify_skill_sandbox` | **Tier-3 沙盒验真**：当 Docker 可用时，在只读无网 Docker 容器中执行语法编译、`--help` 探针与内置单测；**无 Docker 时默认 Fail-Closed**（返回 `STATIC_ONLY_NO_DOCKER` / `isolation_level="static_only"`）。MCP 入口硬编码 `allow_host_subprocess=False`（不受 `SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC` 覆盖），CLI 需显式传入 `--allow-host-subprocess` 才允许非沙盒宿主机运行，且严格拒绝 `D` 级包 |
| `record_skill_outcome` | 闭环反馈：`PASS` 自动将隔离区好包晋升入本地永久库（`A` 级），`FAIL` 自动降级并失效热缓存 |
| `library_status` | 查看本地精选库 `A/B/C/D` 分布、二级学科覆盖、编码器后端（多语种 E5 / BGE / BM25）与在线配置状态 |

### 源码安装脚本与常用 CLI
```powershell
# Windows (Antigravity + 下载标准离线检索模型):
.\scripts\install.ps1 -Target antigravity -BootstrapModels
```
```bash
# 下载可选离线语义模型与 CC-CEDICT 词典（仅限完整源码仓 checkout 运行，不包含在 wheel 中）
python scripts/bootstrap_models.py --profile standard
# 或原生中英多语种模型 multilingual-e5-small
python scripts/bootstrap_models.py --profile multilingual --onnx

# 高频 CLI
skillguard doctor
skillguard inspect ./skills/skill-discovery
skillguard resolve "使用 scanpy 进行单细胞 RNA 测序聚类分析" --online --min-tier B --budget 1400
```

### 可选环境变量
- `SKILLGUARD_HOME`：自定义本地库、隔离区与缓存目录（默认 `~/.skillguard`）
- `SKILLGUARD_EXTRA_DIRS`：挂载只读扩展 Skill 目录（Windows 用 `;` 分隔，Linux/macOS 用 `:` 分隔）
- `SKILLGUARD_MAX_CACHE_MB`：`http_cache` / `git_cache` / `quarantine` 磁盘缓存总配额上限（单位 MB，默认 `50`，超限按 LRU 自动裁剪至 80% 水位线）
- `SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC`：仅在直接 Python API 以 `caller_context="mcp"` 且显式传入 `allow_host_subprocess=True` 时作为第二道环境变量锁使用（单独设置该变量**不会**启用宿主机执行，也**不会**覆盖 MCP 的硬编码 `allow_host_subprocess=False`）
- `GITHUB_TOKEN` / `GH_TOKEN` / `SKILLGUARD_GITHUB_TOKEN`：提升 GitHub API 限额
- `SKILLGUARD_LLM_API_KEY`（或 `OPENAI_API_KEY`）+ `SKILLGUARD_LLM_BASE_URL` + `SKILLGUARD_LLM_MODEL`：可选轻量 LLM 任务扩词

### 安全模型与边界说明（Security Model & Boundaries）
- **静态前哨拦截层（始终开启）**：在任何第三方内容进入 LLM 上下文前，执行不可见 Unicode 审计、**URL 主机名同形字与 Punycode 欺骗检测**（仅扫主机名，不误伤正文/公式希腊字母）、**低误报技能名拼写仿冒与越权官方宣称检测**（干净包封顶 `C` 级并降权，叠加风险行为升级 `D` 级拦截）、Python 有界 AST 常量折叠（有界别名/作用域追踪、6 层 Shell 包装剥离、共享预算 `python -c` 递归扫描、静态 `python_os_shell_recon` 封顶 `C` 级、字符串拼接 / f-string / `join` / `[::-1]` / base64 / 无副作用字符串方法 / 常量容器下标 + 动态导入链/解码入参/动态环境变量出站兜底）、共享 Markdown 块解析与被引用 `references/*.txt` 审计、线性零依赖光栅图片结构校验（主动 `.svg` 阻断判 `D` 且保持 `manifest_complete=True`，静态 `.svg` 放行）、三维凭证外泄信任校验（Tier 1 基建密钥禁止文档免责；Tier 2 业务密钥须匹配官方域名并在 `SKILL.md` 说明）、多行 Shell 续行折叠与有界变量展开以及包级跨文件最严联合定级（`worst(SKILL.md, *scripts)`）。静态启发式可高效拦截常见投毒与编码混淆，但无法对任意图灵完备混淆提供形式化证明级免疫。漏洞披露与支持范围详见 [`SECURITY.md`](SECURITY.md)。
- **动态沙盒隔离层（真实 OS 隔离需 Docker）**：真正的无网/只读容器与权限隔离依赖宿主运行 Docker 守护进程（`--network=none`、`--read-only`、`--cap-drop=ALL`、`--security-opt=no-new-privileges:true`、`--user 65534:65534`、`--pids-limit=64`、`--memory=256m`、`--cpus=1`、`--tmpfs /tmp:rw,noexec,nosuid,size=64m`）。无 Docker 时 `verify_skill_sandbox` 默认严格 **Fail-Closed**（返回 `STATIC_ONLY_NO_DOCKER` / `isolation_level="static_only"`）；MCP 入口硬编码 `allow_host_subprocess=False`；CLI 需显式传入 `--allow-host-subprocess`；直接 Python API 需显式 `allow_host_subprocess=True`（当 `caller_context="mcp"` 时还须同时设置 `SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC=1`；单独设置环境变量不会启用宿主机执行）。放行运行在输出中明确标注 `unsandboxed_host_subprocess`。

---

## License
Apache-2.0 — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
