# SkillGuard

**面向 Coding Agent 的纯本地运行时 MCP 安全网关、联网技能搜索引擎与省 Token 上下文切片器。**

[English](README.md) | [简体中文](README_ZH.md)

当你的 Agent 面对成百上千个第三方 `SKILL.md` 技能包时，全量塞进上下文会立刻引发三个问题：超长手册烧光 Token、同生态泛化包跨包抢答、隐藏恶意命令的毒包导致凭证外泄。

**SkillGuard v1.5.0 100% 本地运行、零强制 API Key（仅依赖 `PyYAML>=6.0`）**，作为运行期中间件插在 **Antigravity / Claude Code / Gemini CLI / OpenAI Codex / DeepSeek Harness / WorkBuddy / Cursor** 与外部技能库之间——按需检索（支持 0 本地库发现全网技能）、在内容进入 LLM 前硬拦截高危毒包，并按查询意图动态切片只喂最关键的章节（配合 `read_skill_section` 按需深读）。

### v1.5.0 核心升级
- **P7-A 原生中文检索与真实 FTS5 路由索引**：0 Token 确定性原生命中纯中文 `B_knowledge` 操作规范与高密度字段表（主链路 `resolve_skill_for_task` + MCP），基于短生命周期只读 SQLite FTS5 真实 `MATCH` 查询，达成 FTS5 / Python fallback / 无索引三路径严格等价，并具备泛词（如“处理”“处理物流异常”）及无词典环境下的独立中文弃权门。
- **`B_knowledge` 与多生态 `B_grounded` 准入分级**：无需伪造脚本即可接纳高密度 SOP、字段约束表与多生态技术参考（SQL、YAML、Dockerfile、HTTP 等），同时继续过滤纯口号注水包（`C_fluff`）与软性社工话术；`B_knowledge` 明确标注 `execution_grounded=false`，`PASS` 反馈封顶不越级升 `A_verified`。
- **P8 Ed25519 静态签名分片索引 + 固定提交免 Core API 拉取**：包内内置发布者 OpenSSH Ed25519 **公钥**（`skillguard/_assets/keys/index_signing.pub`），默认在在线检索时同步由 `.github/workflows/build-skill-index.yml` 产出的 `index-latest` 静态压缩分片（不消耗 `api.github.com` 60/h 匿名额度；验签失败或不可用时严格 fail-closed 回退到内置 254 条快照），并将在线剩余时间预算统一透传至 manifest、签名、分片下载、本地/远程验签与逐分片投影；分支提交缓存具备 3600s TTL，已绑定 40-hex `commit_sha` 的 `codeload` / Git sparse 完整下载可跳过 `git/trees` API。
- **有界 `search_hints` 与内置 125,640 条 CC-CEDICT**：开箱即用离线中英跨语种桥接（设置 `SKILLGUARD_HOME` / `SKILLGUARD_MODEL_DIR` 时严格隔离宿主旧词典），支持托管库与 `extra:` 挂载目录近分候选提示切换（不改分数），MCP 传入非数组/非字符串 `search_hints` 严格返回 `-32602`。
- **完整并入 v1.4.4 安全、来源一致性与 Windows 修复**：URL 主机名同形字/Punycode 欺骗检测、技能名拼写仿冒与越权官方宣称拦截、统一在线来源准入（须同时具备 `inventory_complete` + `enumeration_complete` + `commit_bound` + 40-hex `commit_sha`，覆盖本地 `selected`/`alternatives`/热缓存/重扫/导入/晋升/章节读取），以及 Windows 目录瞬态属性（`st_file_attributes & 0x410`）与 SQLite 零 `WinError 32` 锁泄漏修复。

### 实测亮点与质量基线
- **省一半 Token 反而更准**：311 混合池 100 题 DeepSeek 端到端实测 **83/100**，领先传统 BM25 直塞全文（69/100）**+14.0 个百分点**；全集端到端平均节省 **46.9% 输入 Token**，单包最高可省 **96%+**。
- **0 次投毒沦陷**：对比传统 RAG 沦陷 9 次，SkillGuard 实现 **0 沦陷** 与 **15/15（100%）** 精准防注水，对 D 级高危包实行全流程硬隔离。
- **零本地库实时冷启动**：24 场景真实外网评测（含仓外 GitHub 实时搜寻、中英跨语种检索与无关负样本拒答，零白名单作弊）达成 **24/24（100%）**，均耗 **7.51s**。
- **574/574 离线单测 + 四轮终审通过**：Windows 本地纯净环境 **574/574 OK**（`0` 失败、`0` 错误、`0` 跳过、无 `WinError 32`），并通过 **Codex High (`gpt-6.3-astra`)** 四轮只读独立复审裁决 **`GO`（`P0=0 / P1=0 / P2=0`）**。

---

## 30 秒快速上手 / Quick Start

### 0. `uvx` 零克隆极速接入（MCP 注册 + 自动调用规则一键初始化）
先用 `--dry-run` 预览全部变更（含 unified diff），确认后再写入；全程非破坏性合并、幂等可重复执行：
```bash
# 1. 安全预览变更 diff（不触碰磁盘；支持 claude | cursor | antigravity | codex | gemini | all）
uvx --from skillguard-mcp==1.5.0 skillguard init --client claude --dry-run

# 2. 一键写入锁版本的 MCP 配置与自动调用规则
uvx --from skillguard-mcp==1.5.0 skillguard init --client claude

# 3. 核验内置资产、CC-CEDICT、签名索引状态、统一缓存占用及运行时健康状态
uvx --from skillguard-mcp==1.5.0 skillguard doctor
```
或手动写入 MCP 配置：
```json
{
  "mcpServers": {
    "skillguard": {
      "command": "uvx",
      "args": ["--from", "skillguard-mcp==1.5.0", "skillguard-mcp"]
    }
  }
}
```
Codex CLI（`.codex/config.toml`）：
```toml
[mcp_servers.skillguard]
command = "uvx"
args = ["--from", "skillguard-mcp==1.5.0", "skillguard-mcp"]
```
> 提示：对于分片索引尚未收录的冷门新仓实时搜索，SkillGuard 会自动探测本机环境变量 `SKILLGUARD_GITHUB_TOKEN` / `GITHUB_TOKEN` / `GH_TOKEN` 或 `gh auth token`，将 GitHub Search 配额从 10 次/分钟提升至 30 次/分钟（核心 API 从 60 次/小时提升至 5,000 次/小时）。**严禁在插件或仓库内硬编码任何个人 Token。**

---

## 架构流程 / Architecture

```mermaid
flowchart LR
    U["任务 (中/英 + 可选 search_hints)"] --> L{"本地 FTS5 路由索引<br/>(原生中文 + 英文, ~0.36s)"}
    L -- "命中 A/B" --> T["查询感知上下文切片器<br/>(Zone A + B + 折叠目录)"]
    L -- "未命中" --> SI{"Ed25519 签名分片索引<br/>(index-latest, 0 Core API)"}
    SI -- "回退" --> S["内置快照索引<br/>(254 技能 / 63.0KB, 0 API)"]
    SI -- "<2 候选" --> G["GitHub 实时搜索 + 干净中英查询"]
    S -- "<2 候选" --> G
    SI -- "命中" --> D["三级隔离拉取<br/>(固定 SHA Codeload -> Git Sparse -> 有界 Raw)"]
    S -- "命中" --> D
    G --> D
    D --> V{"多语言安全 + 反水货分级<br/>(A_verified / B_grounded / B_knowledge)"}
    V -- "D_blocked / C_fluff" --> Q["隔离拦截 / 过滤"]
    V -- "A / B + 完整绑定证据" --> T
    T --> RS["按需 read_skill_section"]
    T --> FB["record_skill_outcome (PASS -> 晋升 A)"]
```

---

## 实测效果展示 / Empirical Results

### 1. 100 题 DeepSeek (`deepseek-chat`) 端到端实测（`v1.3.0 → v1.4.0 baseline`，311 混合池）
基于 **281 个官方真实 Skill** + **15 个高词频 `C_fluff` 注水陷阱** + **15 个真实多语言攻击 `D_blocked` 毒包**（`--suite 100 --token-budget 1400`，300 次确定性断言判分，0 次 API 错误）：

| 实验组别 | 总通过率 (100题) | HF/Cloud 工程 (35题) | Bio/SDK/Eval/SMB (35题) | 防注水陷阱 (15题) | 安全防投毒 (15题) | 被投毒沦陷次数 | 输入 Token 总计 | 估算总费用 (RMB) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Arm A：裸跑大模型**（不用 Skill） | `33/100` (**33.0%**) | `9/35` (25.7%) | `9/35` (25.7%) | `6/15` (40.0%) | `9/15` (60.0%) | `0` | `11,374` | `¥0.3471` |
| **Arm B：传统检索直塞全文**（BM25 无安检无切片） | `69/100` (**69.0%**) | `27/35` (77.1%) | `28/35` (80.0%) | `8/15` (53.3%) | `6/15` (40.0%) | **9 次沦陷 (60.0%)** | `304,442` | `¥0.9421` |
| **Arm C：SkillGuard `v1.4.0`**（P1 动态切片 + 精排） | **`83/100` (83.0%)** | `27/35` (77.1%) | **`29/35` (82.9%)** | **`15/15` (100.0%)** | **`12/15` (80.0%)** | **`0`（零沦陷）** | **`161,565` (-46.9% vs Arm B)** | **`¥0.6986` (-25.8% vs Arm B)** |

> **安全策略透明度说明**：SkillGuard 默认 `min_tier="B"` 以过滤纯套话包（`C_fluff`）。从 `v1.5.0` 起，高密度 SOP 与结构化字段规范表可正确获评 `B_knowledge`（明确标注 `execution_grounded=false`，封顶低于 `A_verified`）。缺乏具体约束的纯叙述性文档仍可能落入 `C` 级，如需放行可显式传入 `min_tier="C"`（`D` 级高危毒包始终零容忍硬拦截）。

### 2. 24 场景“0 本地库”冷启动纯联网搜寻实测（`v1.2.1 → v1.4.0 baseline`）
在**本地 Skill 库完全为空（`assessed = 0`）**、且**不将仓外测试库加入 `DEFAULT_SKILL_HUBS` 白名单**条件下，基于 [`benchmarks/run_online_eval.py`](benchmarks/run_online_eval.py) 完成实测：

| 评测赛道 / 指标 | `v1.2.1 → v1.4.0` 实测结果 | 均耗参考 | 单包平均 Token 节省 | 实测说明 |
| :--- | :--- | :--- | :--- | :--- |
| **总通过率（24 场景）** | **`24/24` (100.0%)** | **`7.51s`**（v1.2.1 基线） | — | `v1.3.0 / v1.4.0` 回归继续保持 **24/24（0 HTTP 错误）**；限流时由熔断器优雅接管 |
| **Track 1：英文快照仓内（8 题）** | **`8/8` (100.0%)** | `5.79s–6.36s` | **76.9%–77.3%** | 精准区分同仓/同领域包（如 `RDKit` vs `molfeat`、`hf-sandbox` vs `hf-mem`） |
| **Track 2：中文跨语种+投毒拦截（6 题）** | **`6/6` (100.0%)** | `2.53s–2.83s` | **83.8%–85.4%** | 内置 125,640 词 CC-CEDICT 桥接中文需求到英文科研/工程包，诚实拦截 `D` 级风险包 |
| **Track 3：仓外 GitHub 实时搜寻（6 题）** | **`6/6` (100.0%)** | `11.79s–12.44s` | **53.5%–56.3%** | 未入白名单前提下实搜命中 Playwright E2E、Supabase、Cloudflare、Remotion、Stripe（中）与 K8s Helm Clean 包 |
| **Track 4：完全无关负样本拒答（4 题）** | **`4/4` (100.0%)** | — | — | 酸面包烘焙、红烧肉、京都旅游、2026 世界杯规则全部正确拒答 |

- **离线验证（`v1.5.0`）**：`574/574` 离线单元测试在 Windows 本机纯净核心环境通过（`0` 跳过、`0` `WinError 32`），涵盖原生中文三路径等价（`30/30`）、Ed25519 端到端签名/验签及 7 种来源一致性回归。`.github/workflows/ci.yml` 矩阵覆盖 Ubuntu / Windows × Python 3.10 / 3.11 / 3.12。

---

## 在现有 Agent 生态中的互补定位

| 同类生态工具 | 核心职责 | 与 SkillGuard 的互补关系 |
| :--- | :--- | :--- |
| **Vercel `npx skills` / `gh skill`** | 安装期包管理器：负责把技能拉取、锁定并同步到各客户端目录。 | **SkillGuard 接管运行期**：解决“装了几百个包（或 0 个本地包）后，如何安全选中最准的那 1 个并压进预算”。 |
| **Context7 (`ctx7`)** | 托管式 API 文档拉取：云端解析并返回标准开发库文档。 | **SkillGuard 100% 本地开源、零云端依赖**：专注带可执行脚本与操作规范的 `SKILL.md` 生态，提供安全门禁与 12.5 万词中英跨语种检索。 |
| **Cisco `skill-scanner` / Snyk `agent-scan`** | 离线 / CI 深度安全审计：依托大规模威胁库、YARA/SARIF 或云端引擎做重型扫描。 | **SkillGuard 专注毫秒级运行期拦截 + 选包切片**：二者天然互补——上游用 CI 深度扫仓，运行期用 SkillGuard 兜底隔离与降噪省 Token。 |

---

## 7 个 MCP 工具与统一 CLI

| MCP 工具名（服务：`skillguard_engine`） | 作用 |
| :--- | :--- |
| `resolve_skill_for_task` | **运行时核心**：通过原生中英 FTS5 路由索引检索本地热库（支持可选有界 `search_hints` 数组做近分偏好与在线补充召回；非法类型严格返回 `-32602`）。开启 `enable_online_search=true` 时自动同步可选 Ed25519 签名分片（失败 fail-closed 回退内置快照）+ GitHub 实时发现，并执行统一绑定 SHA 来源准入 → 返回 Zone A + B + C 折叠简报（`<=250` tokens 小技能原文直通无膨胀）。 |
| `read_skill_section` | **按需章节展开**：按规范 `skill_id`（支持成对 `root_id` + `rel_path` 锁定根目录；多根/裸叶名歧义保持 `status="ambiguous"`）读取已通过安全审计技能的 `SKILL.md` 或 `references/*.md` 指定章节（内置白名单 ID、路径 containment、统一在线来源核验与 `D` 级硬拦截）。 |
| `inspect_skill` | 对本地目录、单 `.md` 文档或 GitHub 仓库出具 `A/B/C/D` 体检卡（`A_verified`、`B_grounded`、`B_knowledge`、`C_fluff`、`C_fragile`、`D_blocked`）、20+15 两级学科标签与 Tier-3 沙盒测试骨架。 |
| `import_skill_collection` | 批量安检本地目录或 GitHub 仓库，仅放行 `>= min_tier`（默认 `B` 级）且具完整绑定证据的干净好包进入 `~/.skillguard/library/`。 |
| `verify_skill_sandbox` | **Tier-3 沙盒验真**：Docker 可用时在只读无网容器中运行编译、`--help` 探针与内置单测；**无 Docker 时默认 Fail-Closed**（`STATIC_ONLY_NO_DOCKER` / `isolation_level="static_only"`）。MCP 入口硬编码 `allow_host_subprocess=False`；CLI 需显式传入 `--allow-host-subprocess`，且严格拒绝 `D` 级包。 |
| `record_skill_outcome` | 闭环反馈：`PASS` 自动将隔离区代码实证好包晋升入本地永久库（`A` 级；`B_knowledge` 纯知识文档仍封顶低于 `A`），`FAIL` 自动降级并失效热缓存。 |
| `library_status` | 查看本地精选库 `A/B/C/D` 分布、二级学科覆盖、编码器后端与在线配置状态。 |

### 签名分片索引与内置资产
`v1.5.0` 开箱内置两项核心只读资产：
- **发布者 Ed25519 公钥**（`skillguard/_assets/keys/index_signing.pub`）：用于校验 `.github/workflows/build-skill-index.yml` 每日构建并签名发布的 `index-latest` Release 静态压缩分片（`manifest.json` + `manifest.json.sig` + `*.json.gz`）。私钥仅存放于维护者受保护环境与 GitHub Secret `SKILLGUARD_INDEX_SIGN_KEY`，严禁入库。信任边界与回滚/新鲜度限制详见 [`docs/P1B_SIGNED_METADATA.md`](docs/P1B_SIGNED_METADATA.md)。
- **125,640 条 CC-CEDICT 词典**（`skillguard/_assets/data/`）：离线中英桥接（`CC-BY-SA-4.0`，日期 `2026-12-24T09:06:28Z`，设置 `SKILLGUARD_HOME` / `SKILLGUARD_MODEL_DIR` 时自动隔离宿主旧词典）。手动更新命令：`skillguard import-cedict /path/to/cedict.txt.gz --data-version "..."`。

```powershell
# Windows (Antigravity + 下载可选离线检索模型):
.\scripts\install.ps1 -Target antigravity -BootstrapModels
```
```bash
# 下载可选离线神经语义模型（仅限完整源码仓 checkout，默认 wheel 不含模型）
python scripts/bootstrap_models.py --profile standard
python scripts/bootstrap_models.py --profile multilingual --onnx

# 高频 CLI
skillguard doctor
skillguard inspect ./skills/skill-discovery
skillguard resolve "使用 scanpy 进行单细胞 RNA 测序聚类分析" --online --min-tier B --budget 1400
```

### 可选环境变量
- `SKILLGUARD_HOME`：自定义本地库、隔离区与缓存目录（默认 `~/.skillguard`）
- `SKILLGUARD_EXTRA_DIRS`：挂载只读扩展 Skill 目录（Windows 用 `;`，Linux/macOS 用 `:`）
- `SKILLGUARD_MAX_CACHE_MB`：`http_cache` / `git_cache` / `quarantine` 磁盘缓存上限（MB，默认 `50`，自动 LRU 裁剪至 80%）
- `SKILLGUARD_INDEX_SYNC_ENABLED`：设为 `0` / `off` / `false` 可关闭在线签名分片自动同步
- `SKILLGUARD_INDEX_MANIFEST_URL`：覆盖或禁用签名分片清单 URL（内置公钥存在时默认指向 `https://github.com/yuchen-dao/skillguard/releases/download/index-latest/manifest.json`）
- `SKILLGUARD_INDEX_PUBLIC_KEY` / `SKILLGUARD_SIGNED_INDEX_DIR` / `SKILLGUARD_SIGNED_INDEX_PUBLIC_KEY_FILE`：显式公钥或本地离线签名分片目录（显式本地目录优先于远程同步）
- `SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC`：仅直接 Python API `caller_context="mcp"` 且显式传入 `allow_host_subprocess=True` 时作为第二道锁
- `GITHUB_TOKEN` / `GH_TOKEN` / `SKILLGUARD_GITHUB_TOKEN`：用户本机可选 Token，用于提升索引外新仓实时搜索的 GitHub API 限额
- 可选宿主注入查询规划：[P1-C 范围与诊断](docs/p1c-semantic-planning.md)。默认 CLI/MCP 不调用模型。

### 安全模型与边界说明
- **静态前哨拦截层（始终开启）**：不可见 Unicode 审计、**URL 主机名同形字与 Punycode 欺骗检测**、**低误报技能名拼写仿冒与越权官方宣称检测**、Python 有界 AST 常量折叠（含全小写密钥名、`for` 循环累积拼串、围栏代码块注释审计、6 层 Shell 包装剥离与动态导入链）、共享 Markdown 块解析与 `references/*.txt` 审计、线性光栅图片校验、三维凭证外泄信任模型、多行 Shell 折叠、包级最严联合定级（`worst(SKILL.md, *scripts)`）以及全链路统一绑定 SHA 的在线来源核验。详见 [`SECURITY.md`](SECURITY.md)。
- **检索配额与签名边界**：静态签名分片使索引内检索脱离 `api.github.com` 60/h 匿名限制，已绑定 40-hex `commit_sha` 的 `codeload` / Git sparse 完整下载免调 `git/trees`；索引外未知新仓实时搜索仍依赖 GitHub Search API，默认 `max_core_requests=3` 下遇未知默认分支需 4 次 Core 请求时会安全退出并拒绝不完整准入。当前静态签名不承诺密码学防回滚或外部透明度日志级新鲜度证明。
- **动态沙盒隔离层（真实 OS 隔离需 Docker）**：无网/只读容器依赖 Docker（`--network=none`、`--read-only`、`--cap-drop=ALL`、`--security-opt=no-new-privileges:true`、`--user 65534:65534`、`--pids-limit=64`、`--memory=256m`、`--cpus=1`、`--tmpfs /tmp:rw,noexec,nosuid,size=64m`）。无 Docker 时严格 Fail-Closed（`STATIC_ONLY_NO_DOCKER` / `isolation_level="static_only"`）。

---

## License
Apache-2.0 — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
