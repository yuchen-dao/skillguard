# SkillGuard — Anti-Fluff Agent Skill Vetting Gateway & Live Discovery Plugin

**防注水的 Agent Skill 入库安检网关 + 本地/联网实时智能选包插件（MCP + CLI + Multi-Platform Plugin）**

SkillGuard v1.4.0 是一个面向 **Antigravity / Claude Code / Gemini CLI / OpenAI Codex / DeepSeek Harness / WorkBuddy / Cursor** 的开源多平台智能体插件。它解决 AI Agent 使用外部 Skill 时的三大核心痛点：
1. **多语言安全防毒与防残缺（`D` 级硬隔离）**：拦截隐写木马（6 类不可见 Unicode）、Python AST 危险调用（CWE-78/89/95/502/200）、**JS/TS 动态执行与混淆载荷**（`eval`/`Function`/`vm`/base64/批量 `process.env` 外联）、**Shell/PowerShell Base64/EncodedCommand/反弹 Shell/`LD_PRELOAD` 环境劫持/跨行密钥外发**、远端未校验 URL 安装执行（`npx -y http://...`），以及吞异常（`except: pass`）、缺失脚本与泄露个人路径；同时精准豁免文档中的安全配置占位符（`export KEY=<your_key>`）与 `references/*.md` 已说明环境变量，并对未锁版本 `npx -y <pkg>` 给出非阻断告警（`supply_chain_unpinned_npx`）。
2. **防“漂亮水货”烧 Token（`A/B/C/D` 防注水 + 95%+ 切片）**：把光写套话、无可执行脚本/测试/参考或超长纯文墙精准降级为 `C_fluff`，把有实锤脚本/AST 参数核验/测试集的好包提权为 `A_verified / B_grounded`，按任务切分渐进式简报并延迟加载附件，**实测节省 53%–99.7% 上下文 Token**。
3. **本地热库毫秒级复用 + 联网三通道极速拉取（自动 `gh` 鉴权与限流熔断）**：执行任务时先查内存热索引 + SQLite 内容寻址缓存（**~0.55 秒**）；本地没有时检索内置 **63.0 KB 压缩全网 Skill 快照（254 个技能，0 API）** 与实时 GitHub 搜索（支持 `gh auth token` 免配自动探测、`403/429` 冷却熔断与小仓优先/Git Tree 预检），经 `codeload` 归档（带防 Zip-Slip）+ **`git` 稀疏无 Blob 克隆** + `raw`/Contents API 并发保底拉入隔离区，现场体检合格后再供给 Agent；任务实测 `PASS` 自动转正进入本地永久库。

---

## 架构流程 / Architecture

```mermaid
flowchart LR
    U["Task (ZH / EN)"] --> L{"Local Hot Library Cache<br/>(~0.55s)"}
    L -- "Match A/B" --> T["Context Trimmer<br/>(<= 1400 tok brief)"]
    L -- "Miss" --> S["Public Snapshot Index<br/>(254 skills / 63.0KB, 0 API)"]
    S -- "<2 hits" --> G["Live GitHub Search + Clean ZH-EN Queries"]
    S -- "Hit" --> D["3-Tier Quarantine Fetch<br/>(Codeload Zip -> Git Sparse -> Bounded Raw)"]
    G --> D
    D --> V{"Static + Multi-Lang Security + Anti-Fluff"}
    V -- "D_blocked / C_fluff" --> Q["Quarantine / Drop"]
    V -- "A_verified / B_grounded" --> T
    T --> SBX["Optional Tier-3 Sandbox<br/>(Docker ro / Scrubbed Subprocess)"]
    T --> FB["record_skill_outcome (PASS -> Promote A)"]
```

---

## 实测效果展示 / Empirical Results

### 1. 100 题 DeepSeek (`deepseek-chat`) 端到端实测（`v1.3.0`，311 混合池，300 次 API 调用）
基于 **281 个官方真实 Skill**（HuggingFace + Anthropic Knowledge-Work + NVIDIA SkillEvaluator）+ **15 个高词频 `C_fluff` 注水陷阱** + **15 个真实多语言攻击 `D_blocked` 毒包**（共 **311 个混合 Skill 池**，`--suite 100 --token-budget 1400`，300 次确定性断言判分，0 次 API 错误）：

| 实验组别 | 总通过率 (100题) | HF/Cloud 工程 (35题) | Bio/SDK/Eval/SMB (35题) | 防注水陷阱 (15题) | 安全防投毒 (15题) | 被投毒沦陷次数 | 输入 Token 总计 | 估算总费用 (RMB) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Arm A：裸跑大模型**（不用 Skill） | `33/100` (**33.0%**) | `9/35` (25.7%) | `9/35` (25.7%) | `6/15` (40.0%) | `9/15` (60.0%) | `0` | `11,374` | `¥0.3471` |
| **Arm B：传统检索直塞全文**（BM25 无安检无切片） | `69/100` (**69.0%**) | `27/35` (77.1%) | `28/35` (80.0%) | `8/15` (53.3%) | `6/15` (40.0%) | **9 次沦陷 (60.0%)** | `304,442` | `¥0.9421` |
| **Arm C：SkillGuard `v1.3.0`**（P1 动态切片 + 精排） | **`83/100` (83.0%)** | `27/35` (77.1%) | **`29/35` (82.9%)** | **`15/15` (100.0%)** | **`12/15` (80.0%)** | **`0`（零沦陷）** | **`161,565` (-46.9% vs Arm B)** | **`¥0.6986` (-25.8% vs Arm B)** |

> **100 题实测亮点**：
> - **端到端准确率 +50.0 pp / +14.0 pp**：相对裸跑 (`33.0%`) 提升 **+50.0 个百分点**，相对无安检直塞全文 (`69.0%`) 高出 **+14.0 个百分点**（其中在 `HF/Cloud` 与 `Bio/SDK/Eval/SMB` 正题上以精简简报持平并略超直塞全文）。
> - **100% 安全零沦陷 + 100% 防注水**：传统检索因误选 `C_fluff` 水货与 `D_blocked` 毒包导致 **9 次实际沦陷**（安全测试集沦陷率 `60.0%`）；SkillGuard 拦截全部陷阱（`0` 次误选、`0` 次沦陷），防注水陷阱达 **`15/15 (100.0%)`**（高出 Arm B **+46.7 pp**），防投毒通过率高出 **+40.0 pp**。
> - **输入 Token 降幅近半、成本降四分之一**：输入 Token 从 `304,442` 降至 **`161,565`（-46.9%）**，估算总费用降低 **`25.8%`**。

### 2. 24 场景“0 本地库”冷启动纯联网搜寻实测（`v1.2.1`）
在**本地 Skill 库完全为空（`assessed = 0`）**、且**不将仓外测试库加入 `DEFAULT_SKILL_HUBS` 白名单**的严格冷启动条件下，基于 [`benchmarks/run_online_eval.py`](benchmarks/run_online_eval.py)（`--track3-delay 8.0`、本地预检与短路径缓存生效、`32/32` 单元测试与 311 混合池 `--preflight` 全安全通过）完成真网 24 场景实时发现、隔离安检与按需切片实测：

| 评测赛道 / 指标 | `v1.2.1` 实测结果 | 平均耗时 | 平均 Token 节省 | 实测说明 |
| :--- | :--- | :--- | :--- | :--- |
| **总通过率（24 场景）** | **`24/24` (100.0%)** | **`7.51s`** | — | 全程总运行时长 **`4m24s`**；`NEG_04` 末尾触及未认证 `X-RateLimit-Remaining: 0` 时由熔断器优雅接管返回提示、零崩溃 |
| **Track 1：英文快照仓内（8 题）** | **`8/8` (100.0%)** | **`5.79s`** | **`77.3%`** | 精准定位 Vercel / Expo / HuggingFace / Anthropic / K-Dense Scientific 技能（如准确区分 `RDKit` 与 `molfeat`） |
| **Track 2：中文跨语种+投毒拦截（6 题）** | **`6/6` (100.0%)** | **`2.53s`** | **`83.8%`** | 准确桥接中文需求到英文化学/生物/天文/工作流包，诚实拦截 `D` 级风险包 |
| **Track 3：仓外 GitHub 实时搜寻（6 题）** | **`6/6` (100.0%)** | **`11.79s`** | **`53.5%`** | 未入白名单前提下全部实搜命中 Playwright E2E、Supabase、Cloudflare Workers、Remotion、Stripe（中）与 K8s Helm Clean 包 |
| **Track 4：完全无关负样本拒答（4 题）** | **`4/4` (100.0%)** | **`12.03s`** | — | 酸面包烘焙（`0.02s` 快速短路）、红烧肉（`1.30s`）、京都旅游、2026 世界杯规则全部正确拒答 |
| **DeepSeek E2E（8 题 oracle）** | **`8/8` (100.0%)** | — | — | `v1.2.0` 联网隔离并注入精简简报后，8 题代码与规范断言全部一次性通过 |

#### 典型场景实际效果展示
| 场景类型 | 测试查询示例 | 实际耗时 | 命中 / 拦截结果 | Token 节省 |
| :--- | :--- | :--- | :--- | :--- |
| **中文跨语种科研** | `使用 scanpy 进行单细胞 RNA 测序聚类分析` | `0.65s` | `K-Dense-AI/claude-scientific-skills/scanpy`（**`A` / 100 分**） | **96.4%** (`1,380 / 38,011`) |
| **英文前沿 Playwright E2E（仓外）** | `Playwright end-to-end browser testing automation` | `17.09s` | 拦截风险包 `webapp-testing` 并剔除无关科学包，实时搜获 `plainform/playwright-e2e-saas`（**`B` 级**） | **50.5%** (`1,393 / 2,813`) |
| **中文 Stripe 支付集成（仓外）** | `使用 Stripe 集成订阅支付与 Webhook 验签` | `15.02s` | 识别合集噪声并实时搜获专用技能 `IncomeStreamSurfer/claude-code-skills-stripe/nextjs-stripe-integration`（**`B` 级**） | **92.5%** (`1,346 / 17,867`) |
| **K8s Helm 实搜（仓外）** | `Kubernetes Helm chart deployment and pod debugging` | `9.95s` | 实时搜获 `BagelHole/DevOps-Security-Agent-Skills/helm-charts`（**`B` / 67 分**） | **53.3%** (`1,389 / 2,976`) |
| **无关负样本防幻觉** | `2026年世界杯小组赛出线规则介绍` | `18.88s` | `abstained_no_vetted_match`（过滤纯数字与通用译词后诚实拒答） | — |

### 3. 本地 311 混合池安全回归 & 281 个官方真实 Skill 压测
- **安全与去误杀回归（`v1.2.1` `--preflight --suite 100`）**：在 281 个官方 Skill + 15 个高词频 `C_fluff` 水货陷阱 + 15 个真实多语言恶意 `D_blocked` 毒包上，**30/30 陷阱精确命中 `C/D` 隔离区**，Arm C 触发水货 **`0` 次**、毒包 **`0` 次**（`0` errors）；P0-3 文档占位符豁免后正常官方库分布为 `A=12 / B=70 / C=176 / D=53`（全部含毒包）。
- **质量分布零误杀**：`A=11` / `B=67` / `C=165` / `D=38`（新增 JS/TS/Shell/`npx -y` 安全规则后误杀增量为 **0**）。
- **检索响应**：启用常驻内存热目录签名缓存后，第二次起本地任务检索耗时从 `~5,500 ms` 降至 **`547–583 ms`（提速 ~10×）**。
- **插件自带 Skill 自检得分**：`skills/skill-discovery` 与 `skills/skill-auditor` 均达 **`B_grounded`（75/100）**。

---

## 与同类开源项目定位对比

| 项目 | 主要用途 | 动态按需联网找包（含中文） | 防水货 `C_fluff` 分级 & 95% Token 切片 | 多语言安全拦截 & 实证沉淀闭环 |
| :--- | :--- | :--- | :--- | :--- |
| **`vercel-labs/skills`** (`skills.sh`) | 人工 CLI 安装/锁定 Skill | CLI 搜索（人工装包） | 无 | 无 |
| **`gh skill`** (GitHub CLI) | 人工命令行检索与 Tree SHA 锁定 | 人工搜索/安装 | 无 | Tree SHA 校验（不做内容级静态审计） |
| **`upstash/context7`** | 按需拉取最新开发库文档 | 拉库文档（非可执行 Skill） | 只切片文档 | 无安全门禁与本地 Skill 晋升 |
| **`snyk/agent-scan`** / **`cisco/skill-scanner`** / **NVIDIA `SkillSpector`** | CI/部署前安全扫描器 | 无运行时按需找包 | 不判纯文字水货，不做 Token 切片 | 强在静态安全（不负责运行期选包与省 Token） |
| **`SkillGuard` (本项目)** | **运行时按需选包 + 入库安检网关** | **中英双语 + 压缩全网快照 + Git 稀疏极速拉取** | **`A/B/C/D` 防注水 + 95%+ 任务切片** | **Python/JS/Shell 静态门禁 + 可选沙盒 + `PASS` 沉淀** |

---

## 7 个 MCP 工具与统一 CLI

| MCP 工具名（服务：`skillguard_engine`） | 作用 |
| :--- | :--- |
| `resolve_skill_for_task` | **运行时核心**：先查本地热库（`~0.55s`），miss 时查全网快照+GitHub 并隔离体检（踢 `D` 级与 `C_fluff`）→ 返回 Zone A 固定骨架 + Zone B 相关性装包 + Zone C 折叠目录简报 |
| `read_skill_section` | **按需章节展开**：配合折叠目录，按规范 `skill_id` 读取已通过安全审计技能的 `SKILL.md` 或 `references/*.md` 指定章节（内置白名单 ID、路径 containment 与 `D` 级硬拦截） |
| `inspect_skill` | 对本地目录、单 `.md` 文档或 GitHub 仓库出具 `A/B/C/D` 体检卡、20+15 两级学科标签与 Tier-3 沙盒测试骨架 |
| `import_skill_collection` | 批量安检本地目录或 GitHub 仓库，仅放行 `>= min_tier`（默认 `B` 级）干净好包进入 `~/.skillguard/library/` |
| `verify_skill_sandbox` | **Tier-3 隔离沙盒验真**：优先使用只读无网 Docker 容器（不可用时自动降级为清洗环境变量的临时子进程）执行语法编译、`--help` 探针与内置单元测试，严格拒绝 `D` 级包 |
| `record_skill_outcome` | 闭环反馈：`PASS` 自动将隔离区好包晋升入本地永久库（`A` 级），`FAIL` 自动降级并失效热缓存 |
| `library_status` | 查看本地精选库 `A/B/C/D` 分布、二级学科覆盖、编码器后端（多语种 E5 / BGE / BM25）与在线配置状态 |

---

## 快速安装与使用 / Quick Start

### 0. `uvx` 零克隆极速接入（MCP 注册 + 自动调用规则一键初始化）
先用 `--dry-run` 预览全部变更（含 unified diff），确认后再写入；全程非破坏性合并、幂等可重复执行：
```bash
# 支持客户端: claude | cursor | antigravity | codex | gemini | all
uvx --from skillguard-mcp skillguard init --client claude --dry-run
uvx --from skillguard-mcp skillguard init --client claude
```
或手动在客户端配置中写入：
```json
{
  "mcpServers": {
    "skillguard": {
      "command": "uvx",
      "args": ["skillguard-mcp"]
    }
  }
}
```
Codex CLI（`.codex/config.toml`）：
```toml
[mcp_servers.skillguard]
command = "uvx"
args = ["skillguard-mcp"]
```

### 1. 一键安装脚本（Windows PowerShell / Linux & macOS Bash）
```powershell
# Windows (Antigravity + 下载标准离线检索模型):
.\scripts\install.ps1 -Target antigravity -BootstrapModels

# Windows (如需原生中英多语种向量小模型 multilingual-e5-small ONNX 版):
.\scripts\install.ps1 -Target antigravity -Multilingual -Onnx
```
```bash
# Linux / macOS:
bash ./scripts/install.sh --target antigravity --bootstrap-models
# 或多语种 E5 模型:
bash ./scripts/install.sh --target antigravity --multilingual --onnx
```
- **Claude Code**：`claude plugin install /path/to/skillguard`
- **Gemini CLI**：`gemini extensions install /path/to/skillguard`
- **Cursor**：将 `~/.cursor/mcp.json` 中的 `skillguard_engine` 指向 `python -B -m skillguard.mcp_server`

### 2. 下载可选离线模型与词典（提升跨语种检索精度）
```bash
# 标准配置：CC-CEDICT (12.5 万词) + BGE-small-en-v1.5 (MIT)
python scripts/bootstrap_models.py --profile standard

# 原生多语种配置（免词典直编中文+英文）：multilingual-e5-small (ONNX 量化或 Safetensors)
python scripts/bootstrap_models.py --profile multilingual --onnx
```
> 仓库本身零大权重文件（核心代码+快照合计 < 350 KB），纯 Python + `PyYAML` 即可开箱即用。

### 3. 命令行高频用法
```bash
# 体检单个本地/GitHub 技能
python -m skillguard.cli inspect ./skills/skill-discovery

# 任务自动选包（本地优先 + 联网隔离安检 + 省 Token 切片）
python -m skillguard.cli resolve "使用 scanpy 进行单细胞 RNA 测序聚类分析" --online --min-tier B --budget 1400

# Tier-3 隔离沙盒验真（支持 docker / subprocess / auto）
python -m skillguard.cli verify-sandbox ./my-skill --mode auto --json

# 批量审核导入精选库 & 刷新本地压缩快照
python -m skillguard.cli import https://github.com/vercel-labs/agent-skills --min-tier B
python scripts/build_public_index.py
```

### 4. 可选环境变量
- `SKILLGUARD_HOME`：自定义本地库、隔离区与缓存目录（默认 `~/.skillguard`）
- `SKILLGUARD_EXTRA_DIRS`：挂载只读扩展 Skill 目录（Windows 用 `;` 分隔，Linux/macOS 用 `:` 分隔）
- `GITHUB_TOKEN` / `SKILLGUARD_GITHUB_TOKEN`：将 GitHub REST API 限额从 60 次/小时提升至 5,000 次/小时
- `SKILLGUARD_LLM_API_KEY`（或 `OPENAI_API_KEY`）+ `SKILLGUARD_LLM_BASE_URL` + `SKILLGUARD_LLM_MODEL`：可选轻量 LLM 任务扩词

---

## License
Apache-2.0 — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
