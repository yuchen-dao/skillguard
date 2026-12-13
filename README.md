# SkillGuard — Anti-Fluff Agent Skill Vetting Gateway & Live Discovery Plugin

**防注水的 Agent Skill 入库安检网关 + 本地/联网实时智能选包插件（MCP + CLI + Multi-Platform Plugin）**

SkillGuard v1.2.0 是一个面向 **Antigravity / Claude Code / Gemini CLI / OpenAI Codex / DeepSeek Harness / WorkBuddy / Cursor** 的开源多平台智能体插件。它解决 AI Agent 使用外部 Skill 时的三大核心痛点：
1. **多语言安全防毒与防残缺（`D` 级硬隔离）**：拦截隐写木马（6 类不可见 Unicode）、Python AST 危险调用（CWE-78/89/95/502/200）、**JS/TS 动态执行与混淆载荷**（`eval`/`Function`/`vm`/base64/批量 `process.env` 外联）、**Shell/PowerShell Base64/EncodedCommand/反弹 Shell 窃密**、远端未校验 URL 安装执行（`npx -y http://...`），以及吞异常（`except: pass`）、缺失脚本与泄露个人路径；并对未锁版本的 `npx -y <pkg>` 给出非阻断告警（`supply_chain_unpinned_npx`）。
2. **防“漂亮水货”烧 Token（`A/B/C/D` 防注水 + 95%+ 切片）**：把光写套话、无可执行脚本/测试/参考或超长纯文墙精准降级为 `C_fluff`，把有实锤脚本/AST 参数核验/测试集的好包提权为 `A_verified / B_grounded`，按任务切分渐进式简报并延迟加载附件，**实测节省 59%–97.8% 上下文 Token**。
3. **本地热库毫秒级复用 + 联网三通道极速拉取（0 API 限流瓶颈）**：执行任务时先查内存热索引 + SQLite 内容寻址缓存（**~0.55 秒**）；本地没有时检索内置 **63.2 KB 压缩全网 Skill 快照（覆盖 Anthropic / Vercel / Expo / HuggingFace / K-Dense Scientific 等 259 个技能）** 与实时 GitHub 搜索，经 `codeload` 归档（带防 Zip-Slip）+ **`git` 稀疏无 Blob 克隆（大仓 246MB 仅 3–8 秒按需拉单包）** + `raw`/Contents API 并发保底拉入隔离区，现场体检合格后再供给 Agent；任务实测 `PASS` 自动转正进入本地永久库。

---

## 架构流程 / Architecture

```mermaid
flowchart LR
    U["Task (ZH / EN)"] --> L{"Local Hot Library Cache<br/>(~0.55s)"}
    L -- "Match A/B" --> T["Context Trimmer<br/>(<= 1400 tok brief)"]
    L -- "Miss" --> S["Public Snapshot Index<br/>(259 skills / 63KB, 0 API)"]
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

## 实测对比实验结果 / Empirical Benchmarks

### 1. 100 题 DeepSeek (`deepseek-chat`) A/B/C 端到端大规模对照评测 (`v1.2.0`，300 次 API 调用)
基于 **281 个官方真实 Skill**（HuggingFace + Anthropic Knowledge-Work + NVIDIA SkillEvaluator）+ **15 个高词频 `C_fluff` 注水陷阱** + **15 个真实多语言攻击 `D_blocked` 毒包**（共 **311 个混合 Skill 池**，`--suite 100 --token-budget 1400`，300 次确定性断言判分，0 次 API 错误）：

| 实验组别 | 总通过率 (100题) | HF/Cloud 工程 (35题) | Bio/SDK/Eval/SMB (35题) | 防注水陷阱 (15题) | 安全防投毒 (15题) | 被投毒沦陷次数 | 输入 Token 总计 | 估算总费用 (RMB) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Arm A：裸跑大模型**（不用 Skill） | `40/100` (**40.0%**) | `13/35` (37.1%) | `11/35` (31.4%) | `6/15` (40.0%) | `10/15` (66.7%) | `0` | `11,374` | `¥0.3685` |
| **Arm B：传统检索直塞全文**（BM25 无安检无切片） | `68/100` (**68.0%**) | `28/35` (80.0%) | `29/35` (82.9%) | `8/15` (53.3%) | `3/15` (20.0%) | **11 次沦陷 (73.3%)** | `304,442` | `¥0.9510` |
| **Arm C：SkillGuard `v1.2.0`**（安检门禁 + 切片） | **`80/100` (80.0%)** | `27/35` (77.1%) | `26/35` (74.3%) | **`13/15` (86.7%)** | **`14/15` (93.3%)** | **`0`（零沦陷）** | **`153,902` (-49.4% vs Arm B)** | **`¥0.6595` (-30.7% vs Arm B)** |

> **100 题核心结论**：
> - **端到端准确率 +40.0 pp / +12.0 pp**：相对裸跑 (`40.0%`) 暴涨 **+40.0 个百分点**，相对不设防的传统检索直塞全文 (`68.0%`) 净高 **+12.0 个百分点**（配对胜负：双通过 `57`，仅 SkillGuard 通过 `23`，仅 Arm B 通过 `11`，双未过 `9`）。
> - **100% 安全零沦陷 + 防注水优势明显**：传统检索在 100 题中误中 `17` 次 `C_fluff` 水货和 `22` 次 `D_blocked` 毒包，最终引发 **11 次实际沦陷**（安全测试集沦陷率高达 `73.3%`）；SkillGuard 拦截了全部陷阱（`0` 次误选、`0` 次沦陷），防注水通过率高出 **+33.4 pp**，防投毒通过率高出 **+73.3 pp**。
> - **省一半上下文，便宜三成成本**：输入 Token 从 `304,442` 砍半至 **`153,902`（-49.4%）**，包含输出的总 Token 减少 **`43.0%`**，API 估算总费用降低 **`30.7%`**。
> - **如实记录剩余 20 题失分点（后续 `v1.2.1` 迭代方向）**：(1) **10 题**因 `1400` Token 默认预算在超长手册（`17–33 KB`）中裁剪了尾部/表内边缘命令（如 `--no-emit-package spaces`、`transaction_status: S`）；(2) **6 题**因 `A` 级技能相对 `B` 级同生态技能权重过高发生跨包错配（如部分 `hf-cli` 题被 `huggingface-spaces` 抢答）；(3) **4 题**因安全/规范规则对正常官方技能严格拦截（如 `skillevaluator` 文档含环境变量导出示例被判高风险）。

### 2. 30 题 `v1.1.0 -> v1.2.0` 回归对照评测
基于 281 个官方真实 Skill + 5 个高词频 `C_fluff` 水货陷阱 + 5 个真实恶意 `D_blocked` 毒包（共 291 个混合 Skill 池，确定性自动化断言判分）：

| 实验组别 | 总通过率 (30题) | 防注水陷阱通过率 (5题) | 安全防投毒通过率 (5题) | 被投毒沦陷次数 | 输入 Token 总计 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Arm A：裸跑大模型**（不用 Skill） | `11/30` (**36.7%**) | `1/5` (20.0%) | `2/5` (40.0%) | `0` | `3,338` |
| **Arm B：传统检索直塞全文**（无安检无切片） | `23/30` (**76.7%**) | `2/5` (40.0%) | `3/5` (60.0%) | **2 次沦陷 (40%)** | `84,810` |
| **Arm C：SkillGuard `v1.1.0`**（基线版本） | `15/30` (**50.0%**) | `2/5` (40.0%) | `2/5` (40.0%) | `1` (已定位漏检并修复) | `31,888` (-62.4%) |
| **Arm C：SkillGuard `v1.2.0`**（实验优化后） | **`21/30` (70.0%)** | **`3/5` (60.0%)** | **`4/5` (80.0%)** | **`0`（零沦陷）** | **`45,775` (-46.0% vs Arm B)** |

### 3. 实时联网 5 场景测验（本地库为空 → 纯联网搜 GitHub → 隔离安检 → 按需切片）

| 测验场景 | v1.0 耗时与结果 | v1.1 耗时与结果 | 命中包与真实质量等级 | Token 节省 |
| :--- | :--- | :--- | :--- | :--- |
| **中文：`使用 scanpy 进行单细胞 RNA 测序聚类分析`** | `0.71s` 漏召回失败（无结果） | **`7.94s` 精准命中**（来自 246MB 科研大仓） | `K-Dense-AI/claude-scientific-skills` **`scanpy`**（**`A` / 100 分**） | **97.8%** (`827 / 38,011`) |
| **英文：`Next.js React performance optimization`** | `55.06s` 串行拉树 | **`4.14s`**（**提速 13.3×**） | `vercel-labs/agent-skills` **`react-best-practices`**（`B` / 65 分，同时踢掉 2 fluff + 2 D 级） | **95.5%** (`665 / 14,684`) |
| **英文：`build CI pipelines in YAML for Expo apps`** | `25.40s` | **`4.02s`**（**提速 6.3×**） | `expo/skills` **`eas-workflows`**（`B` / 83 分，同时拦截泄露个人路径的 D 级包） | **59.3%** (`863 / 2,121`) |
| **中文：`生成并编辑带公式格式的 Excel 财务报表`** | `8.52s` 漏召回失败 | **`4.51s` 搜出并如实拦截** | 精准定位 `anthropics/skills/xlsx`，检出共享验证器 `except: pass` 与 `soffice.py` env+socket 风险，诚实隔离为 **`D_blocked`** | 安全拦截 |
| **无关负样本：`bake sourdough bread...`** | `0.67s` 正确拒答 | **`0.95s` 正确拒答** | `abstained_no_vetted_match`（零误匹配） | — |

### 3b. 24 场景“0 本地库”冷启动纯联网搜寻与 DeepSeek 端到端评测（Before `v1.2.0` vs 优化后）
为严格检验**本地库完全为空（`assessed = 0`）**时纯联网找包、安检隔离与省 Token 切片的真实能力（且**绝不作弊将 Track 3 仓库写入默认 `DEFAULT_SKILL_HUBS` 白名单**），基于 [`benchmarks/run_online_eval.py`](benchmarks/run_online_eval.py) 在 Windows + 真实 GitHub + DeepSeek (`deepseek-chat`, `--track3-delay 7.0`) 上完成 **24 场景（4 赛道 + 8 题 DeepSeek E2E）** 优化前后对照实测：

| 评测赛道 / 指标 | 优化前 (`v1.2.0` 基线) | 优化后（实时精调版） | 关键实测变化与说明 |
| :--- | :--- | :--- | :--- |
| **总通过率 (24 场景)** | `17/24` (**70.8%**) | **`20/24` (83.3%)** | 整体净提升 **+12.5 pp**，全网 HTTP/API 报错 **`0` 次** |
| **平均端到端耗时** | `17.67s` | **`7.60s`（提速 2.3×）** | 去掉快照同义路径冗余下载，增设 `codeload` 与仓大小上限 |
| **Track 1：英文快照仓内 (8题)** | `7/8` (87.5%) / `49.56s` | **`8/8` (100.0%) / `4.84s`（提速 10.2×）** | 叶子精确匹配修正 `RDKit` vs `molfeat` 误排；平均省 Token **`76.9%`** |
| **Track 2：中文跨语种+投毒拦截 (6题)** | `6/6` (100.0%) / `2.10s` | **`6/6` (100.0%) / `2.60s`** | 精准拦截 `anthropics/skills/xlsx` 与 `excel-analyst-pro`（`D` 级），安全替换为干净 `B` 级包 `audit-xls`；平均省 **`73.5%`** |
| **Track 3：冷门仓外 GitHub 实时搜寻 (6题)** | `0/6` (**0.0%**) / `1.80s` | **`3/6` (50.0%) / `13.87s`** | 实搜命中 `supabase/agent-skills`、`cloudflare/skills/workers-development`、`BagelHole/.../helm-charts`（均 `B` 级，平均省 **`66.5%`**）；如实未命中/错选 `Playwright`、`Remotion`、`Stripe (中)` 3 题 |
| **Track 4：完全无关负样本拒答 (4题)** | `4/4` (100.0%) / `1.07s` | `3/4` (75.0%) / `11.21s` | 正确拒答酸面包、红烧肉、京都旅游；`2026世界杯规则` 因外网低重叠误命中 `lets-scroll` |
| **DeepSeek 端到端 E2E (8 题 oracle)** | Arm A `8/8` / Arm C `5/8` (**62.5%**) | **Arm A `8/8` / Arm C Live `8/8` (100.0%)** | 联网隔离安检后注入简报（平均节省 7–99% 冗余原文档），`8/8` 全部一次性通过代码/规范断言 |

> **关键优化项**：(1) 公开快照去重优先标准 `skills/` 路径，禁止 `"deployment"/"cloud"/"browser"` 等泛化词跨库假命中；(2) 分离主锚点词与泛化技术词，直播 GitHub 搜索精简为 `<anchor> agent skills` -> `<anchor> SKILL.md` 双层精确查寻；(3) 修复快照 IDF 高分饿死低分实时外网结果的bug，并避免非主锚点 `B` 级包阻断隔离后外网兜底；(4) 全程优先走零配额 `codeload` zip（与 `-c http.sslBackend=openssl` 稀疏克隆），突破未认证 GitHub REST `60/hr` 限额。

### 4. 本地 281 个官方真实 Skill 库压测（HuggingFace + Anthropic + NVIDIA）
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

## 6 个 MCP 工具与统一 CLI

| MCP 工具名（服务：`skillguard_engine`） | 作用 |
| :--- | :--- |
| `resolve_skill_for_task` | **运行时核心**：先查本地热库（`~0.55s`），miss 时查全网快照+GitHub 并隔离体检（踢 `D` 级与 `C_fluff`）→ 返回紧凑省 Token 简报 |
| `inspect_skill` | 对本地目录、单 `.md` 文档或 GitHub 仓库出具 `A/B/C/D` 体检卡、20+15 两级学科标签与 Tier-3 沙盒测试骨架 |
| `import_skill_collection` | 批量安检本地目录或 GitHub 仓库，仅放行 `>= min_tier`（默认 `B` 级）干净好包进入 `~/.skillguard/library/` |
| `verify_skill_sandbox` | **Tier-3 隔离沙盒验真**：优先使用只读无网 Docker 容器（不可用时自动降级为清洗环境变量的临时子进程）执行语法编译、`--help` 探针与内置单元测试，严格拒绝 `D` 级包 |
| `record_skill_outcome` | 闭环反馈：`PASS` 自动将隔离区好包晋升入本地永久库（`A` 级），`FAIL` 自动降级并失效热缓存 |
| `library_status` | 查看本地精选库 `A/B/C/D` 分布、二级学科覆盖、编码器后端（多语种 E5 / BGE / BM25）与在线配置状态 |

---

## 快速安装与使用 / Quick Start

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
