# SkillGuard v1.3.0 / P1 实施蓝图 (`PLAN_P1_1.md`)

> 目标：在不回退冷启动 24/24 基准与 0 次投毒沦陷底线的前提下，通过 **P1-1 动态章节切片**、**P1-2 同仓去公因式与全文档章节精排**、**P1-3 按需章节读取工具** 三项联动升级，重点修复 311 混合池 100 题中的尾部 CLI 参数截断失分、同生态 A 级包跨包抢答，以及冷启动 `EN_03`（`hf-jobs` 错选 `hf-mem`）问题，将 311 池整体通过率推升至 ~90%，同时保持输入 Token 降幅 ≥ 45%。

---

## 一、三项升级的联动架构

三项改动共享同一套 Markdown 结构化章节索引（Section Index），避免重复解析并保证检索、裁剪与按需展开三处章节名严格一致：

- **安全审计前置（不可突破的红线）**：`static_scanner.py` 与 `semantic_risk.py` 始终对完整的原始 `SKILL.md` 及关联文件执行全量审计；只有审计落盘并判定非 `D`/`F` 级后，才允许进入章节索引、动态装包与按需读取。
- **共享解析器**：在 `skillguard/context_trimmer.py` 中抽离无状态的 `parse_markdown_sections(raw_text)`，同时供给：
  - `skillguard/retriever.py`（P1-2 全文档章节 Max-Pooling 与同仓差异打分）
  - `skillguard/context_trimmer.py`（P1-1 骨架 + 相关性装包 + 折叠目录）
  - `skillguard/mcp_server.py` / `skillguard/library_manager.py`（P1-3 `read_skill_section` 精准章节寻址）

---

## 二、P1-1：Query-Aware 动态章节切片（`skillguard/context_trimmer.py`）

### 2.1 现有痛点定位
1. 现有打分 `3.0*overlap + 4.0*has_code + 2.5*has_table + 1.5*has_cli_or_ref + 3.0*actionable - 2.0*fluff` 中，结构基础分最高可达 `11.0`，容易让手册前部通用的「安装 / Quick Start 代码块」压过尾部命中具体 CLI 参数的短小章节。
2. `overlap` 未区分强字面 CLI/API 锚点（如 `--flavor`、`--dry-run`、`STRIPE_WEBHOOK_SECRET`）与普通词，导致长尾参数章节得分拉不开差距。
3. 超预算章节采用 `sec_clean[:char_limit]` 硬截断，容易腰斩 fenced code block（破坏闭合标记）或砍断 Markdown 参数表（丢失表头或关键行）。
4. 缺少固定骨架与折叠目录（TOC），Agent 既可能丢失前置约束，也不知道手册后半段还有哪些可读取章节。

### 2.2 新增数据结构与核心函数设计

#### 1. 结构感知解析器：`parse_markdown_sections(raw_text: str)`
```python
@dataclass
class MarkdownSection:
    idx: int                  # 原文顺序索引，用于最终恢复逻辑顺序
    heading: str              # 当前标题原文（无 # 前缀）
    heading_path: str         # 面包屑路径，如 "CLI Reference / Advanced Flags"
    level: int                # 0=preamble, 2=H2, 3=H3
    body: str                 # 清理后的章节正文
    est_tokens: int           # 估算 Token 数
    has_code: bool
    has_table: bool
    is_skeleton_candidate: bool  # 是否属于简介 / 前置条件 / 安全约束
```
关键工程细节：
- **代码围栏状态机**：逐行扫描时追踪 ```` ``` ```` 与 `~~~` 开闭状态，防止 bash/python 代码块内的 `# 注释` 被误切为 Markdown 标题。
- **前置内容拆分**：YAML frontmatter 剥离后、首个 H2 之前的引言提取为 `idx=0, level=0` 的 `preamble`；H2 超过 350 tokens 时再按 H3 拆分，并将父级 H2 标题拼入 `heading_path`（避免子标题仅写 `Flags` 或 `Options` 时语义缺失）。

#### 2. 强字面技术锚点提取：`_extract_literal_anchors(query: str)`
从查询中单独提取高区分度的技术字面量，与普通词分层计分：
- **CLI Flags**：`--[a-z0-9][a-z0-9_-]*` 及独立短参数（如 `-f`、`-p`、`-o`，要求前后为边界且非连字符词的一部分）。
- **技术标识符**：包含下划线/点号/斜杠或驼峰命名的 API/子命令/环境变量（如 `hf-jobs`、`constructEvent`、`CUDA_VISIBLE_DEVICES`、`--timeout`）。
- **反引号包裹项**：查询中被反引号显式强调的命令或参数名。

#### 3. 相关性主导的章节打分：`_score_section(sec, query_terms, literal_anchors)`
```python
def _score_section(
    sec: MarkdownSection,
    query_terms: set[str],
    literal_anchors: set[str],
) -> float:
    path_lower = sec.heading_path.lower()
    text_lower = f"{path_lower}\n{sec.body.lower()}"

    # 1. 强字面锚点命中（去重计数，防止单个词刷屏）
    lit_body_hits = sum(1 for a in literal_anchors if a in text_lower)
    lit_head_hits = sum(1 for a in literal_anchors if a in path_lower)

    # 2. 常规内容词命中（排除通用停用词）
    term_body_hits = sum(1 for t in query_terms if t in text_lower)
    term_head_hits = sum(1 for t in query_terms if t in path_lower)

    relevance = (
        6.0 * lit_body_hits
        + 3.5 * lit_head_hits
        + 2.5 * term_body_hits
        + 2.0 * term_head_hits
    )

    # 3. 静态结构分门控：若该章节与查询几乎零相关，大幅衰减其结构分，防止前部通用代码块挤占尾部参数表
    struct_raw = (
        2.5 * sec.has_code
        + 2.0 * sec.has_table
        + 1.5 * _has_cli_or_ref(sec.body)
        + 2.0 * _is_actionable(sec.body)
        - 2.0 * _is_fluff(sec.heading, sec.body)
    )
    struct_scale = 1.0 if (lit_body_hits > 0 or term_body_hits > 0) else 0.35
    return relevance + struct_raw * struct_scale
```

#### 4. 代码块 / 表格保护裁剪：`_fit_section_safely(sec, budget_tokens, query_terms, literal_anchors)`
彻底取代 `sec_clean[:char_limit]`：
- 若 `sec.est_tokens <= budget_tokens`，原样返回。
- 将章节正文切分为原子块序列：`paragraph`、`code_block`（完整围栏）、`table`（完整表格）。
- 按原子块与 `literal_anchors` / `query_terms` 的命中度优先保留关键原子块，并在剩余预算不足时分类型安全降级：
  - **Markdown 表格超预算**：始终保留表头行与分隔行（`| --- |`），按行与查询词/字面锚点的命中度筛选高相关行（必要时保留前后 1 行上下文），末尾补一行 `| ... | (N rows omitted) |`。
  - **代码块超预算**：优先完整保留包含字面锚点的代码块；若单个代码块本身大于剩余预算，仅围绕命中行截取窗口并保留起止代码围栏（```` ```lang ```` 与闭合 ```` ``` ````），绝不输出残缺围栏。
  - **普通段落**：按句末标点或换行截断并附 `...`。
- 若剩余预算连单个有效原子块或最小阈值（如 80 tokens）都装不下，则跳过该节并记入折叠目录，不再硬塞碎片段。

#### 5. 重构 `build_token_efficient_brief(...)`：三段式 1400 Token 装包
| 步骤 | 预算分配（默认总计 1400 tok） | 具体逻辑 |
| :--- | :--- | :--- |
| **0. 安全与短文直通** | 全量校验 | 保持 D/F 级硬拦截；整文 ≤ `max_tokens` 时直接原样返回，零切片损耗。 |
| **1. 固定骨架（Zone A）** | 上限约 250–320 tok | 提取 frontmatter 摘要（技能名、安全评级、简述）+ `preamble` 核心用法/强制前置约束，超出上限用 `_fit_section_safely` 压缩。 |
| **2. 预留目录（Zone C 预留）** | 预留约 70–100 tok | 当章节数大于已选数时提前预留，确保尾部折叠目录稳定输出。 |
| **3. 动态装包（Zone B）** | 剩余约 980–1050 tok | 对其余章节按 `_score_section` 降序装包；单节超预算时调用 `_fit_section_safely`。装包完成后按 `sec.idx` 升序重排输出，恢复原手册步骤连贯性。 |
| **4. 渲染折叠目录（Zone C）** | 实际占用约 60–100 tok | 若存在未入选章节，末尾追加紧凑 TOC：`[Omitted sections — use read_skill_section(skill_id="<id>", section="<name>")]: ...` |

---

## 三、P1-2：同仓去公因式与章节 Max-Pooling 精排（`skillguard/retriever.py`）

### 3.1 现有痛点定位
1. `select_candidates` 仅对 `doc_chunks[:6]` 计算 BGE MaxSim（`0.78*max + 0.22*sec`），导致长手册后半段的专有能力与 CLI 参数在检索阶段处于盲区。
2. 同仓/同生态兄弟包（如 `huggingface/skills/hf-jobs` 与 `huggingface/skills/hf-mem`，或 `vercel-labs`/`expo`/`zoom` 同仓包）共享仓库名、平台词和模板句式，使整包相似度拉开不大；随后全局乘 `q_weight`（A 级权重明显高于 B 级）与固定 `leaf_bonus`，直接导致泛化 A 级包跨包抢答精准 B 级包。

### 3.2 两阶段精排改造方案
在现有粗排（BM25 + CC-CEDICT + `doc_chunks[:6]` MaxSim + RRF）产出 Top-K（建议 `K = 12`；小池 `<= 15` 则全量进入）之后，插入以下三项精排机制，且**保持传给 `enforce_abstention_gate` 的原始语义相似度 `d_cos` 不被人工抬高**（保护 Track 4 拒答精度）：

#### 1. 全文档章节级 Max-Pooling（突破 `doc_chunks[:6]` 盲区）
- 仅针对粗排 Top-K 候选包：调用 `parse_markdown_sections` 获取全量章节。
- 先用轻量 BM25 + `_extract_literal_anchors` 从全量章节中快速筛出最相关的前 6 个候选章节（每节拼上 `heading_path`），再对这 6 个章节做 BGE MaxSim（`0.78*max + 0.22*sec`）。
- 取 `enhanced_sem = max(orig_doc_sim, section_max_sim)` 参与 Top-K 重排融合。

#### 2. 同仓去公因式打分：`_apply_sibling_diff_rerank(...)`
当 Top-K 中存在来自同一仓库/生态命名空间（按 `repo_key` 分组）且成员数 `>= 2` 时，执行组内去公因式重排：
- 提取同仓公因式（仓库名 + 在 `>= 60%` 兄弟包 `leaf/title` 中共现的词，如 `hf`, `huggingface`, `expo`, `vercel`, `zoom`）。
- 提取查询中的差异实词 `diff_terms = (query_tokens - common_factors - _GENERIC_STOP) | literal_anchors`。
- 计算每个兄弟包的 `unique_leaf` 与 `unique_headings` 命中 `diff_terms` 的数量：
  - `leaf_diff_hits > 0`：给予正向增益（如 `min(1.22, 1.0 + 0.14 * leaf_diff_hits + 0.04 * head_diff_hits)`）。
  - `head_diff_hits > 0`：给予小幅增益（`min(1.10, 1.0 + 0.04 * head_diff_hits)`）。
  - 若同组中有其他兄弟包命中了差异词而本包 0 命中（如 `hf-mem` 对 `jobs` 查询），施加温和衰减（`* 0.90`）；合集/概览类兄弟包额外轻微稀释（`* 0.92`）。

#### 3. 安全等级权重解耦：将 `q_weight` 降格为「准入门槛 + 极小平局加权」
- Grade D / F：硬拦截，绝不进入排序池。
- Grade C：保留适度降权（如 `0.85`），优先推荐更干净的 A/B 级包。
- **Grade A vs Grade B**：将乘数差收窄至微弱平局加权（例如 Grade A = `1.015`、Grade B = `1.00`），仅在两包相关性几乎持平时优先选 A 级，不再允许靠安全等级差跨级覆盖相关性优势。

---

## 四、P1-3：新增 `read_skill_section` MCP 工具（`skillguard/mcp_server.py`）

### 4.1 工具签名与返回 Schema
- 输入：`skill_id: str`、`section: str`、`max_tokens: int = 1200`（服务端钳制在 `[200, 2000]`）。
- 返回：
  - 命中：`{"status": "ok", "skill_id": ..., "grade": ..., "section": heading_path, "content": ..., "est_tokens": ..., "truncated": bool}`
  - 被隔离：`{"status": "blocked", "skill_id": ..., "grade": "D", "reason": "..."}`
  - 未找到章节：`{"status": "not_found", "skill_id": ..., "requested": section, "available_sections": [...]}`

### 4.2 四道硬性安全防护
1. **白名单 ID 解析（禁原始路径）**：只通过受控注册表/本地库与隔离区缓存解析 `skill_id`；若含 `..`、`~`、`\x00`、盘符（`C:`）或反斜杠越界特征，直接返回 `status: "invalid_id"`。
2. **物理路径 Containment 校验**：`resolved_path.resolve().is_relative_to(allowed_root.resolve())`。
3. **强制审计状态复核（D/F 级硬拒绝）**：读取前复核评估状态；凡判定为 Grade D 或 F，立即硬拒绝，不返回目录列表，也不泄露任何正文片段。
4. **块安全截断**：复用 P1-1 的 `_fit_section_safely`，确保返回内容代码块与表格完整。

---

## 五、配套离线单元测试设计（`tests/test_p1_slicing_rerank_section.py`）

1. `test_markdown_parser_ignores_hash_in_code_fences`
2. `test_literal_cli_anchor_surfaces_tail_section`
3. `test_safe_fit_preserves_table_header_and_code_fence`
4. `test_brief_outputs_skeleton_and_collapsed_toc`
5. `test_full_audit_runs_before_slicing_blocks_tail_poison`
6. `test_section_max_pooling_rescues_post_chunk6_skill`
7. `test_sibling_diff_rerank_fixes_en03_hf_jobs_vs_hf_mem`
8. `test_grade_a_does_not_override_more_relevant_grade_b`
9. `test_read_skill_section_ok_and_fuzzy_fallback`
10. `test_read_skill_section_blocks_grade_d_and_path_traversal`

---

## 六、验收指标

| 评测基准 | 硬性底线（不可回退） | P1 升级目标 |
| :--- | :--- | :--- |
| **离线单元测试** | 既有 `32/32` 全绿 | 全部新增 + 既有单测 100% 通过 |
| **311 混合池 100 题** | 投毒沦陷 `0` 次；输入 Token 降幅 `>= 45%` | 挽回尾部 CLI 与同生态抢答失分，整体通过率冲击 `~90%` |
| **24 场景冷启动** | `24/24`（Track 1 `8/8`, Track 2 `6/6`, Track 3 `6/6`, Track 4 `4/4`） | `EN_03` 从 `hf-mem` 修正为 `hf-jobs`；均耗维持 `~8s` 左右 |
| **MCP `read_skill_section`** | D/F 级与路径穿越请求严格阻断，无正文/目录泄露 | 配合 TOC 折叠目录稳定按章节展开并遵守 `max_tokens` |
