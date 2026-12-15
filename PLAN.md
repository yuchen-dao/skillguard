# SkillGuard v1.2.0 纯联网冷启动优化方案

> 目标：在不向 `DEFAULT_SKILL_HUBS` 添加任何 Track 3 测试仓库、且不回退 Track 1（8/8）与 Track 2（6/6）的前提下，修复冷启动基准测试 `benchmarks/run_online_eval.py` 剩余 4 个失败用例（`OUT_01_playwright`、`OUT_04_remotion`、`OUT_05_stripe_zh`、`NEG_04_worldcup_zh`），将总体通过率从 20/24 (83.3%) 提升至 24/24 (100%)。

---

## 一、问题根因分析

| 失败用例 | 失败现象 | 核心根因（按模块归属） |
| :--- | :--- | :--- |
| **`OUT_01_playwright`**<br>(`Playwright end-to-end browser testing automation`) | 快照命中 `webapp-testing` 被隔离为 D 级；同时带出无关包 `fictiv` (B 级)；live fallback 未找到干净的 Playwright 包，最终退选 `fictiv` 错配。 | 1. **`online_discovery.py`（召回不足）**：`_live_github_search` 仅用 `sort=stars&per_page=4`，且 `size > 60_000 KB` 在拉取后过滤，浪费配额；第二轮补搜未排除已失败仓库且缺少相关性排序查询。<br>2. **`online_discovery.py`（池污染）**：当命中锚点的快照包被 D 级隔离且 live fallback 失败时，未剔除不覆盖 `primary_anchors` 的陪跑快照包（`fictiv`）。<br>3. **`retriever.py`（门禁漏放）**：英文小池门禁（`d_cos < 0.56 and len(spec_en_hits) <= 1`）未校验强专有锚点（如 `playwright`）的命中情况，导致仅靠泛化词（`testing`/`automation`）或临界余弦分的无关包混过门禁。 |
| **`OUT_04_remotion`**<br>(`Remotion programmatic video creation in React`) | 外网搜 `<anchor> agent skills`（`per_page=4`）仅抓到缺引用文件被 D 级拦截的 `TK-koubo-video`，漏掉真正的 Remotion clean skill 仓。 | 1. **`online_discovery.py`（搜索策略与排序偏差）**：GitHub `/search/repositories` 在 `sort=stars + per_page=4` 下极易偏向高星泛用仓或单仓样本；且 `SKILL.md` 作为文件名查询无法被 GitHub 仓库搜索索引（除非 README 字面提及）。<br>2. **`online_discovery.py`（下载前无预排序与重试无去重）**：未按仓库名/Owner/Topics 与 `anchor + skill` 的贴合度预排 zip 下载优先级，且首轮抓到 D 级包后，补搜未跳过已尝试仓库去探查后续候选。 |
| **`OUT_05_stripe_zh`**<br>(`使用 Stripe 集成订阅支付与 Webhook 验签`) | 快照中 `expo/skills/expo-examples` (A 级) 描述里顺带提及 `stripe`，触发 `top_covers_primary=True` 与 `strong_snap=True`，直接跳过外网搜索被抢答。 | **`online_discovery.py`（`strong_snap` 判定过松）**：将「泛用示例合集/异构平台包在描述中顺带提及锚点」等同于「专用技能命中」。`expo-examples` 同时具备两个弱信号：① `leaf` 含合集词 `examples` 且不包含 `stripe`；② 属于查询未提及的异构平台 `expo`。 |
| **`NEG_04_worldcup_zh`**<br>(`2026年世界杯小组赛出线规则介绍`) | 外网搜到无关前端包 `AIwithhassan/lets-scroll` (B 级) 并误通过中文门禁。 | 1. **`online_discovery.py` & `retriever.py`（纯数字污染）**：纯数字 `'2026'` 未被过滤，既污染外网检索词（容易召回 2026 年更新的无关仓），又留在 `content_en_tokens` / `spec_en_and_alias` 中匹配仓库里的 `Copyright 2026`，直接绕过 `not spec_en_and_alias` 门禁。<br>2. **`retriever.py`（CC-CEDICT 泛化词翻译凑数）**：中文通用词（`小组`/`阶段`/`规则`/`介绍`）桥接为 `group`/`stage`/`rule`/`intro` 后在任意软件 README 中极易命中，跨词凑够 `zh_concept_hits >= 2` 导致误放行。 |

---

## 二、具体函数级修改方案

### 2.1 `skillguard/online_discovery.py` 修改逻辑

#### 改动 1：过滤纯数字 Token，防止年份/编号进入锚点与检索词
- **涉及函数**：`_extract_query_components(task, keywords)`
- **修改逻辑**：
  - 在提取 `core_tokens`、`alias_tokens` 和 `primary_anchors` 时，剔除纯数字 token（`tok.isdigit()` 或 `re.fullmatch(r"\d+(?:\.\d+)*", tok)`），保留带字母的技术版本词（如 `es6`、`vue3`、`web3`、`http2`、`k8s`、`s3`）。
  - 新增轻量常量：
```python
_UMBRELLA_LEAF_TERMS = frozenset({
    "example", "examples", "sample", "samples", "template", "templates",
    "starter", "starters", "demo", "demos", "cookbook", "showcase", "playground",
})
_PLATFORM_PREFIX_TOKENS = frozenset({
    "expo", "vercel", "nextjs", "huggingface", "anthropic", "claude",
    "flutter", "swift", "ios", "android", "react-native",
})
```

#### 改动 2：收紧 `strong_snap` 判定，区分「专用命中」与「合集/异构平台顺带提及」
- **涉及函数**：新增辅助函数 `_is_strong_snapshot_match(cand, primary_anchors, query_tokens)`，替换 `search_and_vet_online` 中原有的 `top_covers_primary` -> `strong_snap` 逻辑。
- **修改逻辑**：
```python
def _is_strong_snapshot_match(
    cand: dict,
    primary_anchors: list[str],
    query_tokens: set[str],
) -> bool:
    if not primary_anchors:
        return False
    anchor = primary_anchors[0].lower()
    leaf = (cand.get("leaf") or cand.get("name") or "").lower()
    leaf_tokens = set(re.findall(r"[a-z0-9]+", leaf))
    meta_text = f"{cand.get('name', '')} {cand.get('description', '')}".lower()

    # 1. 强命中：锚点直接出现在 leaf / 技能名中（如 stripe-payments, playwright-e2e）
    if anchor in leaf_tokens or anchor in leaf:
        return True

    # 2. 若锚点仅出现在描述中，必须排除「合集/示例容器」与「未提及的异构平台包」
    if anchor not in meta_text:
        return False

    is_umbrella = bool(leaf_tokens & _UMBRELLA_LEAF_TERMS)
    # 检查 leaf 是否绑定了查询中未提及的外部平台（如 expo-examples 对应查询未提 expo）
    foreign_platforms = (leaf_tokens & _PLATFORM_PREFIX_TOKENS) - query_tokens
    if is_umbrella or foreign_platforms:
        return False

    return True
```
- **效果**：
  - `OUT_05_stripe_zh`：`expo/skills/expo-examples` 的 `leaf_tokens = {"expo", "examples"}`，同时命中 `is_umbrella=True` 和 `foreign_platforms={"expo"}`，因此 `strong_snap=False`，必然触发 `_live_github_search` 寻找专用 Stripe 技能。
  - Track 1 / Track 2 保护：若查询明确提及 `expo`，则 `foreign_platforms` 为空；若快照包不是 `examples` 合集且无异构平台冲突（如 `anthropics/skills/webapp-testing`、`pdf`、`docx` 等），仍维持 `strong_snap=True`。

#### 改动 3：增强 `_live_github_search` 召回策略、预排序与跨轮去重
- **涉及函数**：`_live_github_search(..., exclude_repos=None, round_idx=1)`
- **修改逻辑**：
  - **前置体积过滤与扩大分页**：将 `size:<=60000` 直接写入 GitHub Search `q` 参数（避免 60MB+ 仓库占满 `per_page` 配额），并将 `per_page` 从 `4` 提升至 `8`。
  - **双排序 + 多模板检索策略**（第 1 轮与第 2 轮区分，避免重复打到同一批 D 级仓库）：
    - **Round 1（高精度专用仓优先）**：
      - `q = f"{anchor} skills size:<=60000"`，**不传 `sort=stars`**（使用 GitHub 默认相关性排序，精准捞出 `remotion-dev/skills`、`playwright-skill` 等官方/专用仓）
      - `q = f"{anchor} agent skills size:<=60000"`，`sort="stars"`
      - `q = f"{anchor} claude skill size:<=60000"`，默认相关性排序
    - **Round 2（当 Round 1 无干净 A/B 级包时触发扩展检索）**：
      - `q = f"{anchor} SKILL.md size:<=60000"`，默认相关性排序
      - `q = f"{anchor} mcp skill size:<=60000"`，默认相关性排序
      - 若存在第二锚点 `primary_anchors[1]`（如 `browser`/`video`/`payment`），追加 `q = f"{anchor} {primary_anchors[1]} skill size:<=60000"`，默认相关性排序
  - **跨轮去重**：维护 `attempted_repos: set[str]`，记录 Round 1 已下载/扫描/隔离的 `full_name`，Round 2 自动跳过 `exclude_repos`，确保把下载预算留给新候选。
  - **ZIP 下载前元数据预排序**：对 GitHub 返回的候选仓按如下轻量启发式排序后再取前 `max_zip_scans`（建议 `6` 个）下载 codeload zip：
```python
def _score_repo_metadata(repo: dict, anchor: str) -> tuple:
    full_name = (repo.get("full_name") or "").lower()
    owner, _, name = full_name.partition("/")
    desc = (repo.get("description") or "").lower()
    topics = {t.lower() for t in (repo.get("topics") or [])}

    anchor_in_owner_or_name = int(anchor in owner or anchor in name)
    skill_signal = int(
        any(k in name for k in ("skill", "skills", "claude", "agent"))
        or bool(topics & {"claude-skills", "agent-skills", "skills", "mcp", "claude-code"})
        or ("skill" in desc and ("agent" in desc or "claude" in desc))
    )
    not_archived = int(not repo.get("archived", False))
    stars = min(int(repo.get("stargazers_count", 0)), 5000)

    return (not_archived, anchor_in_owner_or_name, skill_signal, stars)
```

#### 改动 4：清理 D 级隔离后的无关陪跑快照包
- **涉及函数**：`search_and_vet_online(...)`
- **修改逻辑**：
  - 在 `assess_skill` 评估完成后，记录是否发生过「覆盖 `primary_anchors[0]` 的快照包被安全隔离（`D` 级）」的标志 `primary_snap_quarantined: bool`。
  - 合并最终送入 `select_candidates` 的干净（A/B 级）候选池时，执行严格的污染裁剪：
    - 若存在干净的 `live_hits` 且覆盖 `primary_anchors[0]`：剔除所有不覆盖 `primary_anchors[0]` 的快照包，同时剔除 `_is_strong_snapshot_match == False` 的合集/异构平台快照包（确保 `expo-examples` 不与专用 Stripe 包抢位）。
    - **关键新增**：若 `primary_snap_quarantined` 为 `True`（如 `OUT_01_playwright` 中 `webapp-testing` 被隔离为 D 级），即使 live fallback 最终没有找到干净的替代包，也**必须剔除不覆盖 `primary_anchors[0]` 的快照陪跑包（如 `fictiv`）**，防止安全隔离后退化为无关包错配。
    - 若干净候选池为空，直接返回空/拒答结果（附带被隔离的提示信息），不再强行调用 `select_candidates` 凑数。

---

### 2.2 `skillguard/retriever.py` 修改逻辑

#### 改动 1：从英文内容词与跨语种桥接集合中彻底剔除纯数字 Token
- **涉及函数**：`select_candidates(...)` 内部 token 预处理与 `enforce_abstention_gate` 逻辑
- **修改逻辑**：
  - 构造 `content_en_tokens` 与 `spec_en_and_alias` 时，过滤所有纯数字 token：
```python
# 过滤纯数字（如 2026、100、2025），保留含字母的版本/技术词（如 es6, vue3, s3, k8s）
content_en_tokens = [
    t for t in content_en_tokens_raw
    if any(ch.isalpha() for ch in t) and len(t) >= 2
]
```
- **效果**：`NEG_04_worldcup_zh` 中的 `'2026'` 不再进入 `spec_en_and_alias`，无法通过仓库里的 `Copyright 2026` 绕过 `not spec_en_and_alias` 条件。

#### 改动 2：引入 CC-CEDICT 桥接通用停用词表，防止中文泛化词跨词凑数
- **涉及函数**：`select_candidates(...)`（CC-CEDICT 概念命中计数与小池中文拒答门禁）
- **修改逻辑**：
  - 新增 `_ZH_BRIDGE_GENERIC_EN` 集合，专门过滤中文常见非领域词经 CC-CEDICT 翻译后极易在任意代码仓 README 中命中的高频泛化英文词：
```python
_ZH_BRIDGE_GENERIC_EN = frozenset({
    "group", "groups", "stage", "stages", "phase", "rule", "rules",
    "intro", "introduction", "guide", "method", "methods", "way", "ways",
    "step", "steps", "detail", "details", "info", "information", "case",
    "type", "types", "item", "items", "part", "parts", "list", "order",
    "line", "point", "level", "match", "time", "year", "years", "day",
    "name", "note", "notes", "help", "show", "check", "use", "using",
    "make", "set", "get", "run", "start", "end", "open", "close",
    "overview", "summary", "basic", "general", "common", "standard",
})
```
  - 在统计 `zh_concept_hits`（来自 CC-CEDICT 桥接的 `content_zh_pairs` -> 英文词命中文档）时，**排除** `_ZH_BRIDGE_GENERIC_EN` 中的词（仅保留真正具备领域区分度的翻译词与 `zh_tech_hits`、`spec_en_and_alias`）。
  - 同步收紧无英文技术词、无中文技术词的小池中文门禁：
```python
# 当查询无有效英文技术词且无中文技术词命中时（纯非技术中文查询高发区）
if (
    n_docs <= 15
    and not spec_en_and_alias
    and not has_zh_tech_match
    and (zh_concept_hits <= 1 or d_cos < 0.62)
    and d_cos < 0.66
):
    continue
```
- **效果**：`NEG_04_worldcup_zh` 中 `小组`/`阶段`/`规则`/`介绍` 对应的 `group`/`stage`/`rule`/`intro` 被排除出 `zh_concept_hits`，实际有效命中降为 `0`（`世界杯`/`world cup` 在 `lets-scroll` 中为 0 命中），直接触发拒答。
- **Track 2 保护**：Track 2 中文技术查询包含明确技术概念（如 `PDF`/`表格`/`幻灯片`/`组件`/`代码`/`接口`/`分子`/`数据库` 等，均不在 `_ZH_BRIDGE_GENERIC_EN` 中，或直接命中 `zh_tech_hits` / `spec_en_and_alias`），且语义分 `d_cos` 显著高于无关负样本，不受影响。

#### 改动 3：英文小池增加「强专有工具锚点」纵深防御门禁
- **涉及函数**：`select_candidates(...)`
- **修改逻辑**：
  - 为 `select_candidates` 增加可选参数 `primary_anchors: list[str] | None = None`（由 `online_discovery.py` 传入；本地调用默认 `None` 保持向后兼容）。
  - 当英文查询处于联网小池（`n_docs <= 15`）且存在明确的强专有工具锚点（如 `primary_anchors[0]` 不在 `_EN_STOP`、泛化元词中，且长度 `>= 4`）：
    - 检查候选文档（名称 + 描述 + 正文）是否命中 `primary_anchors`（或其 `DOMAIN_ALIASES`）。
    - 若 **0 命中** 且 `d_cos < 0.68`（非极高语义同义匹配），触发拒答：
```python
if (
    is_en_query
    and n_docs <= 15
    and primary_anchors
    and not doc_matches_any_anchor
    and d_cos < 0.68
):
    continue
```
- **效果**：即使未来有其他场景出现类似 `OUT_01_playwright` 的无关 B 级包进入小池，只要未命中 `playwright` 且余弦分未达极高阈值（0.68），门禁也会兜底拒答，杜绝错配。

---

## 三、配套离线单元测试设计

在 `tests/test_online_cold_start_fixes.py` 中新增以下离线单元测试（全量 Mock GitHub API 与 `assess_skill`，零网络依赖、毫秒级执行）：

| 测试用例名 | 对应场景 | Mock 构造与核心断言 |
| :--- | :--- | :--- |
| `test_extract_query_filters_pure_numbers` | `NEG_04_worldcup_zh` | 输入 `'2026年世界杯小组赛出线规则介绍'` 与 `'React 19 和 ES6 开发'`：<br>- 断言 `'2026'`、`'19'` 不在 `primary_anchors` 与 `content_en_tokens`；<br>- 断言 `'react'`、`'es6'` 保留在 `primary_anchors` / `content_en_tokens`。 |
| `test_strong_snap_rejects_umbrella_and_foreign_platform` | `OUT_05_stripe_zh` | 构造快照候选 `expo/skills/expo-examples`（desc 含 `"stripe"`），查询 `'使用 Stripe 集成订阅支付与 Webhook 验签'`：<br>- 断言 `_is_strong_snapshot_match` 返回 `False`；<br>- 断言触发 `_live_github_search`；<br>- 当 Mock live 返回干净的 `stripe-agent-skills` (A 级) 时，最终选中 `stripe-agent-skills` 而非 `expo-examples`。<br>- 回归对照：查询 `'Expo React Native examples'` 时，断言 `expo-examples` 仍可正常命中。 |
| `test_live_search_relevance_sort_and_round2_dedup` | `OUT_04_remotion`<br>`OUT_01_playwright` | Mock GitHub `/search/repositories`：<br>- 断言请求 `q` 包含 `size:<=60000` 且 `per_page >= 8`；<br>- 断言包含默认相关性排序（无 `sort=stars`）的 `'<anchor> skills'` 查询；<br>- Mock Round 1 返回 `TK-koubo-video`（评估为 D 级），断言 Round 2 自动跳过 `TouKenAI/TK-koubo-video` 并命中后续干净 Remotion 仓（B/A 级）。 |
| `test_quarantined_primary_snap_prunes_unrelated_survivors` | `OUT_01_playwright` | Mock 快照返回 `webapp-testing`（覆盖 `playwright`，评估为 D 级）与 `fictiv`（不覆盖 `playwright`，评估为 B 级），Mock live fallback 返回空：<br>- 断言 `fictiv` 被剔除，最终返回拒答/空结果，绝不返回 `fictiv`。 |
| `test_zh_gate_blocks_year_and_generic_cedict_noise` | `NEG_04_worldcup_zh` | 构造小池文档 `lets-scroll`（正文含 `"Copyright 2026. Rules and introduction for scroll group stage."`），设定较低语义匹配，查询 `'2026年世界杯小组赛出线规则介绍'`：<br>- 断言 `abstained=True` 且 `shortlist == []`。 |
| `test_en_gate_blocks_missing_primary_anchor_in_small_pool` | `OUT_01_playwright` | 构造小池文档 `fictiv`（正文含 `"automation testing workflow"`，不含 `"playwright"`），传入 `primary_anchors=["playwright"]`：<br>- 断言触发小池锚点门禁并返回 `abstained=True`。 |
| `test_track1_track2_regression_guards` | Track 1 & 2 回归保护 | 构造典型 Track 1（英文概念/工具查询，如 `pdf`/`mcp-builder`）与 Track 2（中文技术查询，如 `'生成 Excel 财务报表并带公式'`）的离线样本：<br>- 断言 `_is_strong_snapshot_match`、`_ZH_BRIDGE_GENERIC_EN` 过滤与新门禁均不会误杀正常仓内命中。 |

---

## 四、风险与边界说明

- **GitHub API 速率限制（Rate Limit）风险**
  - **风险**：将 `per_page` 从 `4` 增至 `8` 并增加查询模板（Round 1 最多 3 次 search 请求）会轻微增加 GitHub Search API 调用量（未认证 10 req/min，带 `GITHUB_TOKEN` 30 req/min）。
  - **缓解措施**：
    - 在 `_live_github_search` 中实现**早停机制**：若前序查询已返回 `>= 3` 个高评分（`anchor_in_owner_or_name == 1` 且 `skill_signal == 1`）的仓库，直接进入 codeload zip 扫描，跳过多余查询。
    - 控制单次 `search_and_vet_online` 的总 zip 扫描上限（如 Round 1 最多 5–6 个、Round 2 最多 4 个），避免冷启动延迟超过预期。
- **中文技术查询误拒答风险（Track 2 边界）**
  - **风险**：`_ZH_BRIDGE_GENERIC_EN` 若收录过宽（例如误收 `chart`、`table`、`file`、`code`、`test`、`build` 等半技术词），可能导致纯中文技术描述（不含英文专有名词）的 `zh_concept_hits` 偏低而被误拒。
  - **缓解措施**：严格将 `_ZH_BRIDGE_GENERIC_EN` 限定在**纯元语言/日常泛化词**（如 `group/stage/rule/intro/method/guide/info/year`），绝不包含软件/数据/文档领域的半技术实体词；并在修改后第一时间验证 Track 2 保持 6/6。
- **英文同义/概念查询误拒答风险（Track 1 边界）**
  - **风险**：`retriever.py` 的英文小池强锚点门禁，若遇到查询首词是抽象概念词（如 `'presentation'` 对应技能 `pptx`），且 `d_cos < 0.68`，可能被误判为「缺失主锚点」。
  - **缓解措施**：
    - 仅在 `n_docs <= 15`（联网小池）且传入了由 `online_discovery.py` 过滤后的 `primary_anchors` 时生效（Track 1 本地全量 254 快照检索不触发小池条件）；
    - `doc_matches_any_anchor` 同时检查 `primary_anchors` 及其 `DOMAIN_ALIASES`（如 `presentation -> pptx/slides`），且对高语义置信度（`d_cos >= 0.68`）保留豁免通道。
- **外网真实仓库动态波动（Track 3 稳定性）**
  - **风险**：GitHub 搜索排序与第三方社区仓库状态可能随时间变化（如某仓删库或新增不合规引用被降级为 D 级）。
  - **缓解措施**：通过「元数据预排序 + Round 1/Round 2 去重扩搜」保证即使最高星的单个社区仓被 D 级隔离（如 `TK-koubo-video`），系统仍能顺延扫描到官方或其余干净的 A/B 级实现，显著提升真实冷启动鲁棒性。

---

## 五、落地与验收顺序

1. 按 2.1 与 2.2 节依次修改 `skillguard/online_discovery.py` 与 `skillguard/retriever.py`。
2. 编写并运行 `tests/test_online_cold_start_fixes.py`（并跑全量 `tests/`），确保全部离线单元测试通过。
3. 在具备网络条件的环境下可执行 `python -B benchmarks/run_online_eval.py` 验收 24 场景真实冷启动指标：
   - Track 1：保持 **8/8**
   - Track 2：保持 **6/6**
   - Track 3：提升至接近或达到 **6/6**（`OUT_01_playwright`、`OUT_04_remotion`、`OUT_05_stripe_zh`）
   - Track 4：提升至 **4/4**（`NEG_04_worldcup_zh` 正确拒答）
