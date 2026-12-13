"""Orthogonal dual-axis bilingual purpose tagging and verifiable capability derivation."""

from __future__ import annotations

from pathlib import Path
import re

from .subtaxonomy import classify_subdisciplines


def legacy_publisher_catalog(rows: list[dict], taxonomy: dict, *, include_path: bool = False) -> list[tuple[str, int, int]]:
    """Self-contained exact replica of full_review.catalog_full.publisher_catalog."""
    keywords = taxonomy["functional_taxonomy"]
    weights = taxonomy["weights"]
    patterns = {
        term: re.compile(rf"\b{re.escape(term)}\b")
        for terms in keywords.values()
        for term in terms
        if " " not in term and term.strip().isalnum()
    }
    functions = []
    for row in rows:
        name = f' {row["name"].lower().replace("-", " ")} '
        desc = f' {row["description"].lower()} '
        path = f' {row["upstream_path"].lower().replace("/", " ").replace("-", " ")} '
        fields = [(name, weights["name"]), (desc, weights["description"])]
        if include_path:
            fields.append((path, weights["path"]))
        raw = {
            label: sum(
                weight * sum(len(patterns[term].findall(text)) if term in patterns else text.count(term) for term in terms)
                for text, weight in fields
            )
            for label, terms in keywords.items()
        }
        ranked = sorted(raw, key=raw.get, reverse=True)
        best, second = ranked[:2]
        functions.append((best if raw[best] else "other", raw[best], raw[best] - raw[second]))
    return functions


# Pure Chinese basic domain anchors only (zero English additions so English distribution is uncontaminated).
_ZH_FUNCTIONAL_ANCHORS: dict[str, list[str]] = {
    "testing-qa": ["测试", "单元测试", "端到端测试", "质量保障", "评测", "回归测试"],
    "devops-cloud-infra": ["部署", "发布", "持续集成", "流水线", "云服务", "容器", "监控", "热更新"],
    "design-ux-creative": ["设计", "视觉设计", "配色", "排版", "图标", "插画", "交互设计"],
    "data-analytics": ["数据分析", "统计", "指标", "可视化", "报表", "数据清洗"],
    "agent-workflow-meta": ["智能体", "多代理", "工作流编排", "任务路由", "子代理"],
    "architecture-planning": ["架构设计", "系统设计", "项目结构", "目录规范", "需求文档"],
    "web-frontend": ["前端", "网页组件", "页面布局", "响应式"],
    "mobile": ["移动开发", "移动端", "原生模块"],
    "devtools-automation": ["开发工具", "脚手架", "迁移", "自动化脚本", "命令行"],
    "security": ["安全审计", "漏洞", "鉴权", "权限", "密钥", "合规检查"],
    "database": ["数据库", "迁移", "索引", "查询优化", "模式设计"],
    "backend-api": ["后端", "接口", "微服务", "服务端"],
    "code-review-quality": ["代码审查", "重构", "静态检查", "代码质量", "排错"],
    "writing-docs-content": ["文档", "写作", "翻译", "摘要", "说明文档"],
    "ai-ml-llm": ["大模型", "微调", "提示词", "向量检索", "机器学习"],
    "productivity-business": ["运营", "销售", "财务", "发票", "办公效率", "邮件"],
    "legal-regulatory": ["法律", "合规", "合同审查", "隐私法规"],
    "domain-science-other": ["科研", "生信", "基因组", "化学", "临床", "医学影像"],
}

_PLATFORM_BUCKETS = {"mobile", "web-frontend"}

_PLATFORM_DETECTOR = {
    "expo": re.compile(r"\bexpo\b", re.I),
    "react-native": re.compile(r"\breact[- ]native\b", re.I),
    "ios": re.compile(r"\bios\b|testflight|xcode|swiftui", re.I),
    "android": re.compile(r"\bandroid\b|google play|kotlin|jetpack", re.I),
    "web": re.compile(r"\bweb(?:view|site|app)?\b|\bdom\b|\breact\b|\bnext\.?js\b|\bcss\b", re.I),
    "python": re.compile(r"\bpython3?\b|\.py\b", re.I),
    "node": re.compile(r"\bnode\.?js\b|\bnpm\b|\bpnpm\b|\bpackage\.json\b", re.I),
    "cli": re.compile(r"\bcli\b|command[- ]line", re.I),
    "cloud": re.compile(r"\bcloud\b|\beas\b|\bci/cd\b|github action|docker|kubernetes", re.I),
}

_ZH_ACTION_RE = re.compile(
    r"^(?:为[^，,。\s]{1,12}|给[^，,。\s]{1,12})?(创建|构建|制作|生成|分析|评测|评估|测试|部署|发布|迁移|调试|配置|集成|检查|验证|转换|提取|审查|优化|管理)(.+)"
)
_EN_ACTION_RE = re.compile(
    r"(?i)^(create|build|evaluate|deploy|migrate|implement|debug|configure|integrate|add|check|generate|convert|validate|analyze|audit|test|compare|extract|publish|review)\s+(.+)"
)


def extract_bilingual_action(description: str | None) -> dict:
    """Extract normalized action/object from English or Chinese lead sentence."""
    if not isinstance(description, str) or not description.strip():
        return {}
    lead = re.split(r"(?<=[.!?。！？])\s*|\s+[-–—]\s+", " ".join(description.split()), maxsplit=1)[0]
    m_en = _EN_ACTION_RE.match(lead)
    if m_en:
        return {"purpose": lead, "action": m_en[1].lower(), "object": m_en[2].rstrip("."), "language": "en"}
    m_zh = _ZH_ACTION_RE.match(lead)
    if m_zh:
        return {"purpose": lead, "action": m_zh[1], "object": m_zh[2].strip("。."), "language": "zh"}
    return {"purpose": lead, "action": None, "object": None, "language": "zh" if re.search(r"[\u4e00-\u9fff]", lead) else "en"}


def _compiled_term_bank(taxonomy: dict) -> dict[str, list[tuple[str, re.Pattern | None]]]:
    """Deduplicate base taxonomy keywords (preserving exact weights) and append pure-Chinese anchors."""
    bank: dict[str, list[tuple[str, re.Pattern | None]]] = {}
    for label, base_terms in taxonomy["functional_taxonomy"].items():
        merged = []
        seen = set()
        for t in [*base_terms, *_ZH_FUNCTIONAL_ANCHORS.get(label, [])]:
            low = t.casefold()
            if low not in seen:
                seen.add(low)
                pat = re.compile(rf"\b{re.escape(low)}\b") if (" " not in low and low.strip().isalnum() and low.isascii()) else None
                merged.append((low, pat))
        bank[label] = merged
    return bank


def build_purpose_profile(
    name: str,
    description: str,
    doc_text: str,
    upstream_path: str,
    taxonomy: dict,
    *,
    enable_semantic_views: bool = False,
) -> dict:
    """Produce orthogonal dual-axis purpose tags plus optional 3-view semantic consensus."""
    bank = _compiled_term_bank(taxonomy)
    weights = taxonomy["weights"]
    name_norm = f" {name.lower().replace('-', ' ').replace('_', ' ')} "
    desc_norm = f" {description.lower()} "
    fields = [(name_norm, weights["name"]), (desc_norm, weights["description"])]

    raw_scores: dict[str, int] = {}
    matched_by_cat: dict[str, list[str]] = {}
    for label, terms in bank.items():
        total = 0
        hits: list[str] = []
        for term, pat in terms:
            term_hit = False
            for text, w in fields:
                cnt = len(pat.findall(text)) if pat else text.count(term)
                if cnt > 0:
                    term_hit = True
                    total += w * cnt
            if term_hit:
                hits.append(term.strip())
        if total > 0:
            raw_scores[label] = total
            matched_by_cat[label] = hits[:8]

    ranked = sorted(raw_scores, key=lambda c: (-raw_scores[c], c))
    primary = None
    decision_status = "no_signal"
    if ranked:
        top = ranked[0]
        second_score = raw_scores[ranked[1]] if len(ranked) > 1 else 0
        if raw_scores[top] - second_score > 0:
            primary = top
            decision_status = "suggested"
        else:
            primary = None
            decision_status = "tie"

    non_platform_candidates = [c for c in ranked if c not in _PLATFORM_BUCKETS]
    non_platform_functional = non_platform_candidates[0] if non_platform_candidates else None

    combined_text = f"{name}\n{description}\n{upstream_path}\n{doc_text[:2000]}"
    platform_facets = sorted(p for p, rx in _PLATFORM_DETECTOR.items() if rx.search(combined_text))

    agent_hosts = []
    target_for_host = f"{upstream_path}\n{doc_text[:1200]}"
    for host_name, regex_list in taxonomy.get("platform_markers", []):
        if any(re.search(rx, target_for_host, re.I) for rx in regex_list):
            agent_hosts.append(host_name)

    facets_out = [
        {"category": c, "score": raw_scores[c], "matched": matched_by_cat[c]}
        for c in ranked[:4]
    ]

    resolved_functional = primary
    confidence_tier = "medium" if primary else "abstain"
    semantic_view = None
    bi_action = extract_bilingual_action(description)

    if enable_semantic_views:
        from .purpose_classifier import predict_bge_only, predict_ml_only

        ml_view = predict_ml_only(name, description)
        ml_top = ml_view["ml_top"]
        ml_prob = ml_view["ml_prob"]

        # Selective cascade fast-path: when rule and grouped linear model already agree on a
        # non-platform concrete category (98.71% precision on 2,879 heldout), skip neural BGE!
        if primary and primary == ml_top and primary not in _PLATFORM_BUCKETS:
            semantic_view = {**ml_view, "bge_top": None, "bge_sim": 0.0, "bge_margin": 0.0, "bge_top3": [], "bge_invoked": False}
            resolved_functional = primary
            confidence_tier = "high"
        else:
            headings = [m[1].strip() for m in re.finditer(r"(?m)^#{1,3}\s+(.+?)\s*$", doc_text)]
            bge_view = predict_bge_only(name, description, headings)
            semantic_view = {**ml_view, **bge_view, "bge_invoked": True}
            bge_top = bge_view["bge_top"]
            bge_sim = bge_view["bge_sim"]
            bge_margin = bge_view["bge_margin"]

            if primary and primary == ml_top and (bge_top is None or primary == bge_top):
                resolved_functional = primary
                confidence_tier = "high"
            elif primary in _PLATFORM_BUCKETS and bge_top and bge_top not in _PLATFORM_BUCKETS and bge_top == ml_top and bge_sim >= 0.62:
                resolved_functional = bge_top
                confidence_tier = "high"
            elif primary in _PLATFORM_BUCKETS and bge_top and bge_top not in _PLATFORM_BUCKETS and bge_sim >= 0.66 and bge_margin >= 0.025:
                resolved_functional = bge_top
                confidence_tier = "medium"
            elif (
                primary in _PLATFORM_BUCKETS
                and bge_top == "security"
                and bi_action.get("action") in {"audit", "审查", "检查"}
                and bge_sim >= 0.58
                and bge_margin >= 0.015
            ):
                resolved_functional = "security"
                confidence_tier = "medium"
            elif primary is None and ml_top and ml_top == bge_top and ml_prob >= 0.25:
                resolved_functional = ml_top
                confidence_tier = "medium"
            elif primary is None and bge_top and bge_sim >= 0.66 and bge_margin >= 0.025:
                resolved_functional = bge_top
                confidence_tier = "medium"
            elif primary and ml_top and primary != ml_top and bge_top == ml_top and ml_prob >= 0.45:
                resolved_functional = ml_top
                confidence_tier = "medium"
            else:
                resolved_functional = primary
                confidence_tier = "medium" if primary else "abstain"

    sub_info = classify_subdisciplines(name, description, doc_text, use_bge=enable_semantic_views)
    top_sub = sub_info["sub_categories"][0] if sub_info["sub_categories"] else None
    if top_sub is not None:
        if resolved_functional is None:
            resolved_functional = top_sub["parent_l1"]
            confidence_tier = top_sub["confidence"]
        elif (
            top_sub["parent_l1"] == "domain-science-other"
            and top_sub["confidence"] == "high"
            and resolved_functional in {"devtools-automation", "backend-api", "database", "writing-docs-content"}
        ):
            resolved_functional = "domain-science-other"
            confidence_tier = "high"

    primary_sub = sub_info["primary_sub_category"]
    hierarchy_path = (
        f"{resolved_functional} > {primary_sub}"
        if (resolved_functional and primary_sub)
        else (resolved_functional or primary_sub)
    )

    return {
        "primary_functional": primary,
        "resolved_functional": resolved_functional,
        "confidence_tier": confidence_tier,
        "non_platform_functional": non_platform_functional,
        "decision_status": decision_status,
        "functional_facets": facets_out,
        "sub_categories": sub_info["sub_categories"],
        "primary_sub_category": primary_sub,
        "primary_sub_category_zh": sub_info["primary_sub_category_zh"],
        "cross_disciplinary": sub_info["cross_disciplinary"],
        "hierarchy_path": hierarchy_path,
        "platform_facets": platform_facets,
        "agent_host_markers": sorted(set(agent_hosts)),
        "bilingual_action": bi_action,
        "semantic_view": semantic_view,
    }


def derive_evidence_capabilities(
    facts: dict,
    files_bytes: dict[str, bytes],
    context_profile: dict,
    license_info: dict,
) -> list[str]:
    """Derive verifiable evidence capabilities from structural facts and file inventory."""
    caps: list[str] = []
    if facts.get("refs"):
        caps.append("local_references")
    if facts.get("options") or facts.get("extended_options"):
        caps.append("documented_python_options")
    if facts.get("csv_examples"):
        caps.append("documents_csv_example")

    keys = set(files_bytes)
    if any(k.lower().endswith(".py") for k in keys):
        caps.append("bundled_python_scripts")
    if any(k.lower().endswith((".sh", ".bash", ".zsh", ".ps1")) for k in keys):
        caps.append("bundled_shell_scripts")
    if facts.get("manifests"):
        caps.append("declares_dependency_manifest")
    if any(
        k.startswith(("tests/", "evals/")) or Path(k).name.startswith("test_") or Path(k).name.endswith("_test.py")
        for k in keys
    ):
        caps.append("bundled_tests_or_evals")
    if any(k.lower().endswith((".json", ".yaml", ".yml", ".toml")) for k in keys if k != "SKILL.md"):
        caps.append("structured_config_or_schema")
    if facts.get("refs") or facts.get("extended_refs"):
        caps.append("extended_local_references")
    if context_profile.get("progressive_disclosure_ratio", 0.0) > 0 and (
        facts.get("refs") or facts.get("extended_refs")
    ):
        caps.append("progressive_disclosure_layout")
    if license_info.get("spdx"):
        caps.append("spdx_license_declared")
    return caps
