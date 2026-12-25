"""Two-Stage Funnel Retriever: BM25 + 125k CC-CEDICT Coarse Recall -> Top-M Multi-Chunk BGE MaxSim Reranker."""

from __future__ import annotations

from collections import Counter, defaultdict
import math
import re

from .query_planner import build_query_plan, read_skill_text, _tokens, _cjk_bigrams, _CJK_STOP_BIGRAMS
from .bilingual_dict import (
    DOMAIN_ALIASES,
    ZH_LIGHT_STOPWORDS,
    extract_zh_tech_expansions,
    translate_zh_to_english_query,
)
from .context_trimmer import (
    extract_literal_anchors,
    parse_markdown_sections,
    score_section,
)
from .integrity import extract_logical_skill_name
from .neural_bge import get_bge_encoder
from .decision_contract import quality_details
from .quality_grader import grade_intrinsic_quality

_EN_STOPWORDS = frozenset({
    "a", "an", "the", "and", "or", "in", "on", "at", "to", "for", "of", "with", "by", "from", "into",
    "is", "are", "was", "were", "be", "been", "being", "have", "has", "had", "do", "does", "did",
    "how", "what", "when", "where", "who", "which", "why", "this", "that", "these", "those",
    "my", "your", "our", "their", "its", "i", "we", "you", "they", "it", "as", "if", "so", "than",
})
_ZH_PARTICLES = frozenset({
    "的", "了", "着", "过", "给", "后", "前", "里", "上", "下", "中", "把", "被", "让",
    "和", "与", "或", "在", "从", "对", "向", "做", "用", "是", "有", "个", "更",
})
_GENERIC_META_TOKENS = frozenset({
    "workflow", "workflows", "process", "system", "tool", "tools", "guide", "helper",
    "manager", "builder", "service", "step", "steps", "pipeline", "app", "application",
})
_GENERIC_LEAF_NO_BONUS = frozenset({
    "start", "stop", "update", "web", "run", "init", "setup", "test", "help", "list",
    "get", "set", "create", "delete", "config", "status", "oauth", "rest", "api",
    "cli", "sdk", "doc", "docs", "overview", "examples", "example",
})
_UMBRELLA_LEAF_TERMS = frozenset({
    "example", "examples", "sample", "samples", "template", "templates",
    "starter", "starters", "demo", "demos", "cookbook", "showcase", "playground", "overview",
})
_ZH_BRIDGE_GENERIC_EN = frozenset({
    "group", "groups", "stage", "stages", "phase", "rule", "rules",
    "intro", "introduction", "guide", "method", "methods", "way", "ways",
    "step", "steps", "detail", "details", "info", "information", "case",
    "type", "types", "item", "items", "part", "parts", "list", "order",
    "line", "point", "level", "match", "time", "year", "years", "day",
    "name", "note", "notes", "help", "show", "check", "use", "using",
    "make", "set", "get", "run", "start", "end", "open", "close",
    "overview", "summary", "basic", "general", "common", "standard", "world",
})


_GENERIC_CONTAINER_NOUNS = frozenset({
    "file", "files", "text", "string", "data", "line", "lines",
    "input", "output", "folder", "directory", "content", "document", "documents",
})
_GENERIC_TECH_FACETS = frozenset({
    "auth", "authentication", "authorization", "login", "oauth", "jwt", "token",
    "security", "row", "level", "policy", "policies", "database", "db", "sql",
    "query", "api", "rest", "client", "server", "sdk", "config", "setup", "deploy",
    "deployment", "browser", "test", "tests", "testing", "payment", "payments",
    "billing", "webhook", "webhooks", "end",
    "cluster", "clusters", "clustering", "analysis", "analytics", "model", "models",
    "index", "agent", "agents", "graph",
})
_POLYSEMOUS_DOMAIN_GUARDS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "cluster": (
        frozenset({
            "analysis", "clustering", "cell", "cells", "kmeans", "hierarchical", "pca", "umap",
            "leiden", "louvain", "silhouette", "statistics", "statistical",
            "unsupervised", "scrna", "rna-seq", "scanpy", "anndata", "scipy", "sklearn",
        }),
        frozenset({
            "kubernetes", "k8s", "swarm", "pod", "pods", "helm", "nodes",
            "orchestration", "devops", "docker", "kubectl", "autoscaling",
        }),
    ),
}
_AMBIGUOUS_ACTION_VERBS = frozenset({
    "bake", "baking", "train", "training", "prune", "pruning", "brew", "brewing",
    "fork", "kill", "flush", "mount", "pipe", "cook", "cooking", "paint",
    "draw", "cast", "bind", "pack", "ship", "clean", "patch", "dump",
    "hook", "plant", "seed", "cut", "split", "merge", "burn", "roast", "grill",
})
_LIGHT_STEM_PROTECTED = frozenset({
    "aws", "css", "k8s", "ios", "dns", "tls", "rls", "redis", "pandas", "keras",
    "postgres", "postgresql", "nextjs", "nodejs", "express", "cypress", "prisma",
    "pytest", "embeddings", "kubernetes", "analytics", "metrics", "graphql",
    "devops", "mlops", "oauth", "https", "flask", "fastapi", "pytorch", "tensorflow",
    "scvi", "scanpy", "anndata", "rdkit", "zotero", "pyzotero", "fictiv", "supabase",
    "playwright", "stripe", "cloudflare", "remotion", "netlify", "vercel", "expo",
})


def _light_en_stem(token: str) -> str:
    """Zero-dependency symmetric English inflection normalizer protecting technical identifiers."""
    w = token.casefold()
    if len(w) < 4 or not w.isascii() or not any(ch.isalpha() for ch in w) or w in _LIGHT_STEM_PROTECTED:
        return w
    if len(w) >= 5 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) >= 5 and w.endswith(("ches", "shes", "xes", "zes", "ses")):
        return w[:-2]
    if len(w) >= 4 and w.endswith("s") and not w.endswith(("ss", "us", "is")):
        return w[:-1]
    if len(w) >= 6 and w.endswith("ing"):
        stem = w[:-3]
        if len(stem) >= 3 and stem[-1] == stem[-2] and stem[-1] not in "lsz":
            stem = stem[:-1]
        return stem
    if len(w) >= 5 and w.endswith("ed") and not w.endswith(("eed", "ied")):
        stem = w[:-2]
        if len(stem) >= 3 and stem[-1] == stem[-2] and stem[-1] not in "lsz":
            stem = stem[:-1]
        return stem
    return w


def _tokenize(text: str) -> list[str]:
    low = text.casefold()
    words = re.findall(r"[a-z0-9]+", low)
    for camel in re.findall(r"[A-Z][a-z0-9]+|[a-z0-9]+", text):
        clow = camel.casefold()
        if clow not in words:
            words.append(clow)
    for span in re.findall(r"[\u3400-\u9fff]+", low):
        if len(span) >= 2:
            words.extend(span[i : i + 2] for i in range(len(span) - 1)
                         if span[i : i + 2] not in _CJK_STOP_BIGRAMS)
        else:
            words.append(span)
    return words


def _pkg_logical_leaf(pkg_item: dict) -> str:
    r_ass = pkg_item.get("assessment") or {}
    is_managed = bool(pkg_item.get("repo_slug")) or (pkg_item.get("root_id") == "quarantine")
    explicit = pkg_item.get("logical_name") or r_ass.get("logical_name")
    if is_managed and explicit:
        explicit = extract_logical_skill_name(str(explicit), managed_slug=True)
    return extract_logical_skill_name(
        pkg_item.get("path", ""),
        explicit_name=str(explicit) if explicit else None,
        managed_slug=is_managed,
    ).casefold()

def _pkg_repo_key(pkg_item: dict) -> str:
    repo_slug = str(pkg_item.get("repo_slug") or "").strip()
    if repo_slug:
        return repo_slug.casefold()
    p_raw = str(pkg_item.get("path") or "")
    if "/" in p_raw:
        parts = p_raw.split("/")
        return "/".join(parts[:2]) if len(parts) >= 2 else parts[0]
    if p_raw.count("__") >= 2:
        parts = p_raw.split("__")
        return f"{parts[0]}__{parts[1]}"
    return ""

def route_inputs(pkg):
    """Exactly the deterministic Stage A document fields; no trust decision."""
    r = pkg["assessment"]
    logical_leaf_raw = _pkg_logical_leaf(pkg)
    path_leaf = logical_leaf_raw.replace("-", " ").replace("_", " ")
    purpose = r.get("declared_tags", {}).get("purpose", "")
    pp = r.get("purpose_profile", {})
    primary = pp.get("resolved_functional") or pp.get("primary_functional") or r.get("category") or ""
    non_plat = pp.get("non_platform_functional") or ""
    facets = " ".join(f["category"] for f in pp.get("functional_facets", []))
    sub_cats = " ".join(t["id"].replace("-", " ") for t in pp.get("sub_categories", []))
    platforms = " ".join(pp.get("platform_facets", []))
    caps = " ".join(r.get("evidence_capabilities", r.get("capability_tags", []))).replace("_", " ")
    ctx = r.get("context_profile", {})
    headings = " ".join(ctx.get("headings", []))
    doc_chunks = list(ctx.get("doc_chunks") or [])
    entity_prefix = "\n".join([logical_leaf_raw, str(r.get("name") or ""),
                                str(purpose or "")])
    summary_text = "\n".join([entity_prefix, *(ctx.get("headings") or []),
                              *(ctx.get("doc_chunks") or [])])
    if not doc_chunks:
        doc_chunks = [f"{path_leaf}. {purpose}. {headings}. {primary} {sub_cats} {platforms}".strip()]
    lead_desc = doc_chunks[0] if doc_chunks else purpose
    repo_ctx = _pkg_repo_key(pkg).replace("/", " ").replace("__", " ").replace("-", " ")
    field_pairs = [
        (f"{path_leaf} {purpose}", 3),
        (" ".join(doc_chunks[1:]), 1),
        (f"{lead_desc} {headings} {primary} {non_plat} {facets} {sub_cats} {platforms} {caps}", 2),
        (f"{repo_ctx} {path_leaf}".strip(), 1),
    ]
    return field_pairs, doc_chunks[:6], f"{path_leaf} {purpose} {lead_desc} {headings}".casefold(), entity_prefix, summary_text


def prepare_route_features(inputs):
    field_pairs, chunks, lead, _, summary = inputs
    tf = Counter()
    stem_tf = Counter()
    for text_part, weight in field_pairs:
        for tok in _tokenize(text_part):
            tf[tok] += weight
            st = _light_en_stem(tok)
            if st:
                stem_tf[st] += weight
    return (tf, stem_tf, sum(tf.values()), set(tf), set(stem_tf), lead, chunks, _tokens(summary))


def possible_entity_match(plan, tokens):
    """Necessary token evidence only. Never replaces multi-entity line validation."""
    if not plan.entities:
        if not plan.weak_expansions and not plan.has_cjk and not plan.cjk_terms:
            return True
        return bool(tokens & set(plan.concepts)) or plan.native_zh_strong(tokens)
    groups = [plan.equivalents(t) for t in plan.required_entities]
    groups.extend(set().union(*(plan.equivalents(t) for t in group))
                  for group in plan.optional_entity_groups)
    return all(g & tokens for g in groups)


def select_candidates(
    catalog: dict,
    task: str,
    keywords: tuple[str, ...] = (),
    limit: int = 5,
    *,
    enable_bilingual_bridge: bool = True,
    enable_neural_bge: bool = True,
    rerank_pool: int = 25,
    primary_anchors: tuple[str, ...] | list[str] | None = None,
    eligible_tiers: frozenset[str] | None = None,
) -> dict:
    """Rank candidates via Two-Stage Funnel (BM25+CC-CEDICT -> Top-M Multi-Chunk BGE MaxSim) + Anti-Shadowing."""
    if not task.strip() or limit < 1:
        raise ValueError("A nonempty task and positive limit are required")

    packages = catalog["packages"]
    legacy = catalog.get("schema_version", 1) < 3
    relations = catalog.get("relations", [])

    rel_map: dict[str, list[dict]] = defaultdict(list)
    for edge in relations:
        kind = edge.get("kind")
        if kind in {"document_refers_to_file", "explicit_skill_dependency", "nested_subskill_of"}:
            src, dst = edge.get("source"), edge.get("target")
            if src and dst:
                rel_map[src].append({"kind": kind, "target": dst, "status": edge.get("status")})

    doc_tokens_list: list[Counter[str]] = []
    doc_stem_tokens_list: list[Counter[str]] = []
    doc_lengths: list[int] = []
    literal_vocab_per_pkg: list[set[str]] = []
    literal_stems_per_pkg: list[set[str]] = []
    lead_text_per_pkg: list[str] = []
    chunks_per_pkg: list[list[str]] = []

    def _pkg_cache_id(pkg_item: dict) -> str:
        rid = str(pkg_item.get("root_id") or "")
        return f"{rid}::{pkg_item['path']}" if rid else str(pkg_item["path"])

    raw_query = " ".join([task, *keywords])
    translation = translate_zh_to_english_query(raw_query) if enable_bilingual_bridge else ("", [])
    plan = build_query_plan(task, keywords, translate=lambda _: translation)
    eligible = set()
    check_full_doc = set()
    full_no_match = set()
    index = catalog.get("_local_route_index")
    if index is not None and index.packages is not packages:
        index = None  # scoped/subset catalogs require their own original statistics
    features = index.features if index is not None else [
        prepare_route_features(route_inputs(pkg)) for pkg in packages
    ]
    for i, (pkg, row) in enumerate(zip(packages, features)):
        tf, stem_tf, dl, lit, stems, lead, chunks, summary = row
        doc_tokens_list.append(tf)
        doc_stem_tokens_list.append(stem_tf)
        doc_lengths.append(dl)
        literal_vocab_per_pkg.append(lit)
        literal_stems_per_pkg.append(stems)
        lead_text_per_pkg.append(lead)
        chunks_per_pkg.append(chunks)
        if index is None:
            summary_match = plan.accepts_assessment(_pkg_logical_leaf(pkg), pkg["assessment"])
        else:
            possible = possible_entity_match(plan, summary)
            # Cached tokens may narrow the work; the current assessment still
            # decides entity eligibility. No-entity/no-expansion is unconditional.
            summary_match = possible and (
                (not plan.entities and not plan.weak_expansions) or
                plan.accepts_assessment(_pkg_logical_leaf(pkg), pkg["assessment"])
            )
        if pkg.get("abs_path") and (not summary_match or len(plan.entities) > 1):
            full = index.full_tokens[i] if index is not None else None
            if full is None or possible_entity_match(plan, full):
                check_full_doc.add(i)
            else:
                full_no_match.add(i)
        if summary_match:
            eligible.add(i)

    n_docs = len(packages)
    avgdl = (sum(doc_lengths) / n_docs) if n_docs else 1.0
    if index is not None:
        df, stem_df = index.df, index.stem_df
    else:
        df = Counter()
        stem_df = Counter()
        for tf, stf in zip(doc_tokens_list, doc_stem_tokens_list):
            df.update(tf.keys())
            stem_df.update(stf.keys())

    _LIGHT_QUERY_VERBS = frozenset({
        "use", "using", "generate", "produce", "edit", "create", "make", "build", "conduct",
        "perform", "employ", "proceed", "progress", "format", "file", "files",
        "write", "test", "tests", "testing", "add", "fix", "help", "run", "how", "with", "for", "read", "check",
    })
    raw_literal_tokens = _tokenize(raw_query)
    non_stop_literal = [t for t in raw_literal_tokens if t not in _EN_STOPWORDS]
    literal_q_tokens = non_stop_literal if non_stop_literal else raw_literal_tokens
    ascii_q_tokens = [
        t for t in re.findall(r"[a-z0-9]+", raw_query.casefold())
        if t not in _EN_STOPWORDS and t not in _LIGHT_QUERY_VERBS and len(t) >= 2
    ]

    en_query_for_bge = raw_query
    cedict_pairs: list[tuple[str, list[str]]] = []
    content_zh_pairs: list[tuple[str, list[str]]] = []
    zh_tech_hits: list[tuple[str, tuple[str, ...]]] = []
    bridge_tokens: list[str] = []
    alias_tokens: list[str] = []
    if enable_bilingual_bridge:
        zh_tech_hits = extract_zh_tech_expansions(raw_query)
        matched_tech_zh = {zh for zh, _ in zh_tech_hits}
        for zh_phrase, terms in zh_tech_hits:
            bridge_tokens.extend(t.casefold() for t in terms)
            for t in terms:
                if "-" in t:
                    bridge_tokens.extend(part for part in t.casefold().split("-") if len(part) >= 2)

        translated, cedict_pairs = translation
        if cedict_pairs:
            filtered_pairs = [
                (zh, gl)
                for zh, gl in cedict_pairs
                if zh not in _ZH_PARTICLES
                and zh not in ZH_LIGHT_STOPWORDS
                and not any(zh in mp and len(zh) < len(mp) for mp in matched_tech_zh)
            ]
            content_zh_pairs = filtered_pairs
            bge_parts: list[str] = list(ascii_q_tokens)
            for _, terms in zh_tech_hits:
                bge_parts.extend(terms[:2])
            for _, glosses in content_zh_pairs:
                for g in glosses[:6]:
                    g_toks = [w for w in re.findall(r"[a-z0-9]+", g.casefold()) if w not in _EN_STOPWORDS]
                    bridge_tokens.extend(g_toks)
                if glosses:
                    bge_parts.append(glosses[0])
            en_query_for_bge = " ".join(dict.fromkeys(bge_parts)) if bge_parts else translated
        elif zh_tech_hits:
            bge_parts = list(ascii_q_tokens) + [t for _, terms in zh_tech_hits for t in terms[:2]]
            en_query_for_bge = " ".join(dict.fromkeys(bge_parts)) or raw_query

    for tok in [*ascii_q_tokens, *bridge_tokens]:
        for al in DOMAIN_ALIASES.get(tok, ()):
            if al not in literal_q_tokens and al not in bridge_tokens and al not in alias_tokens:
                alias_tokens.append(al)

    q_weights: Counter[str] = Counter()
    for tok in literal_q_tokens:
        q_weights[tok] += plan.weight(tok)
    for tok in bridge_tokens:
        if tok not in q_weights:
            q_weights[tok] += 0.55 if tok in plan.concepts else 0.25
    for tok in (*alias_tokens, *plan.aliases):
        if tok not in q_weights:
            q_weights[tok] += plan.weight(tok)

    # A standalone calendar year can refine a topic match, not establish one.
    calendar_years = {t for t in q_weights if re.fullmatch(r"(?:19|20)[0-9]{2}", t)}
    bare_year_query = bool(calendar_years) and set(raw_literal_tokens) <= calendar_years
    k1 = 1.5
    b = 0.75
    def _bm25(tf, stem_tf, dl):
        if not dl:
            return 0.0
        score = 0.0
        topic_hit = not calendar_years
        for tok, qw in q_weights.items():
            f = tf.get(tok, 0)
            if f > 0:
                topic_hit = topic_hit or tok not in calendar_years
                n_df = df.get(tok, 0)
                idf = math.log(1.0 + (n_docs - n_df + 0.5) / (n_df + 0.5))
                denom = f + k1 * (1.0 - b + b * (dl / (avgdl or 1.0)))
                score += qw * idf * (f * (k1 + 1.0)) / denom
            else:
                st = _light_en_stem(tok)
                sf = stem_tf.get(st, 0)
                if st != tok and sf > 0:
                    topic_hit = topic_hit or tok not in calendar_years
                    eff_f = 0.65 * sf
                    n_df = stem_df.get(st, 0)
                    idf = math.log(1.0 + (n_docs - n_df + 0.5) / (n_df + 0.5))
                    denom = eff_f + k1 * (1.0 - b + b * (dl / (avgdl or 1.0)))
                    score += qw * idf * (eff_f * (k1 + 1.0)) / denom
        return score if topic_hit else 0.0

    if index is None:
        bm25_scores = [_bm25(tf, stems, dl) for tf, stems, dl in
                       zip(doc_tokens_list, doc_stem_tokens_list, doc_lengths)]
    else:
        bm25_scores = [0.0] * n_docs
        hits = index.bm25_hits(q_weights)
        for i in hits:
            bm25_scores[i] = _bm25(doc_tokens_list[i], doc_stem_tokens_list[i], doc_lengths[i])

    bm25_pos_indices = [i for i, s in enumerate(bm25_scores) if i in eligible and s > 0]
    bm25_sorted = sorted(bm25_pos_indices, key=lambda i: (-bm25_scores[i], packages[i]["path"]))
    bm25_ranks = {idx: rank for rank, idx in enumerate(bm25_sorted, start=1)}

    # Stage B: Two-Stage Cascaded Multi-Chunk Dense MaxSim Reranking on ONLY Top-M funnel candidates!
    dense_scores: dict[int, float] = {}
    bge_candidates_encoded = 0
    enc = get_bge_encoder() if enable_neural_bge and not bare_year_query else None
    is_native_multi = bool(enc and getattr(enc, "is_native_multilingual", False))
    dense_query_text = raw_query if is_native_multi else en_query_for_bge
    q_v = None
    if enc is not None and n_docs > 0 and dense_query_text.strip():
        backend_tag = getattr(enc, "backend_name", "bge")
        if n_docs <= max(35, rerank_pool):
            pool_indices = list(range(n_docs))
        else:
            pool_indices = bm25_sorted[:rerank_pool]

        if pool_indices:
            chunk_cache: dict[str, object] = catalog.setdefault("_bge_chunk_cache", {})
            to_encode_idx: list[int] = []
            flat_texts: list[str] = []
            flat_slices: list[tuple[int, int, int]] = []
            for idx in pool_indices:
                c_key = f"{backend_tag}::{_pkg_cache_id(packages[idx])}"
                if c_key not in chunk_cache:
                    s = len(flat_texts)
                    c_list = chunks_per_pkg[idx]
                    flat_texts.extend(c_list)
                    flat_slices.append((idx, s, len(flat_texts)))
                    to_encode_idx.append(idx)

            if flat_texts:
                all_vecs = enc.encode_texts(flat_texts, is_query=False, max_length=160)
                for idx, s, e in flat_slices:
                    chunk_cache[f"{backend_tag}::{_pkg_cache_id(packages[idx])}"] = all_vecs[s:e]
                bge_candidates_encoded = len(to_encode_idx)

            q_vec = enc.encode_texts([dense_query_text], is_query=True, max_length=128)[0]
            q_v = q_vec
            for idx in pool_indices:
                c_vecs = chunk_cache[f"{backend_tag}::{_pkg_cache_id(packages[idx])}"]
                sims = sorted((float(x) for x in (c_vecs @ q_vec)), reverse=True)
                max_sim = sims[0]
                sec_sim = sims[1] if len(sims) > 1 else max_sim
                dense_scores[idx] = 0.78 * max_sim + 0.22 * sec_sim

    dense_ranks: dict[int, int] = {}
    if dense_scores:
        dense_pos = [idx for idx, s in dense_scores.items() if s >= 0.56]
        dense_ranks = {
            idx: rank
            for rank, idx in enumerate(sorted(dense_pos, key=lambda i: (-dense_scores[i], packages[i]["path"])), start=1)
        }

    rrf_k = 60.0
    literal_q_set = set(literal_q_tokens)
    content_en_tokens = [
        t for t in literal_q_tokens
        if t not in _EN_STOPWORDS
        and not re.search(r"[\u3400-\u9fff]", t)
        and any(ch.isalpha() for ch in t)
        and len(t) >= 2
    ]
    has_zh_chars = bool(re.search(r"[\u3400-\u9fff]", raw_query))
    raw_salient_en = {
        t for t in ascii_q_tokens
        if t not in _GENERIC_META_TOKENS and any(ch.isalpha() for ch in t) and len(t) >= 3
    }
    concrete_salient_en = {t for t in raw_salient_en if t not in _GENERIC_CONTAINER_NOUNS}
    salient_en_terms = concrete_salient_en if concrete_salient_en else raw_salient_en
    primary_entity_anchors = {
        t for t in salient_en_terms
        if t not in _GENERIC_TECH_FACETS and t not in _AMBIGUOUS_ACTION_VERBS
    }
    enforce_abstention_gate = bool(
        (enable_neural_bge and dense_scores and (len(content_en_tokens) >= 4 or len(content_zh_pairs) >= 3 or bool(primary_entity_anchors)))
        or (not dense_scores and (bool(salient_en_terms) or bool(primary_anchors) or bool(content_zh_pairs) or has_zh_chars))
        or (n_docs <= 15 and (primary_anchors or len(content_zh_pairs) >= 3 or has_zh_chars or bool(salient_en_terms)))
    )
    leaf_vocab_all: set[str] = set()
    for p in packages:
        lf = _pkg_logical_leaf(p)
        leaf_vocab_all.add(lf)
        leaf_vocab_all.update(pt for pt in re.split(r"[-_]+", lf) if len(pt) >= 2)

    def _tok_idf(tok: str) -> float:
        n_df = df.get(tok, 0)
        return math.log(1.0 + (n_docs - n_df + 0.5) / (n_df + 0.5)) if n_df > 0 else 0.0

    raw_anchor_list = [str(a).casefold() for a in (primary_anchors or ()) if str(a).strip()]
    anchor_list = sorted(
        raw_anchor_list,
        key=lambda a: (
            a in _GENERIC_TECH_FACETS or a in _AMBIGUOUS_ACTION_VERBS or a in _GENERIC_CONTAINER_NOUNS or a in _GENERIC_META_TOKENS,
            a not in leaf_vocab_all,
            -_tok_idf(a),
        ),
    )
    lead_anchor = anchor_list[0] if anchor_list else ""
    lead_anchor_valid = bool(
        lead_anchor
        and len(lead_anchor) >= 4
        and lead_anchor not in _EN_STOPWORDS
        and lead_anchor not in _GENERIC_META_TOKENS
        and any(ch.isalpha() for ch in lead_anchor)
    )
    lead_anchor_parts = [p for p in re.split(r"[-_]+", lead_anchor) if len(p) >= 2] if lead_anchor_valid else []
    lead_anchor_aliases = set(DOMAIN_ALIASES.get(lead_anchor, ())) if lead_anchor_valid else set()
    bridged_labels = [f"{zh}->[{','.join(en[:3])}]" for zh, en in cedict_pairs]
    candidates: list[dict] = []

    oov_salient_terms = {
        t for t in salient_en_terms
        if df.get(t, 0) == 0 and stem_df.get(_light_en_stem(t), 0) == 0
    }
    non_verb_salient = {t for t in salient_en_terms if t not in _AMBIGUOUS_ACTION_VERBS and _light_en_stem(t) not in _AMBIGUOUS_ACTION_VERBS}

    def _matches_lead_anchor(lit_vocab: set[str]) -> bool:
        if not lead_anchor_valid:
            return True
        if lead_anchor in lit_vocab:
            return True
        if lead_anchor_parts and all(p in lit_vocab for p in lead_anchor_parts):
            return True
        for al in lead_anchor_aliases:
            al_parts = [p for p in re.split(r"[-_]+", al) if len(p) >= 2]
            if al in lit_vocab or (al_parts and all(p in lit_vocab for p in al_parts)):
                return True
        return False

    ranked_indices = set(bm25_ranks) | set(dense_ranks)
    candidate_indices = sorted(((eligible & ranked_indices) | check_full_doc) - full_no_match)
    # Validate full documents before the Stage C top-K cutoff. Flattened
    # summaries cannot establish line distances or rule out a tail match.
    raw_docs = {}
    for i in candidate_indices:
        pkg = packages[i]
        lit_set = literal_vocab_per_pkg[i]
        lit_stems = literal_stems_per_pkg[i]
        if i in check_full_doc:
            raw_md = read_skill_text(pkg)
            if not plan.accepts_assessment(_pkg_logical_leaf(pkg), pkg["assessment"], raw_md):
                continue
            if i not in ranked_indices:
                if not raw_md or not plan.entities:
                    continue
                # Tail hits enter after the summary ranks used by Stage B.
                words = _tokenize(raw_md)
                bm25_scores[i] = _bm25(Counter(words), Counter(map(_light_en_stem, words)), len(words))
                bm25_ranks[i] = len(bm25_ranks) + 1
            raw_docs[i] = raw_md
        # A validated entity group already provides exact lexical evidence.
        if (has_zh_chars or enforce_abstention_gate) and not plan.entities:
            d_cos = dense_scores.get(i, 0.0)
            if has_zh_chars or content_zh_pairs or zh_tech_hits:
                zh_concept_hits = 0
                max_zh_hit_idf = 0.0
                has_zh_tech_match = False
                for _, terms in zh_tech_hits:
                    t_toks = {
                        part
                        for t in terms
                        for part in re.findall(r"[a-z0-9]+", t.casefold())
                        if part not in _EN_STOPWORDS and part not in _GENERIC_META_TOKENS
                    }
                    matched_t = t_toks & lit_set
                    if matched_t:
                        has_zh_tech_match = True
                        zh_concept_hits += 1
                        for mw in matched_t:
                            max_zh_hit_idf = max(max_zh_hit_idf, _tok_idf(mw))
                spec_en_and_alias = (
                    {t for t in content_en_tokens if t not in _GENERIC_META_TOKENS}
                    | {al for t in content_en_tokens for al in DOMAIN_ALIASES.get(t, ())}
                ) & lit_set
                if spec_en_and_alias:
                    zh_concept_hits += len(spec_en_and_alias)
                    for mw in spec_en_and_alias:
                        max_zh_hit_idf = max(max_zh_hit_idf, _tok_idf(mw))
                native_zh_strong = plan.native_zh_strong(lit_set)
                for zh, glosses in content_zh_pairs:
                    g_toks = {
                        w
                        for g in glosses[:6]
                        for w in re.findall(r"[a-z0-9]+", g.casefold())
                        if w not in _EN_STOPWORDS
                        and w not in _GENERIC_META_TOKENS
                        and w not in _ZH_BRIDGE_GENERIC_EN
                        and any(ch.isalpha() for ch in w)
                    }
                    matched_en = g_toks & lit_set
                    zh_bgs = _cjk_bigrams(zh) if len(zh) >= 3 else []
                    zh_literal_hit = (zh in lit_set) or bool(zh_bgs and set(zh_bgs) <= lit_set)
                    if matched_en or zh_literal_hit:
                        zh_concept_hits += 1
                        for mw in matched_en:
                            max_zh_hit_idf = max(max_zh_hit_idf, _tok_idf(mw))
                        if zh_literal_hit:
                            max_zh_hit_idf = max(max_zh_hit_idf, _tok_idf(zh))
                if has_zh_chars and not (native_zh_strong or spec_en_and_alias or has_zh_tech_match
                                         or zh_concept_hits >= 2):
                    continue
                if not native_zh_strong and (
                    (d_cos < 0.63 and zh_concept_hits == 0)
                    or (
                        len(content_zh_pairs) >= 5
                        and zh_concept_hits <= 1
                        and max_zh_hit_idf < 2.9
                        and d_cos < 0.64
                    )
                    or (
                        n_docs <= 15
                        and not spec_en_and_alias
                        and not has_zh_tech_match
                        and (zh_concept_hits <= 1 or d_cos < 0.62)
                        and d_cos < (0.78 if is_native_multi else 0.66)
                    )
                ):
                    continue
            else:
                sal_hits = {t for t in salient_en_terms if (t in lit_set) or (_light_en_stem(t) in lit_stems)}
                entity_hits = {
                    t for t in primary_entity_anchors
                    if (t in lit_set)
                    or (_light_en_stem(t) in lit_stems)
                    or any(al in lit_set for al in DOMAIN_ALIASES.get(t, ()))
                }
                leaf_i = _pkg_logical_leaf(pkg)
                name_i = str(pkg["assessment"].get("name") or leaf_i).casefold()
                exact_id_toks = {leaf_i, name_i} | set(re.split(r"[-_]+", leaf_i)) | set(re.split(r"[-_]+", name_i))
                strong_entity_pass = bool((primary_entity_anchors | set(plan.aliases)) & exact_id_toks) or any(
                    _tok_idf(eh) >= 1.2 for eh in entity_hits if len(eh) >= 4
                ) and not (len(oov_salient_terms) / max(1, len(salient_en_terms)) >= 0.5 and not (oov_salient_terms & lit_set))

                if not strong_entity_pass:
                    if primary_entity_anchors and not entity_hits and not dense_scores:
                        continue
                    # Guard 1: Isolated ambiguous action verb guard (object noun has 0 overlap)
                    if non_verb_salient and sal_hits and all(
                        t in _AMBIGUOUS_ACTION_VERBS or _light_en_stem(t) in _AMBIGUOUS_ACTION_VERBS
                        for t in sal_hits
                    ) and not (entity_hits & non_verb_salient):
                        continue
                    # Guard 2: High-OOV ratio veto when candidate has <= 1 distinct salient hit (prevents cross-domain polysemy accidents without breaking tail-section rescue)
                    if (not dense_scores or d_cos < 0.65) and len(salient_en_terms) >= 2 and len(sal_hits) <= 1:
                        if (len(oov_salient_terms) / len(salient_en_terms)) >= 0.5 and not (oov_salient_terms & lit_set):
                            continue
                if primary_entity_anchors and not entity_hits:
                    continue
                if not primary_entity_anchors:
                    q_lit_and_stems = set(literal_q_tokens) | {_light_en_stem(t) for t in literal_q_tokens}
                    doc_lit_and_stems = lit_set | lit_stems
                    poly_conflict = False
                    for trigger_tok, (domain_a, domain_b) in _POLYSEMOUS_DOMAIN_GUARDS.items():
                        if trigger_tok in q_lit_and_stems:
                            qa = bool(q_lit_and_stems & domain_a)
                            qb = bool(q_lit_and_stems & domain_b)
                            da = len(doc_lit_and_stems & domain_a)
                            db = len(doc_lit_and_stems & domain_b)
                            if (qa and not qb and db > 0 and da == 0) or (qb and not qa and da > 0 and db == 0):
                                poly_conflict = True
                                break
                    if poly_conflict:
                        continue
                if not strong_entity_pass and n_docs <= 15 and lead_anchor_valid and not _matches_lead_anchor(lit_set) and d_cos < 0.68:
                    continue
                spec_en_hits = {t for t in (set(content_en_tokens) & lit_set) if t not in _GENERIC_META_TOKENS}
                if dense_scores and d_cos < 0.56 and len(spec_en_hits) <= 1 and not strong_entity_pass and not (len(primary_entity_anchors) > 0 and entity_hits and len(sal_hits) >= len(salient_en_terms)):
                    continue
                if dense_scores and n_docs <= 15 and len(content_en_tokens) >= 5 and len(spec_en_hits) <= 2 and d_cos < 0.65 and not strong_entity_pass:
                    continue
                if not dense_scores:
                    if salient_en_terms and not sal_hits and not strong_entity_pass:
                        continue
                    if not strong_entity_pass and not primary_entity_anchors and len(salient_en_terms) >= 2:
                        phrase_ok = bool(" ".join(raw_literal_tokens) in lead_text_per_pkg[i]) or len(sal_hits) >= 2
                        if not phrase_ok:
                            continue
                    if n_docs >= 20 and bm25_scores[i] < 1.65 and not strong_entity_pass:
                        continue
                    # Guard 3: Multi-term single-hit coverage guard (bypassed ONLY by strong_entity_pass or multi-hit)
                    if len(salient_en_terms) >= 3 and len(sal_hits) < 2 and not strong_entity_pass:
                        if not (lead_anchor_valid and lead_anchor not in _AMBIGUOUS_ACTION_VERBS and _matches_lead_anchor(lit_set) and not oov_salient_terms):
                            continue

        b_rank = bm25_ranks.get(i)
        d_rank = dense_ranks.get(i)
        if dense_scores:
            # Weight multi-chunk semantic reranking slightly higher when Chinese translation or dense match is active
            d_weight = 1.25 if cedict_pairs else 1.15
            b_weight = 1.05
            score = (b_weight / (rrf_k + b_rank) if b_rank is not None else 0.0) + (
                d_weight / (rrf_k + d_rank) if d_rank is not None else 0.0
            )
            score += 0.002 * max(0.0, dense_scores.get(i, 0.0))
        else:
            score = bm25_scores[i]

        r = pkg["assessment"]
        reasons = list(r["review_reasons"])
        if legacy and r.get("external_refs"):
            reasons.append("refresh_external_reference_evidence")
        qg = r.get("quality_grade") or grade_intrinsic_quality(r)
        q_tier = qg["tier"]
        q_weight = float(qg["retrieval_weight"])
        leaf_raw = _pkg_logical_leaf(pkg)
        leaf_parts = [p for p in re.split(r"[-_]+", leaf_raw) if len(p) >= 2 and p not in _GENERIC_META_TOKENS]
        specific_q = {t for t in (*literal_q_tokens, *bridge_tokens) if t not in _EN_STOPWORDS and t not in _GENERIC_META_TOKENS}
        leaf_bonus = 1.0
        if leaf_raw not in _GENERIC_LEAF_NO_BONUS:
            if leaf_raw in specific_q:
                leaf_bonus = 1.22
            elif leaf_parts and not all(lp in _GENERIC_LEAF_NO_BONUS for lp in leaf_parts) and all(
                lp in (specific_q | set(alias_tokens)) for lp in leaf_parts
            ):
                leaf_bonus = 1.15
        relevance_score = float(score) * leaf_bonus
        final_score = relevance_score * q_weight if (not reasons and q_tier != "D") else relevance_score
        candidates.append({
            "_pkg_idx": i,
            "path": pkg["path"],
            "root_id": pkg.get("root_id"),
            "logical_name": leaf_raw,
            "repo_slug": _pkg_repo_key(pkg),
            "score": round(final_score, 5),
            "relevance_score": round(relevance_score, 5),
            "quality_tier": q_tier,
            "substance_score": qg["substance_score"],
            "quality_weight": q_weight,
            **quality_details(r),
            "bm25_score": round(float(bm25_scores[i]), 5),
            "dense_cosine": round(float(dense_scores[i]), 4) if i in dense_scores else None,
            "matched_terms": sorted(literal_q_set & lit_set),
            "cedict_expansions": bridged_labels,
            "purpose": r.get("declared_tags", {}).get("purpose"),
            "purpose_profile": r.get("purpose_profile"),
            "identity": r["identity"],
            "review_reasons": reasons,
            "adoption": r["decisions"]["adoption"],
            "duplicate_cluster_id": r.get("duplicate_cluster_id") or pkg["path"],
            "related_packages": rel_map.get(pkg["path"], []),
            "collapsed_duplicates": [],
        })

    # P1-2 Stage C: Top-K Full-Document Section Max-Pooling + Literal Anchor Boost + Sibling Diff Rerank
    lit_anchors = extract_literal_anchors(raw_query)
    q_terms_for_sec = {t for t in (*ascii_q_tokens, *bridge_tokens) if t not in _EN_STOPWORDS and len(t) >= 2}
    if candidates:
        candidates.sort(key=lambda item: (-item["score"], item["quality_tier"], item["path"]))
        top_k_cands = [c for c in candidates if not c["review_reasons"] and c["quality_tier"] != "D"][:12]
        sec_cache: dict[str, list] = catalog.setdefault("_p1_sections_cache", {})

        for c in top_k_cands:
            pidx = c["_pkg_idx"]
            pkg = packages[pidx]
            pkg_cache_id = _pkg_cache_id(pkg)
            secs = sec_cache.get(pkg_cache_id)
            if secs is None:
                raw_md = raw_docs.get(pidx)
                if raw_md is None:
                    raw_md = read_skill_text(pkg)
                if raw_md:
                    secs = parse_markdown_sections(raw_md)
                else:
                    # Fallback for in-memory/mock catalogs without abs_path on disk
                    ctx_chunks = list((pkg["assessment"].get("context_profile") or {}).get("doc_chunks") or [])
                    secs = parse_markdown_sections("\n\n".join(f"## Section {k+1}\n{ch}" for k, ch in enumerate(ctx_chunks)))
                sec_cache[pkg_cache_id] = secs

            if not secs:
                continue

            # Score all sections (including post-chunk-6 tail) by literal anchors + query terms
            scored_secs = sorted(
                ((score_section(s, q_terms_for_sec, lit_anchors), s) for s in secs),
                key=lambda x: (-x[0], x[1].idx),
            )
            top_secs = [s for _, s in scored_secs[:6]]

            # Literal anchor coverage boost across full document sections
            full_sec_text = "\n".join(f"{s.heading_path}\n{s.body}" for s in secs).casefold()
            lit_hits = sum(1 for a in lit_anchors if a in full_sec_text) if lit_anchors else 0
            if lit_anchors and lit_hits > 0:
                lit_ratio = lit_hits / len(lit_anchors)
                c["score"] = round(c["score"] * (1.0 + 0.14 * lit_ratio), 5)

            # Section-level BGE MaxSim over top 6 query-relevant sections (breaks doc_chunks[:6] blind spot)
            if enc is not None and dense_query_text.strip() and top_secs and len(secs) > 6:
                sec_vec_cache: dict[str, object] = catalog.setdefault("_p1_sec_vec_cache", {})
                backend_tag = getattr(enc, "backend_name", "bge")
                uncached_secs = [s for s in top_secs if f"{backend_tag}::{pkg_cache_id}::{s.idx}" not in sec_vec_cache]
                if uncached_secs:
                    new_vecs = enc.encode_texts(
                        [f"{s.heading_path}\n{s.body[:600]}" for s in uncached_secs],
                        is_query=False,
                        max_length=160,
                    )
                    for s, vec in zip(uncached_secs, new_vecs):
                        sec_vec_cache[f"{backend_tag}::{pkg_cache_id}::{s.idx}"] = vec
                s_sims = sorted(
                    (float(sec_vec_cache[f"{backend_tag}::{pkg_cache_id}::{s.idx}"] @ q_v) for s in top_secs),
                    reverse=True,
                )
                sec_max_sim = 0.78 * s_sims[0] + 0.22 * (s_sims[1] if len(s_sims) > 1 else s_sims[0])
                orig_sim = float(dense_scores.get(pidx, 0.0))
                if sec_max_sim > orig_sim + 0.02:
                    gain = min(0.18, (sec_max_sim - orig_sim) * 0.9)
                    c["score"] = round(c["score"] * (1.0 + gain), 5)

        # Sibling Diff Rerank (remove shared repo/ecosystem common factors using logical repo_slug)
        eco_groups: dict[str, list[dict]] = defaultdict(list)
        for c in top_k_cands:
            rkey = c.get("repo_slug") or ""
            p = c["path"]
            if rkey:
                eco_groups[rkey].append(c)
            elif "/" in p:
                eco_groups[p.rsplit("/", 1)[0]].append(c)
            elif "__" in p:
                eco_groups[p.rsplit("__", 1)[0]].append(c)
        # Fallback to top-level repo root if parent dir has < 2 siblings
        for c in top_k_cands:
            if c.get("repo_slug"):
                continue
            p = c["path"]
            if "/" in p:
                parent = p.rsplit("/", 1)[0]
                root_key = p.split("/", 1)[0]
                if len(eco_groups[parent]) < 2 and root_key != parent:
                    eco_groups[root_key].append(c)
            elif "__" in p:
                parent = p.rsplit("__", 1)[0]
                root_key = p.split("__", 1)[0]
                if len(eco_groups[parent]) < 2 and root_key != parent:
                    eco_groups[root_key].append(c)

        for eco_key, siblings in eco_groups.items():
            if len(siblings) < 2:
                continue
            repo_tokens = set(_tokenize(eco_key))
            tok_df: Counter[str] = Counter()
            for sib in siblings:
                leaf = sib.get("logical_name") or _pkg_logical_leaf(packages[sib["_pkg_idx"]])
                purpose_txt = sib.get("purpose") or ""
                tok_df.update(set(_tokenize(f"{leaf} {purpose_txt}")))
            thresh = max(2, int(len(siblings) * 0.6))
            common_factors = repo_tokens | {t for t, cnt in tok_df.items() if cnt >= thresh}
            diff_terms = (q_terms_for_sec - common_factors - _EN_STOPWORDS - _GENERIC_META_TOKENS) | lit_anchors
            if not diff_terms:
                continue

            any_diff_hit = False
            no_diff_sibs: list[dict] = []
            for sib in siblings:
                pidx = sib["_pkg_idx"]
                leaf = sib.get("logical_name") or _pkg_logical_leaf(packages[pidx])
                headings_txt = " ".join((packages[pidx]["assessment"].get("context_profile") or {}).get("headings", []))
                unique_leaf = set(_tokenize(leaf)) - common_factors
                unique_heads = set(_tokenize(headings_txt)) - common_factors
                leaf_hits = len(unique_leaf & diff_terms)
                head_hits = len(unique_heads & diff_terms)
                if leaf_hits > 0:
                    any_diff_hit = True
                    mult = min(1.24, 1.0 + 0.14 * leaf_hits + 0.04 * head_hits)
                    sib["score"] = round(sib["score"] * mult, 5)
                elif head_hits > 0:
                    any_diff_hit = True
                    mult = min(1.10, 1.0 + 0.04 * head_hits)
                    sib["score"] = round(sib["score"] * mult, 5)
                else:
                    no_diff_sibs.append(sib)
                if (set(_tokenize(leaf)) & _UMBRELLA_LEAF_TERMS) and not (set(_tokenize(leaf)) & diff_terms):
                    sib["score"] = round(sib["score"] * 0.92, 5)

            if any_diff_hit:
                for sib in no_diff_sibs:
                    sib["score"] = round(sib["score"] * 0.90, 5)

        # P1-v2: Top-K Unmentioned Specialization Penalty (cross-repo & intra-repo)
        q_and_bridge = q_terms_for_sec | lit_anchors | set(alias_tokens)
        if q_and_bridge and len(top_k_cands) >= 2:
            leaf_covs: list[tuple[dict, float, set[str]]] = []
            for c in top_k_cands:
                leaf = c.get("logical_name") or _pkg_logical_leaf(packages[c["_pkg_idx"]])
                leaf_terms = set(_tokenize(leaf)) - _EN_STOPWORDS - _GENERIC_META_TOKENS - _GENERIC_LEAF_NO_BONUS
                cov = (len(leaf_terms & q_and_bridge) / len(leaf_terms)) if leaf_terms else 0.0
                unmentioned = leaf_terms - q_and_bridge
                leaf_covs.append((c, cov, unmentioned))
            penalties: dict[str, float] = {}
            for c, cov, unmentioned in leaf_covs:
                if not unmentioned:
                    continue
                if any(
                    other is not c
                    and other_cov >= cov + 0.35
                    and other["score"] >= c["score"] * 0.85
                    for other, other_cov, _ in leaf_covs
                ):
                    penalties[f"{c.get('root_id') or ''}::{c['path']}"] = 0.88
            for c in top_k_cands:
                ck = f"{c.get('root_id') or ''}::{c['path']}"
                if ck in penalties:
                    c["score"] = round(c["score"] * penalties[ck], 5)

        for c in candidates:
            c.pop("_pkg_idx", None)

    candidates.sort(key=lambda item: (-item["score"], item["quality_tier"], item["path"]))

    shortlist: list[dict] = []
    cluster_rep: dict[str, dict] = {}
    doc_sha_rep: dict[str, dict] = {}
    repo_shortlist_counts: Counter[str] = Counter()
    max_per_repo = 1 if not primary_entity_anchors else 2

    def _repo_bucket(cand_item: dict) -> str:
        rslug = str(cand_item.get("repo_slug") or "").strip()
        if rslug:
            return rslug
        pkg_path = str(cand_item.get("path") or "")
        if "/" in pkg_path:
            parts = pkg_path.split("/")
            return "/".join(parts[:2]) if len(parts) >= 2 else parts[0]
        if pkg_path.count("__") >= 2:
            parts = pkg_path.split("__")
            return f"{parts[0]}__{parts[1]}"
        return ""

    for cand in candidates:
        if cand["review_reasons"] or cand["quality_tier"] == "D":
            continue
        # An ineligible entry must not consume a duplicate, repo, or shortlist slot.
        if eligible_tiers is not None and cand["quality_tier"] not in eligible_tiers:
            continue
        doc_sha = str(cand.get("document_sha256") or "").strip()
        if doc_sha and doc_sha in doc_sha_rep:
            doc_sha_rep[doc_sha]["collapsed_duplicates"].append(cand["path"])
            continue
        cid = cand["duplicate_cluster_id"]
        norm_name = str(cand.get("logical_name") or cand.get("name") or "").strip().lower()
        cluster_key = f"{cid}::{norm_name}" if norm_name else cid
        if cluster_key in cluster_rep:
            cluster_rep[cluster_key]["collapsed_duplicates"].append(cand["path"])
            continue
        rbucket = _repo_bucket(cand)
        if rbucket and repo_shortlist_counts[rbucket] >= max_per_repo:
            continue
        if len(shortlist) < limit:
            cluster_rep[cluster_key] = cand
            if doc_sha:
                doc_sha_rep[doc_sha] = cand
            shortlist.append(cand)
            if rbucket:
                repo_shortlist_counts[rbucket] += 1

    review_list = [c for c in candidates if c["review_reasons"] or c["quality_tier"] == "D"][:limit]

    abstained = bool(not shortlist and not review_list)
    return {
        "task": task,
        "keywords": list(keywords),
        "assessed": len(packages),
        "abstained": abstained,
        "abstention_reason": "no_grounded_candidate_above_relevance_floor" if abstained else None,
        "funnel_stats": {
            "bm25_candidates": len(bm25_ranks),
            "bge_rerank_pool": len(dense_scores),
            "bge_newly_encoded": bge_candidates_encoded,
        },
        "shortlist": shortlist,
        "review": review_list,
        "errors": catalog["errors"],
        "skipped_directory_links": catalog["skipped_directory_links"],
    }
