"""Shared query evidence and entity coverage rules."""
from __future__ import annotations

import re
from pathlib import Path
from dataclasses import dataclass, replace

from .bilingual_dict import (
    DOMAIN_ALIASES, ZH_LIGHT_STOPWORDS, extract_zh_tech_expansions, translate_zh_to_english_query,
)

_EN_STOP = frozenset({
    "a", "an", "the", "and", "or", "in", "on", "at", "to", "for", "of", "with", "by", "from", "into",
    "is", "are", "was", "were", "be", "been", "being", "how", "what", "when", "where", "who", "which",
    "my", "your", "our", "this", "that", "use", "using", "used", "build", "make", "create", "help",
    "need", "want", "please", "skill", "skills", "agent", "agents", "generate", "produce", "edit",
    "compile", "employ", "proceed", "progress", "perform", "execute", "conduct", "implement", "format",
    "read", "write", "compute", "calculate", "manipulate", "convert", "parse", "fetch", "load", "save",
    "open", "close", "list", "show", "get", "set", "find", "update", "delete", "remove", "add",
    "install", "configure", "deploy", "handle", "process", "extract", "plan", "integrate", "examine",
    "inspect", "detailed", "weekend", "days", "day", "step", "steps",
    "file", "files", "document", "documents", "tool", "tools", "data", "analysis", "analyze", "report",
    "best", "practices", "workflow", "workflows", "guide", "method", "approach", "task", "tasks",
    "result", "effect", "component", "components", "optimization", "optimize",
})

_GENERIC_TECH_TERMS = frozenset({
    "deployment", "deploy", "deployed", "storage", "automation", "testing", "functions", "function",
    "policies", "policy", "creation", "programmatic", "chart", "charts", "debugging", "debug",
    "integration", "integrate", "webhook", "webhooks", "server", "servers", "client", "clients",
    "performance", "pipeline", "pipelines", "app", "apps", "web", "cloud", "api", "sdk", "cli",
    "code", "script", "scripts", "compute", "workloads", "workload", "image", "images", "video",
    "audio", "text", "model", "models", "database", "db", "query", "search", "build", "run",
    "check", "test", "tests", "browser", "dev", "ops", "infra", "config", "setup", "guide", "end-to-end", "end",
    "auth", "authentication", "authorization", "login", "oauth", "jwt", "token", "security",
    "row", "level", "billing", "payment", "payments", "metric", "metrics", "analytics",
    "cluster", "clusters", "clustering", "cell", "cells", "analysis", "async", "backend", "frontend", "fullstack",
})


def _has_alpha_and_not_pure_number(tok: str) -> bool:
    return bool(tok) and len(tok) >= 2 and any(ch.isalpha() for ch in tok) and not re.fullmatch(r"\d+(?:\.\d+)*", tok)


_CONCEPTS = _GENERIC_TECH_TERMS | frozenset("""
single single-cell automated cleaner router mobile rna seq scrna rna-seq scrna-seq yaml ci cd
builds troubleshoot review formats verify rapidly easy practice view services namespace
runtime buckets bucket logs log spaces space quickly easily efficiently automatically safely
configuration options option flags flag expand tail or and build deploy manage running local remote
directly correctly securely simply easily locally remotely efficiently inspection inspect
many common standard example examples simple fast automatically download upload sync command commands output input environment settings status errors error
pivot table tables formula formulas workbook worksheet column columns rows filter sort merge summary
summarize export import style clean stats statistics vlookup dashboard calc macro macros spreadsheet
spreadsheets sheet sheets xls csv tsv helper service application system management support fix
""".split())
_PAIR = {}
for left, right in (("excel", "xlsx"), ("k8s", "kubernetes"), ("postgres", "postgresql"),
                    ("word", "docx"), ("powerpoint", "pptx")):
    _PAIR[left], _PAIR[right] = right, left

_DOMAINS = tuple(set(group.split()) for group in (
    "frontend react vue angular", "rust tokio cargo", "k8s kubernetes helm",
    "office excel xlsx word docx pptx powerpoint", "database sql postgres mysql mongodb postgresql",
    "terraform opentofu", "mobile android ios flutter", "ml pytorch tensorflow sklearn",
))


_CJK_STOP_BIGRAMS = ZH_LIGHT_STOPWORDS | frozenset({
    "帮我", "请帮", "如何", "怎么", "一下", "使用", "进行", "一个", "这个", "那个",
    "可以", "需要", "应该", "什么", "请问", "关于", "以及", "或者", "并且", "如果",
    "然后", "通过", "用于", "做好", "怎样", "哪些",
})


def _cjk_bigrams(text: str) -> list[str]:
    """Extract ordered, deduplicated native Chinese character bigrams."""
    out: list[str] = []
    seen: set[str] = set()
    singles: list[str] = []
    for span in re.findall(r"[\u3400-\u9fff]+", text):
        if len(span) >= 2:
            for i in range(len(span) - 1):
                bg = span[i : i + 2]
                if bg not in _CJK_STOP_BIGRAMS and bg not in seen:
                    seen.add(bg)
                    out.append(bg)
        elif span not in seen:
            singles.append(span)
    if not out:
        for ch in singles:
            if ch not in seen:
                seen.add(ch)
                out.append(ch)
    return out


def _tokens(text):
    return (
        set(re.findall(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", text.casefold()))
        | set(re.findall(r"[a-z0-9]+", text.casefold()))
        | set(_cjk_bigrams(text))
    )


def read_skill_text(pkg):
    if not pkg.get("abs_path"):
        return ""
    path = Path(pkg["abs_path"])
    try:
        return (path if path.is_file() else path / "SKILL.md").read_text("utf-8-sig", errors="replace")
    except OSError:
        return ""


@dataclass(frozen=True)
class QueryPlan:
    required_entities: tuple[str, ...]
    aliases: tuple[str, ...]
    concepts: tuple[str, ...]
    weak_expansions: tuple[str, ...]
    related_terms: tuple[str, ...] = ()
    optional_entity_groups: tuple[tuple[str, ...], ...] = ()

    cli_or_generic_tokens: tuple[str, ...] = ()
    cjk_terms: tuple[str, ...] = ()
    has_cjk: bool = False

    @property
    def entities(self):
        return self.required_entities + tuple(t for group in self.optional_entity_groups for t in group)

    def equivalents(self, term):
        return {term, _PAIR.get(term, term)}

    def weight(self, term):
        if term in self.entities:
            return 1.0
        if term in self.aliases:
            return 0.95
        if term in self.weak_expansions:
            return 0.25
        return 0.55

    def accepts_assessment(self, leaf, report, raw_md=""):
        ctx = report.get("context_profile") or {}
        return self.accepts("\n".join([
            leaf, str(report.get("name") or ""),
            str(report.get("declared_tags", {}).get("purpose") or ""),
            *([raw_md] if raw_md else [
                *(ctx.get("headings") or []), *(ctx.get("doc_chunks") or []),
            ]),
        ]))

    def native_zh_strong(self, tokens) -> bool:
        terms = {term for term in self.cjk_terms if len(term) == 2}
        hits = len(terms & tokens)
        return hits >= 2 and hits >= 0.35 * len(terms)

    def accepts(self, text: str) -> bool:
        if not self.entities:
            if not self.weak_expansions and not self.has_cjk and not self.cjk_terms:
                return True
            tokens = _tokens(text)
            return bool(tokens & set(self.concepts)) or self.native_zh_strong(tokens)
        groups = [self.equivalents(t) for t in self.required_entities]
        groups.extend(set().union(*(self.equivalents(t) for t in group))
                      for group in self.optional_entity_groups)
        tokens = _tokens(text)
        if not all(g & tokens for g in groups):
            return False
        if len(groups) == 1 or sum(bool(d & tokens) for d in _DOMAINS) < 5:
            return True
        last = [-20] * len(groups)
        lines = text.splitlines()
        for i, line in enumerate(lines):
            words = _tokens(line)
            if sum(bool(d & words) for d in _DOMAINS) >= 5:
                last = [-20] * len(groups)
                continue
            for j, group in enumerate(groups):
                if words & group:
                    last[j] = i
            if i - min(last) < 20:
                window = [s.strip() for s in lines[min(last):i + 1] if s.strip()]
                listed = sum(bool(re.match(r"(?:[-*+]|\d+[.)])\s+", s)) or s.count("|") >= 2
                             for s in window)
                if listed <= 0.70 * len(window):
                    return True
        return False


# Fixed conversational frames are grammar, not topic names. Only remove a
# leading whole phrase, never a single ambiguous word, quoted text, or keywords.
# Keep all technical terms in the actual request; no candidate-dependent vetoes.
_REQUEST_FRAME = re.compile(
    r"^(?:i would like to|i'd like to|i want to|i need to|"
    r"(?:could|would|can) you (?:please )?(?:help me (?:with|to)|"
    r"show me how to|tell me how to))\s+", re.IGNORECASE,
)


def _request_topic(task: str) -> str:
    topic = _REQUEST_FRAME.sub("", task.strip(), count=1)
    if topic and topic != task.strip():
        # Do not turn an entirely general request into a new no-entity route.
        tokens = re.findall(r"[a-z0-9][a-z0-9_-]*", topic.casefold())
        if any(t not in _EN_STOP and t not in _CONCEPTS
               and _has_alpha_and_not_pure_number(t) for t in tokens):
            return topic
    return task


def build_query_plan(task: str, keywords=(), *, translate=None) -> QueryPlan:
    raw = " ".join([_request_topic(task), *keywords]).strip()
    generic = []

    def strip_cli(match):
        generic.extend(re.findall(r"[a-z0-9][a-z0-9_-]*", match[0]))
        return " "

    cleaned = re.sub(r"(?<=[a-z0-9])://\S*|(?<!\w)--?[a-z][\w-]*|(?<![\w-])\d+(?:\.\d+)*\b",
                     strip_cli, raw.casefold())
    en_tokens = [w for w in re.findall(r"[a-z0-9][a-z0-9_-]*", cleaned)
                 if w in _CONCEPTS or (w not in _EN_STOP and _has_alpha_and_not_pure_number(w))]

    zh_tech_hits = extract_zh_tech_expansions(raw)
    zh_tech_tokens: list[str] = []
    matched_zh_phrases = {zh for zh, _ in zh_tech_hits}
    for _, terms in zh_tech_hits:
        for t in terms:
            tl = t.casefold()
            if (tl not in _EN_STOP or tl in _CONCEPTS) and tl not in zh_tech_tokens and _has_alpha_and_not_pure_number(tl):
                zh_tech_tokens.append(tl)

    _, pairs = (translate or translate_zh_to_english_query)(raw)
    cedict_tokens: list[str] = []
    for zh, glosses in pairs:
        if zh in ZH_LIGHT_STOPWORDS or any(zh in p for p in matched_zh_phrases):
            continue
        added = 0
        for g in glosses[:4]:
            for w in re.findall(r"[a-z0-9]+", g.casefold()):
                if w not in _EN_STOP and w not in {"alpha", "beta", "trial"} and _has_alpha_and_not_pure_number(w) and w not in cedict_tokens:
                    cedict_tokens.append(w)
                    added += 1
                    if added >= 2:
                        break
            if added >= 2:
                break

    required = tuple(dict.fromkeys(t for t in en_tokens if t not in _CONCEPTS))
    strict = tuple(dict.fromkeys(_PAIR[t] for t in required if t in _PAIR and _PAIR[t] not in required))
    alternatives = tuple(tuple(expr.split()[::2]) for expr in
                         re.findall(r"\b[\w-]+(?:\s+or\s+[\w-]+)+", cleaned, re.ASCII)
                         if set(expr.split()[::2]) <= set(required))
    required = tuple(t for t in required if not any(t in g for g in alternatives))
    core = list(dict.fromkeys([*en_tokens, *zh_tech_tokens, *generic]))
    aliases: list[str] = []
    low_raw = raw.casefold()
    if "row level security" in low_raw or "row-level security" in low_raw:
        if "rls" not in core and "rls" not in aliases:
            aliases.append("rls")
    elif "rls" in core:
        for t in ("row", "security"):
            if t not in core and t not in aliases:
                aliases.append(t)
    for tok in core:
        for al in DOMAIN_ALIASES.get(tok, ()):
            if al not in core and al not in aliases and _has_alpha_and_not_pure_number(al):
                aliases.append(al)
    concepts = tuple(t for t in core if t not in required and t not in strict and not any(t in g for g in alternatives))
    related = tuple(t for t in aliases if t not in strict)
    weak = tuple(t for t in cedict_tokens if t not in core + aliases and t not in strict)
    non_veto = tuple(t for t in concepts if t in _CONCEPTS or t in generic)
    return QueryPlan(required, strict, concepts, weak, related, alternatives, non_veto,
                     tuple(_cjk_bigrams(raw)), bool(re.search(r"[\u3400-\u9fff]", raw)))


# Metadata preview only: business context in an explicit reporting request is
# not itself a distinct product/technology. Do not use this function for
# fetching, entity validation of candidate bodies, or admission decisions.
_REPORT_ANCHORS = frozenset({"excel", "xlsx", "pandas"})
_REPORT_MODIFIERS = frozenset({
    "monthly", "weekly", "daily", "quarterly", "annual", "yearly",
    "sales", "revenue", "budget", "profit", "inventory", "financial",
})


def offline_reporting_metadata_plan(plan: QueryPlan) -> QueryPlan:
    """Retain the original technology constraints in a metadata-only preview."""
    if not (_REPORT_ANCHORS & set(plan.required_entities)):
        return plan
    modifiers = tuple(term for term in plan.required_entities if term in _REPORT_MODIFIERS)
    if not modifiers:
        return plan
    return replace(
        plan,
        required_entities=tuple(term for term in plan.required_entities if term not in modifiers),
        concepts=tuple(dict.fromkeys((*plan.concepts, *modifiers))),
        cli_or_generic_tokens=tuple(dict.fromkeys((*plan.cli_or_generic_tokens, *modifiers))),
    )
