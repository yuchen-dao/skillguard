"""Task-aware progressive context slicer that trims Skill prose bloat and saves Agent prompt tokens."""

from __future__ import annotations

from pathlib import Path
import re

from .bilingual_dict import (
    DOMAIN_ALIASES,
    ZH_LIGHT_STOPWORDS,
    extract_zh_tech_expansions,
    translate_zh_to_english_query,
)

_ACTIONABLE_HEADING_RE = re.compile(
    r"usage|command|cli|workflow|step|quick|example|verif|test|troubleshoot|error|pitfall|limit|config|script|choose|model|用法|步骤|命令|示例|验收|排错|限制",
    re.I,
)
_FLUFF_HEADING_RE = re.compile(r"overview|background|philosophy|history|about|introduction|why\s+", re.I)
_TABLE_RE = re.compile(r"(?m)^\|.+\|\s*\r?\n\|[-:| ]+\|")
_CLI_FLAG_OR_ENDPOINT_RE = re.compile(r"--[a-z0-9][\w-]*|`[^`\n]+`", re.I)
_EN_STOP = frozenset({
    "a", "an", "the", "and", "or", "in", "on", "at", "to", "for", "of", "with", "by", "from",
    "is", "are", "be", "how", "what", "my", "your", "this", "that", "use", "using",
})


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    ascii_chars = sum(1 for c in text if ord(c) < 128)
    non_ascii = len(text) - ascii_chars
    return max(1, round(ascii_chars / 4.0 + non_ascii * 1.2))


def _query_terms(task: str) -> set[str]:
    if not task.strip():
        return set()
    terms = {w for w in re.findall(r"[a-z0-9]+", task.casefold()) if w not in _EN_STOP and len(w) >= 2}
    for _, exps in extract_zh_tech_expansions(task):
        for t in exps:
            for part in re.findall(r"[a-z0-9]+", t.casefold()):
                if part not in _EN_STOP and len(part) >= 2:
                    terms.add(part)
    _, pairs = translate_zh_to_english_query(task)
    for zh, glosses in pairs:
        if zh in ZH_LIGHT_STOPWORDS:
            continue
        terms.add(zh)
        for g in glosses[:4]:
            for w in re.findall(r"[a-z0-9]+", g.casefold()):
                if w not in _EN_STOP and len(w) >= 2:
                    terms.add(w)
    for tok in list(terms):
        for al in DOMAIN_ALIASES.get(tok, ()):
            for part in re.findall(r"[a-z0-9]+", al.casefold()):
                if len(part) >= 2:
                    terms.add(part)
    return terms


def _estimate_full_package_tokens(target: Path, assessment: dict) -> int:
    if target.is_file():
        return estimate_tokens(target.read_text("utf-8", errors="replace"))
    total = 0
    for rel in assessment.get("file_hashes", {}):
        fp = target / rel
        if fp.is_file() and fp.stat().st_size <= 512_000:
            try:
                total += estimate_tokens(fp.read_text("utf-8", errors="replace"))
            except OSError:
                continue
    return max(total, int((assessment.get("context_profile") or {}).get("estimated_prompt_tokens") or 0))


def _split_hierarchical_chunks(body: str) -> list[str]:
    """Split body by H2, and subdivide oversized H2 (>350 tokens) into H3 sub-chunks keeping parent header context."""
    chunks: list[str] = []
    for h2 in re.split(r"(?m)(?=^##\s+)", body):
        sec = h2.strip()
        if not sec:
            continue
        if estimate_tokens(sec) > 350 and re.search(r"(?m)^###\s+", sec):
            lines = sec.splitlines()
            parent_hdr = lines[0] if lines[0].startswith("## ") else ""
            sub_parts = re.split(r"(?m)(?=^###\s+)", sec)
            for idx, sub in enumerate(sub_parts):
                s_clean = sub.strip()
                if not s_clean:
                    continue
                if idx > 0 and parent_hdr and not s_clean.startswith("## "):
                    chunks.append(f"{parent_hdr}\n{s_clean}")
                else:
                    chunks.append(s_clean)
        else:
            chunks.append(sec)
    return chunks


def build_token_efficient_brief(
    skill_path: Path | str,
    assessment: dict,
    *,
    task: str = "",
    token_budget: int = 1400,
) -> dict:
    """Slice a vetted Skill into a compact, task-focused progressive brief to minimize Agent token burn.

    - Strictly blocks D-tier (unsafe/broken) skills (returns allowed=False).
    - Keeps metadata header, highest-utility task-relevant sections (favoring runnable commands/verification),
      and compact on-demand pointers to verified bundled scripts & reference docs.
    """
    target = Path(skill_path)
    qg = assessment.get("quality_grade") or {}
    tier = qg.get("tier") or assessment.get("quality_tier") or "D"
    sub_tier = qg.get("sub_tier") or ""
    full_tokens = _estimate_full_package_tokens(target, assessment)

    if tier == "D" or assessment.get("review_reasons"):
        return {
            "allowed": False,
            "quality_tier": "D",
            "sub_tier": "D_blocked",
            "substance_score": qg.get("substance_score", 0),
            "blocked_reasons": list(assessment.get("review_reasons") or ["defective_or_high_risk"]),
            "brief_markdown": "",
            "full_package_tokens": full_tokens,
            "injected_tokens": 0,
            "tokens_saved": full_tokens,
            "savings_pct": 100.0 if full_tokens else 0.0,
            "verified_scripts": [],
            "verified_references": [],
        }

    md_file = target if target.is_file() else (target / "SKILL.md")
    raw_doc = md_file.read_text("utf-8-sig", errors="replace") if md_file.is_file() else ""
    body = re.sub(r"^---\s*\n.*?\n---(?:\s|$)", "", raw_doc, count=1, flags=re.S).strip()

    pp = assessment.get("purpose_profile") or {}
    name = assessment.get("name") or target.name
    purpose = (assessment.get("declared_tags") or {}).get("purpose") or ""
    hier = pp.get("hierarchy_path") or pp.get("resolved_functional") or "general"

    header_lines = [
        f"# Vetted Skill Brief: `{name}` [{tier} | {sub_tier} | {qg.get('substance_score', 0)}/100]",
        f"- **Domain**: `{hier}`",
    ]
    if purpose:
        header_lines.append(f"- **Purpose**: {purpose}")
    if assessment.get("spec_warnings"):
        warns = sorted({w["rule"] for w in assessment["spec_warnings"]})
        header_lines.append(f"- **Caution (Yellow Warnings)**: {', '.join(warns)}")

    # Verified on-demand assets (scripts with AST-verified options + references)
    verified_scripts: list[str] = []
    verified_refs: list[str] = []
    if target.is_dir():
        for rel in sorted(assessment.get("file_hashes", {})):
            if rel.lower().endswith((".py", ".sh", ".bash", ".ps1")):
                verified_scripts.append(str((target / rel).resolve()))
            elif rel.startswith(("references/", "rules/", "templates/", "examples/")) and rel != "SKILL.md":
                verified_refs.append(str((target / rel).resolve()))

    footer_lines: list[str] = []
    if verified_scripts or verified_refs:
        footer_lines.append("\n## On-Demand Verified Local Assets (Read/Run Only If Needed)")
        for sp in verified_scripts[:6]:
            footer_lines.append(f"- Script: `{sp}`")
        for rp in verified_refs[:6]:
            footer_lines.append(f"- Reference: `{rp}`")

    header_text = "\n".join(header_lines)
    footer_text = "\n".join(footer_lines)
    fixed_tokens = estimate_tokens(header_text) + estimate_tokens(footer_text)
    remaining_budget = max(120, int(token_budget) - fixed_tokens)

    # Split body into H2/H3 chunks and rank by task relevance + structured operational utility
    raw_sections = _split_hierarchical_chunks(body)
    q_terms = _query_terms(task)
    scored_sections: list[tuple[float, int, str]] = []
    for idx, sec_clean in enumerate(raw_sections):
        if not sec_clean:
            continue
        first_line = sec_clean.splitlines()[0]
        low = sec_clean.casefold()
        sec_words = set(re.findall(r"[a-z0-9]+", low))
        overlap = len(q_terms & sec_words) + sum(1 for t in q_terms if not t.isascii() and t in sec_clean)
        has_code = "```" in sec_clean
        has_table = bool(_TABLE_RE.search(sec_clean))
        has_cli_or_ref = bool(_CLI_FLAG_OR_ENDPOINT_RE.search(sec_clean))
        score = 3.0 * overlap
        if has_code:
            score += 4.0
        if has_table:
            score += 2.5
        if has_cli_or_ref:
            score += 1.5
        if _ACTIONABLE_HEADING_RE.search(first_line):
            score += 3.0
        if _FLUFF_HEADING_RE.search(first_line) and not has_code and not has_table:
            score -= 2.0
        if idx == 0 and not first_line.startswith("## "):
            score += 1.0  # concise lead summary
        scored_sections.append((score, idx, sec_clean))

    scored_sections.sort(key=lambda item: (-item[0], item[1]))
    chosen: list[tuple[int, str]] = []
    used_tokens = 0
    for _, idx, sec_clean in scored_sections:
        stoks = estimate_tokens(sec_clean)
        left = remaining_budget - used_tokens
        if stoks <= left:
            chosen.append((idx, sec_clean))
            used_tokens += stoks
        elif (not chosen) or (left >= 180):
            # Fill meaningful remaining budget cleanly instead of leaving large sections completely omitted
            char_limit = max(320, left * 3)
            chosen.append((idx, sec_clean[:char_limit].rstrip() + "\n... [trimmed for token budget]"))
            used_tokens = remaining_budget
            break

    chosen.sort(key=lambda item: item[0])
    brief_parts = [header_text, *[s for _, s in chosen]]
    if footer_text:
        brief_parts.append(footer_text)
    brief_md = "\n\n".join(part for part in brief_parts if part.strip())
    injected_tokens = estimate_tokens(brief_md)
    tokens_saved = max(0, full_tokens - injected_tokens)
    savings_pct = round((tokens_saved / full_tokens) * 100.0, 1) if full_tokens > 0 else 0.0

    return {
        "allowed": True,
        "quality_tier": tier,
        "sub_tier": sub_tier,
        "substance_score": qg.get("substance_score", 0),
        "hierarchy_path": hier,
        "brief_markdown": brief_md,
        "full_package_tokens": full_tokens,
        "injected_tokens": injected_tokens,
        "tokens_saved": tokens_saved,
        "savings_pct": savings_pct,
        "verified_scripts": verified_scripts,
        "verified_references": verified_refs,
    }
