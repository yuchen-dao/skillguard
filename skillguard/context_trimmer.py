"""Task-aware progressive context slicer that trims Skill prose bloat and saves Agent prompt tokens."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re

from .bilingual_dict import (
    DOMAIN_ALIASES,
    ZH_LIGHT_STOPWORDS,
    extract_zh_tech_expansions,
    translate_zh_to_english_query,
)
from .neural_bge import get_bge_encoder

_ACTIONABLE_HEADING_RE = re.compile(
    r"usage|command|cli|workflow|step|quick|example|verif|test|troubleshoot|error|pitfall|limit|config|script|choose|model|flag|option|api|endpoint|用法|步骤|命令|示例|验收|排错|限制|参数",
    re.I,
)
MIN_SLICE_INPUT_TOKENS = 250
MIN_NET_TOKENS_SAVED = 15
_FLUFF_HEADING_RE = re.compile(r"overview|background|philosophy|history|about|introduction|why\s+", re.I)
_DOCUMENT_BACKGROUND_RE = re.compile(
    r"\b(?:overview|background|philosophy|history|about|introduction|changelog)\b|简介|概述|背景|变更记录",
    re.I,
)
_DOCUMENT_CHECK_RE = re.compile(
    r"\b(?:constraints?|checklists?|checks?|requirements?|limitations?|verification|validation|acceptance)\b|"
    r"约束|限制|清单|验收|复核|核对|前置条件",
    re.I,
)
_DOCUMENT_METHOD_RE = re.compile(
    r"\b(?:examples?|templates?|workflows?|steps?|procedures?)\b|示例|模板|流程|步骤",
    re.I,
)
_SKELETON_HEADING_RE = re.compile(
    r"^(?:overview|about|prerequisites?|requirements?|constraints?|limitations?|security|caution|warnings?|简介|前置|安全|限制)\b",
    re.I,
)
_TABLE_RE = re.compile(r"(?m)^\|.+\|\s*\r?\n\|[-:| ]+\|")
_CLI_FLAG_OR_ENDPOINT_RE = re.compile(r"--[a-z0-9][\w-]*|`[^`\n]+`", re.I)
_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_EN_STOP = frozenset({
    "a", "an", "the", "and", "or", "in", "on", "at", "to", "for", "of", "with", "by", "from",
    "is", "are", "be", "how", "what", "my", "your", "this", "that", "use", "using", "via",
    "into", "can", "you", "need", "want", "please", "help", "show", "run", "make", "get",
})


@dataclass
class MarkdownSection:
    idx: int
    heading: str
    heading_path: str
    level: int
    body: str
    est_tokens: int
    has_code: bool
    has_table: bool
    is_skeleton_candidate: bool
    source_file: str = "SKILL.md"
    synthetic_parent_heading: str | None = None


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    ascii_chars = sum(1 for c in text if ord(c) < 128)
    non_ascii = len(text) - ascii_chars
    return max(1, round(ascii_chars / 4.0 + non_ascii * 1.2))


def _strip_frontmatter(raw_text: str) -> str:
    return re.sub(r"^---\s*\n.*?\n---(?:\s|$)", "", raw_text, count=1, flags=re.S).strip()


def _split_by_heading_outside_fences(text: str, prefix: str) -> list[str]:
    """Split markdown text on lines starting with `prefix` (e.g. '## ' or '### ') while ignoring fenced code blocks."""
    blocks: list[list[str]] = []
    current: list[str] = []
    fence_char = ""
    fence_len = 0

    for line in text.splitlines():
        stripped = line.lstrip()
        if not fence_char:
            m = _FENCE_OPEN_RE.match(line)
            if m:
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
            elif stripped.startswith(prefix) and current:
                blocks.append(current)
                current = [line]
                continue
        else:
            close_m = re.match(rf"^\s*{re.escape(fence_char)}{{{fence_len},}}\s*$", line)
            if close_m:
                fence_char = ""
                fence_len = 0
        current.append(line)

    if current:
        blocks.append(current)
    return ["\n".join(b).strip() for b in blocks if "\n".join(b).strip()]


def parse_markdown_sections(raw_text: str, *, max_h2_tokens: int = 350) -> list[MarkdownSection]:
    """Parse Markdown into fence-aware H2/H3 sections with breadcrumb heading paths."""
    body = _strip_frontmatter(raw_text)
    if not body:
        return []

    h2_blocks = _split_by_heading_outside_fences(body, "## ")
    sections: list[MarkdownSection] = []
    idx = 0

    for h2 in h2_blocks:
        lines = h2.splitlines()
        first = lines[0].strip()
        if first.startswith("## "):
            h2_title = first[3:].strip()
            if estimate_tokens(h2) > max_h2_tokens:
                sub_parts = _split_by_heading_outside_fences(h2, "### ")
            else:
                sub_parts = [h2]

            if len(sub_parts) > 1:
                for sub_idx, sub in enumerate(sub_parts):
                    sub_first = sub.splitlines()[0].strip()
                    synthesized_parent: str | None = None
                    if sub_idx == 0 and not sub_first.startswith("### "):
                        sec_body = sub
                        heading = h2_title
                        heading_path = h2_title
                        level = 2
                    else:
                        h3_title = sub_first[4:].strip() if sub_first.startswith("### ") else h2_title
                        if not sub.startswith("## "):
                            sec_body = f"## {h2_title}\n{sub}"
                            synthesized_parent = h2_title
                        else:
                            sec_body = sub
                        heading = h3_title
                        heading_path = f"{h2_title} / {h3_title}"
                        level = 3
                    sections.append(MarkdownSection(
                        idx=idx,
                        heading=heading,
                        heading_path=heading_path,
                        level=level,
                        body=sec_body,
                        est_tokens=estimate_tokens(sec_body),
                        has_code=("```" in sec_body or "~~~" in sec_body),
                        has_table=bool(_TABLE_RE.search(sec_body)),
                        is_skeleton_candidate=bool(_SKELETON_HEADING_RE.search(heading)),
                        synthetic_parent_heading=synthesized_parent,
                    ))
                    idx += 1
            else:
                sections.append(MarkdownSection(
                    idx=idx,
                    heading=h2_title,
                    heading_path=h2_title,
                    level=2,
                    body=h2,
                    est_tokens=estimate_tokens(h2),
                    has_code=("```" in h2 or "~~~" in h2),
                    has_table=bool(_TABLE_RE.search(h2)),
                    is_skeleton_candidate=bool(_SKELETON_HEADING_RE.search(h2_title)),
                ))
                idx += 1
        else:
            heading = first.lstrip("# ").strip() or "Overview"
            sections.append(MarkdownSection(
                idx=idx,
                heading=heading,
                heading_path=heading,
                level=0,
                body=h2,
                est_tokens=estimate_tokens(h2),
                has_code=("```" in h2 or "~~~" in h2),
                has_table=bool(_TABLE_RE.search(h2)),
                is_skeleton_candidate=True,
            ))
            idx += 1

    return sections


def extract_literal_anchors(query: str) -> set[str]:
    """Extract high-specificity literal technical anchors (CLI flags, API paths, env vars, subcommands)."""
    if not query or not query.strip():
        return set()
    anchors: set[str] = set()

    # Backtick-quoted commands/flags/identifiers
    for m in re.findall(r"`([^`\n]{2,64})`", query):
        val = m.strip().casefold()
        if val and val not in _EN_STOP:
            anchors.add(val)

    # Long CLI flags (--flavor, --dry-run, --expand)
    for m in re.findall(r"(?<![\w-])--[a-z0-9][a-z0-9_-]*", query.casefold()):
        anchors.add(m)

    # Standalone short CLI flags (-f, -p, -o)
    for m in re.findall(r"(?:^|\s)(-[a-zA-Z0-9])(?=\s|$|[.,;:])", query):
        anchors.add(m.casefold())

    # Technical identifiers with _, ., /, :, - or CamelCase / digits+letters
    for raw_tok in re.findall(r"[A-Za-z0-9_./:-]{2,64}", query):
        tok = raw_tok.strip(".,;:()[]{}\"'")
        if len(tok) < 2:
            continue
        has_special = any(ch in tok for ch in ("_", "/", "::", "."))
        has_hyphen_tech = "-" in tok and not tok.startswith("-") and any(ch.isalpha() for ch in tok)
        is_camel = bool(re.search(r"[a-z][A-Z]", tok))
        is_all_caps_env = tok.isupper() and len(tok) >= 3 and any(ch.isalpha() for ch in tok)
        if has_special or has_hyphen_tech or is_camel or is_all_caps_env:
            low = tok.casefold()
            if low not in _EN_STOP:
                anchors.add(low)

    return anchors


_extract_literal_anchors = extract_literal_anchors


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


def score_section(
    sec: MarkdownSection,
    query_terms: set[str],
    literal_anchors: set[str],
) -> float:
    """Score a MarkdownSection with literal-anchor and query-relevance dominance over static fluff."""
    path_lower = sec.heading_path.casefold()
    body_lower = sec.body.casefold()
    text_lower = f"{path_lower}\n{body_lower}"
    sec_words = set(re.findall(r"[a-z0-9]+", text_lower))
    head_words = set(re.findall(r"[a-z0-9]+", path_lower))

    lit_body_hits = sum(1 for a in literal_anchors if a in text_lower)
    lit_head_hits = sum(1 for a in literal_anchors if a in path_lower)

    term_body_hits = sum(
        1
        for t in query_terms
        if (t in sec_words if t.isascii() else t in sec.body)
    )
    term_head_hits = sum(
        1
        for t in query_terms
        if (t in head_words if t.isascii() else t in sec.heading_path)
    )

    relevance = (
        6.0 * lit_body_hits
        + 3.5 * lit_head_hits
        + 2.5 * term_body_hits
        + 2.0 * term_head_hits
    )

    has_cli_or_ref = bool(_CLI_FLAG_OR_ENDPOINT_RE.search(sec.body))
    is_actionable = bool(_ACTIONABLE_HEADING_RE.search(sec.heading_path))
    is_fluff = bool(_FLUFF_HEADING_RE.search(sec.heading)) and not sec.has_code and not sec.has_table

    struct_raw = (
        (2.5 if sec.has_code else 0.0)
        + (2.0 if sec.has_table else 0.0)
        + (1.5 if has_cli_or_ref else 0.0)
        + (2.0 if is_actionable else 0.0)
        - (2.0 if is_fluff else 0.0)
    )
    struct_scale = 1.0 if (lit_body_hits > 0 or term_body_hits > 0) else 0.35
    return relevance + struct_raw * struct_scale


_score_section = score_section


def _split_atomic_blocks(sec_body: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Split a section into leading heading lines and atomic (kind, text) blocks: code_block, table, paragraph."""
    lines = sec_body.splitlines()
    heading_lines: list[str] = []
    i = 0
    while i < len(lines) and (lines[i].lstrip().startswith("## ") or lines[i].lstrip().startswith("### ")):
        heading_lines.append(lines[i])
        i += 1

    blocks: list[tuple[str, str]] = []
    n = len(lines)
    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue

        # 1. Fenced code block
        fm = _FENCE_OPEN_RE.match(line)
        if fm:
            fchar = fm.group(1)[0]
            flen = len(fm.group(1))
            buf = [line]
            i += 1
            while i < n:
                buf.append(lines[i])
                if re.match(rf"^\s*{re.escape(fchar)}{{{flen},}}\s*$", lines[i]):
                    i += 1
                    break
                i += 1
            blocks.append(("code_block", "\n".join(buf)))
            continue

        # 2. Markdown table
        if (
            line.lstrip().startswith("|")
            and i + 1 < n
            and re.match(r"^\s*\|[-:| ]+\|\s*$", lines[i + 1])
        ):
            buf = [line, lines[i + 1]]
            i += 2
            while i < n and lines[i].lstrip().startswith("|"):
                buf.append(lines[i])
                i += 1
            blocks.append(("table", "\n".join(buf)))
            continue

        # 3. Paragraph / list block
        buf = [line]
        i += 1
        while i < n:
            nxt = lines[i]
            if not nxt.strip():
                i += 1
                break
            if _FENCE_OPEN_RE.match(nxt):
                break
            if (
                nxt.lstrip().startswith("|")
                and i + 1 < n
                and re.match(r"^\s*\|[-:| ]+\|\s*$", lines[i + 1])
            ):
                break
            buf.append(nxt)
            i += 1
        blocks.append(("paragraph", "\n".join(buf)))

    return heading_lines, blocks


def _score_text_relevance(text: str, query_terms: set[str], literal_anchors: set[str]) -> float:
    low = text.casefold()
    words = set(re.findall(r"[a-z0-9]+", low))
    lit_hits = sum(1 for a in literal_anchors if a in low)
    term_hits = sum(1 for t in query_terms if (t in words if t.isascii() else t in text))
    return 6.0 * lit_hits + 2.0 * term_hits


def _shrink_table(table_text: str, budget: int, query_terms: set[str], literal_anchors: set[str]) -> str | None:
    rows = table_text.splitlines()
    if len(rows) < 3:
        return table_text if estimate_tokens(table_text) <= budget else None
    header = rows[:2]
    data_rows = rows[2:]
    base_toks = estimate_tokens("\n".join(header) + "\n| ... | (omitted) |")
    if base_toks > budget:
        return None

    scored_rows = [
        (_score_text_relevance(r, query_terms, literal_anchors), idx, r)
        for idx, r in enumerate(data_rows)
    ]
    scored_rows.sort(key=lambda x: (-x[0], x[1]))

    chosen: list[tuple[int, str]] = []
    used = base_toks
    for _, idx, r in scored_rows:
        rtoks = estimate_tokens(r) + 1
        if used + rtoks <= budget:
            chosen.append((idx, r))
            used += rtoks
    if not chosen:
        return None
    chosen.sort(key=lambda x: x[0])
    omitted = len(data_rows) - len(chosen)
    out = header + [r for _, r in chosen]
    if omitted > 0:
        out.append(f"| ... | ({omitted} rows omitted) |")
    return "\n".join(out)


def _shrink_code_block(code_text: str, budget: int, query_terms: set[str], literal_anchors: set[str]) -> str | None:
    lines = code_text.splitlines()
    if len(lines) < 2:
        return None
    open_fence = lines[0]
    close_fence = lines[-1] if re.match(r"^\s*(`{3,}|~{3,})\s*$", lines[-1]) else "```"
    inner = lines[1:-1] if close_fence == lines[-1] and len(lines) >= 2 else lines[1:]
    fence_toks = estimate_tokens(f"{open_fence}\n{close_fence}\n# ...")
    if fence_toks >= budget or not inner:
        return None

    # Find highest-scoring line to center the window around
    best_idx = 0
    best_sc = -1.0
    for idx, ln in enumerate(inner):
        sc = _score_text_relevance(ln, query_terms, literal_anchors)
        if sc > best_sc:
            best_sc = sc
            best_idx = idx

    avail = budget - fence_toks
    lo = best_idx
    hi = best_idx
    cur = estimate_tokens(inner[best_idx])
    while cur < avail and (lo > 0 or hi + 1 < len(inner)):
        expanded = False
        if hi + 1 < len(inner):
            nxt_t = estimate_tokens(inner[hi + 1]) + 1
            if cur + nxt_t <= avail:
                hi += 1
                cur += nxt_t
                expanded = True
        if lo > 0:
            prv_t = estimate_tokens(inner[lo - 1]) + 1
            if cur + prv_t <= avail:
                lo -= 1
                cur += prv_t
                expanded = True
        if not expanded:
            break

    snippet = inner[lo : hi + 1]
    out_lines = [open_fence]
    if lo > 0:
        out_lines.append("# ... [earlier lines omitted]")
    out_lines.extend(snippet)
    if hi + 1 < len(inner):
        out_lines.append("# ... [later lines omitted]")
    out_lines.append(close_fence)
    return "\n".join(out_lines)


def _shrink_paragraph(para_text: str, budget: int) -> str | None:
    if budget < 35:
        return None
    char_limit = max(80, budget * 3)
    if len(para_text) <= char_limit:
        return para_text
    cut = para_text[:char_limit]
    last_nl = cut.rfind("\n")
    last_dot = max(cut.rfind(". "), cut.rfind("。"))
    split_at = max(last_nl, last_dot)
    if split_at >= char_limit // 2:
        cut = cut[: split_at + 1]
    return cut.rstrip() + " ..."


def fit_section_safely(
    sec: MarkdownSection,
    budget_tokens: int,
    query_terms: set[str],
    literal_anchors: set[str],
) -> str | None:
    """Fit a MarkdownSection into `budget_tokens` without breaking code fences or table headers."""
    if budget_tokens < 60:
        return None
    if sec.est_tokens <= budget_tokens:
        return sec.body

    heading_lines, blocks = _split_atomic_blocks(sec.body)
    hdr_text = "\n".join(heading_lines)
    hdr_toks = estimate_tokens(hdr_text)
    if hdr_toks >= budget_tokens - 30:
        return None

    if not blocks:
        return _shrink_paragraph(sec.body, budget_tokens)

    scored_blocks = [
        (_score_text_relevance(txt, query_terms, literal_anchors), idx, kind, txt)
        for idx, (kind, txt) in enumerate(blocks)
    ]
    scored_blocks.sort(key=lambda x: (-x[0], x[1]))

    chosen: list[tuple[int, str]] = []
    used = hdr_toks
    for _, idx, kind, txt in scored_blocks:
        left = budget_tokens - used
        if left < 35:
            break
        btoks = estimate_tokens(txt)
        if btoks <= left:
            chosen.append((idx, txt))
            used += btoks
        else:
            fitted: str | None = None
            if kind == "table":
                fitted = _shrink_table(txt, left, query_terms, literal_anchors)
            elif kind == "code_block":
                fitted = _shrink_code_block(txt, left, query_terms, literal_anchors)
            else:
                fitted = _shrink_paragraph(txt, left)
            if fitted:
                chosen.append((idx, fitted))
                used += estimate_tokens(fitted)

    if not chosen:
        return None
    chosen.sort(key=lambda x: x[0])
    parts = ([hdr_text] if hdr_text else []) + [t for _, t in chosen]
    return "\n\n".join(parts)


_fit_section_safely = fit_section_safely


def collect_skill_sections(
    target: Path,
    assessment: dict,
    *,
    max_h2_tokens: int = 350,
    max_ref_files: int = 16,
) -> tuple[list[MarkdownSection], dict[str, list[str]]]:
    """Collect sections from SKILL.md AND audited references/*.md files, plus SKILL.md link contexts."""
    md_file = target if target.is_file() else (target / "SKILL.md")
    if not md_file.is_file():
        raise ValueError(f"Integrity check failed: {md_file.name} missing")
    expected_doc_sha = (assessment.get("identity") or {}).get("document_sha256")
    if not expected_doc_sha:
        raise ValueError(f"Integrity check failed: missing audited document SHA-256 for {md_file.name}")
    raw_bytes = md_file.read_bytes()
    if hashlib.sha256(raw_bytes).hexdigest() != expected_doc_sha:
        raise ValueError(f"Integrity check failed: {md_file.name} changed after audit")
    raw_doc = raw_bytes.decode("utf-8-sig", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    sections = parse_markdown_sections(raw_doc, max_h2_tokens=max_h2_tokens)

    link_contexts: dict[str, list[str]] = {}
    for line in raw_doc.splitlines():
        for m in re.finditer(r"\[([^\]]+)\]\(([^)\s#]+\.md)(?:#[^)]+)?\)", line, re.I):
            rel_link = m.group(2).lstrip("./").replace("\\", "/")
            link_contexts.setdefault(rel_link, []).append(line)

    if target.is_dir():
        ref_files = [
            rel
            for rel in sorted(assessment.get("file_hashes", {}))
            if rel.lower().endswith(".md")
            and rel != "SKILL.md"
            and rel.startswith(("references/", "rules/", "docs/", "guides/"))
        ][:max_ref_files]
        next_idx = len(sections)
        for rel in ref_files:
            fp = target / rel
            exp_ref_sha = (assessment.get("file_hashes") or {}).get(rel)
            if not exp_ref_sha:
                raise ValueError(f"Integrity check failed: missing audited SHA-256 for {rel}")
            if not fp.is_file():
                raise ValueError(f"Integrity check failed: audited file missing ({rel})")
            try:
                if fp.stat().st_size > 200_000:
                    continue
                ref_bytes = fp.read_bytes()
            except OSError as exc:
                raise ValueError(f"Integrity check failed: unreadable file {rel}: {exc}") from exc
            if hashlib.sha256(ref_bytes).hexdigest() != exp_ref_sha:
                raise ValueError(f"Integrity check failed: {rel} changed after audit")
            ref_raw = ref_bytes.decode("utf-8-sig", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
            ref_secs = parse_markdown_sections(ref_raw, max_h2_tokens=max_h2_tokens)
            for rsec in ref_secs:
                rsec.idx = next_idx
                rsec.source_file = rel
                rsec.heading_path = f"{rel} > {rsec.heading_path}"
                rsec.is_skeleton_candidate = False
                if rsec.level == 0:
                    rsec.level = 2
                sections.append(rsec)
                next_idx += 1

    return sections, link_contexts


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


_SECTION_VEC_CACHE: dict[tuple[str, str], object] = {}
_QUERY_VEC_CACHE: dict[tuple[str, str], object] = {}


def _encode_sections_cached(enc: object, sec_texts: list[str]) -> list[object]:
    backend = str(getattr(enc, "backend_name", "bge"))
    if len(_SECTION_VEC_CACHE) > 4096:
        _SECTION_VEC_CACHE.clear()
    keys = [(backend, hashlib.sha1(t.encode("utf-8", "ignore")).hexdigest()) for t in sec_texts]
    missing_idx = [i for i, k in enumerate(keys) if k not in _SECTION_VEC_CACHE]
    if missing_idx:
        missing_texts = [sec_texts[i] for i in missing_idx]
        vecs = enc.encode_texts(missing_texts, is_query=False, max_length=160)
        for idx, vec in zip(missing_idx, vecs):
            _SECTION_VEC_CACHE[keys[idx]] = vec
    return [_SECTION_VEC_CACHE[k] for k in keys]


def _encode_query_cached(enc: object, task: str) -> object:
    backend = str(getattr(enc, "backend_name", "bge"))
    if len(_QUERY_VEC_CACHE) > 1024:
        _QUERY_VEC_CACHE.clear()
    k = (backend, task)
    if k not in _QUERY_VEC_CACHE:
        _QUERY_VEC_CACHE[k] = enc.encode_texts([task], is_query=True, max_length=128)[0]
    return _QUERY_VEC_CACHE[k]


def _document_section_group(
    sec: MarkdownSection,
    query_terms: set[str],
    literal_anchors: set[str],
) -> int:
    """Editorial ordering only for previously admitted plain documentation."""
    if _DOCUMENT_BACKGROUND_RE.search(sec.heading):
        return 4
    if _score_text_relevance(sec.body, query_terms, literal_anchors) > 0:
        return 0
    if _DOCUMENT_CHECK_RE.search(sec.heading):
        return 1
    if _DOCUMENT_METHOD_RE.search(sec.heading):
        return 2
    return 3


def _has_document_check_content(sec: MarkdownSection) -> bool:
    return bool(
        _DOCUMENT_CHECK_RE.search(sec.heading)
        and not _DOCUMENT_BACKGROUND_RE.search(sec.heading)
        and any(line.strip() and not line.lstrip().startswith("#") for line in sec.body.splitlines())
    )


def build_token_efficient_brief(
    skill_path: Path | str,
    assessment: dict,
    *,
    task: str = "",
    token_budget: int = 1400,
    skill_id: str | None = None,
    root_id: str | None = None,
    rel_path: str | None = None,
) -> dict:
    """Slice a vetted Skill into a compact, task-focused progressive brief to minimize Agent token burn.

    - Strictly blocks D-tier (unsafe/broken) skills BEFORE any slicing (returns allowed=False).
    - Zone A: Fixed skeleton (metadata header + preamble/constraints).
    - Zone B: Query-aware dynamically packed sections (literal CLI/API anchors prioritized, safe fence/table trimming).
    - Zone C: Collapsed TOC pointing to `read_skill_section(skill_id=..., section=...)` for omitted sections.
    """
    target = Path(skill_path)
    qg = assessment.get("quality_grade") or {}
    tier = qg.get("tier") or assessment.get("quality_tier") or "D"
    sub_tier = qg.get("sub_tier") or ""
    full_tokens = _estimate_full_package_tokens(target, assessment)

    if tier == "D" or assessment.get("review_reasons"):
        return {
            "allowed": False,
            "sliced": False,
            "skip_reason": "blocked_d_tier",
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
            "omitted_sections": [],
        }

    md_file = target if target.is_file() else (target / "SKILL.md")
    if not md_file.is_file():
        raise ValueError(f"Integrity check failed: {md_file.name} missing")
    expected_doc_sha = (assessment.get("identity") or {}).get("document_sha256")
    if not expected_doc_sha:
        raise ValueError(f"Integrity check failed: missing audited document SHA-256 for {md_file.name}")
    raw_bytes = md_file.read_bytes()
    if hashlib.sha256(raw_bytes).hexdigest() != expected_doc_sha:
        raise ValueError(f"Integrity check failed: {md_file.name} changed after audit")
    raw_doc = raw_bytes.decode("utf-8-sig", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    raw_doc_tokens = estimate_tokens(raw_doc)
    effective_full_tokens = max(full_tokens, raw_doc_tokens)
    sections = parse_markdown_sections(raw_doc)

    pp = assessment.get("purpose_profile") or {}
    name = assessment.get("name") or target.name
    canonical_id = skill_id or name
    purpose = (assessment.get("declared_tags") or {}).get("purpose") or ""
    hier = pp.get("hierarchy_path") or pp.get("resolved_functional") or "general"

    verified_scripts: list[str] = []
    verified_refs: list[str] = []
    if target.is_dir():
        from .integrity import compute_file_sha256, is_symlink_or_reparse

        target_real = target.resolve()
        for rel, exp_sha in sorted((assessment.get("file_hashes") or {}).items()):
            if not rel or ".." in rel.replace("\\", "/").split("/"):
                raise ValueError(f"Integrity check failed: invalid manifest path {rel!r}")
            if not exp_sha:
                raise ValueError(f"Integrity check failed: missing audited SHA-256 for {rel}")
            cand_fp = target / rel
            if is_symlink_or_reparse(cand_fp) or not cand_fp.is_file():
                raise ValueError(f"Integrity check failed: audited file missing or symlinked ({rel})")
            try:
                if not cand_fp.resolve().is_relative_to(target_real):
                    raise ValueError(f"Integrity check failed: path escapes package root ({rel})")
                if compute_file_sha256(cand_fp) != exp_sha:
                    raise ValueError(f"Integrity check failed: {rel} changed after audit")
            except OSError as exc:
                raise ValueError(f"Integrity check failed: unreadable file {rel}: {exc}") from exc
            if rel.lower().endswith((".py", ".sh", ".bash", ".ps1")):
                verified_scripts.append(str(cand_fp.resolve()))
            elif rel.startswith(("references/", "rules/", "templates/", "examples/")) and rel != "SKILL.md":
                verified_refs.append(str(cand_fp.resolve()))

    if sub_tier == "B_knowledge":
        # Keep tiny documents intact whenever the label and the original both fit.
        label = "[Knowledge-Only]"
        brief = label + "\n" + raw_doc
        sliced = estimate_tokens(brief) > token_budget
        omitted = []
        if sliced:
            terms, literals = _query_terms(task), extract_literal_anchors(task)

            def priority(sec):
                relevance = _score_text_relevance(sec.body, terms, literals)
                if relevance > 0:
                    return 0, -relevance
                if re.search(r"反例|禁止|严禁|不得|counterexamples?|warnings?|must not|never", sec.body, re.I):
                    return 1, 0
                return _document_section_group(sec, terms, literals), 0

            brief = label if estimate_tokens(label) <= token_budget else ""
            for sec in sorted(sections, key=priority):
                left = token_budget - estimate_tokens(brief + "\n\n")
                fitted = fit_section_safely(sec, left, terms, literals) if left > 0 else None
                if fitted and estimate_tokens(brief + "\n\n" + fitted) <= token_budget:
                    brief += "\n\n" + fitted
                else:
                    omitted.append(sec.heading_path)
        injected = estimate_tokens(brief) if brief else 0
        saved = max(0, effective_full_tokens - injected)
        return {
            "allowed": bool(brief and brief != label), "sliced": sliced,
            "skip_reason": None if sliced else "no_net_token_saving",
            "quality_tier": tier, "sub_tier": sub_tier,
            "substance_score": qg.get("substance_score", 0), "hierarchy_path": hier,
            "brief_markdown": brief, "full_package_tokens": effective_full_tokens,
            "injected_tokens": injected, "tokens_saved": saved,
            "savings_pct": round(100 * saved / max(1, effective_full_tokens), 1),
            "verified_scripts": verified_scripts, "verified_references": verified_refs,
            "omitted_sections": omitted,
        }

    if raw_doc and raw_doc_tokens <= MIN_SLICE_INPUT_TOKENS:
        tokens_saved = max(0, effective_full_tokens - raw_doc_tokens)
        savings_pct = round((tokens_saved / effective_full_tokens) * 100.0, 1) if effective_full_tokens > 0 else 0.0
        return {
            "allowed": True,
            "sliced": False,
            "skip_reason": "below_min_slice_threshold",
            "quality_tier": tier,
            "sub_tier": sub_tier,
            "substance_score": qg.get("substance_score", 0),
            "hierarchy_path": hier,
            "brief_markdown": raw_doc,
            "full_package_tokens": effective_full_tokens,
            "injected_tokens": raw_doc_tokens,
            "tokens_saved": tokens_saved,
            "savings_pct": savings_pct,
            "verified_scripts": verified_scripts,
            "verified_references": verified_refs,
            "omitted_sections": [],
        }

    header_lines = [
        f"# Vetted Skill Brief: `{name}` [{tier} | {sub_tier} | {qg.get('substance_score', 0)}/100]",
        f"- **Domain**: `{hier}`",
    ]
    if purpose:
        header_lines.append(f"- **Purpose**: {purpose}")
    if assessment.get("spec_warnings"):
        warns = sorted({w["rule"] for w in assessment["spec_warnings"]})
        header_lines.append(f"- **Caution (Yellow Warnings)**: {', '.join(warns)}")

    footer_lines: list[str] = []
    if verified_scripts or verified_refs:
        footer_lines.append("\n## On-Demand Verified Local Assets (Read/Run Only If Needed)")
        for sp in verified_scripts[:4]:
            footer_lines.append(f"- Script: `{sp}`")
        for rp in verified_refs[:4]:
            footer_lines.append(f"- Reference: `{rp}`")

    header_text = "\n".join(header_lines)
    footer_text = "\n".join(footer_lines)
    fixed_tokens = estimate_tokens(header_text) + estimate_tokens(footer_text)
    total_body_tokens = sum(s.est_tokens for s in sections)

    # Short-document fast pass: return raw_doc when net savings floor cannot be achieved
    if fixed_tokens + total_body_tokens <= int(token_budget):
        brief_parts = [header_text, *[s.body for s in sections]]
        if footer_text:
            brief_parts.append(footer_text)
        brief_md = "\n\n".join(part for part in brief_parts if part.strip())
        injected_tokens = estimate_tokens(brief_md)
        if raw_doc and (injected_tokens >= raw_doc_tokens or (raw_doc_tokens - injected_tokens) < MIN_NET_TOKENS_SAVED):
            tokens_saved = max(0, effective_full_tokens - raw_doc_tokens)
            savings_pct = round((tokens_saved / effective_full_tokens) * 100.0, 1) if effective_full_tokens > 0 else 0.0
            return {
                "allowed": True,
                "sliced": False,
                "skip_reason": "no_net_token_saving",
                "quality_tier": tier,
                "sub_tier": sub_tier,
                "substance_score": qg.get("substance_score", 0),
                "hierarchy_path": hier,
                "brief_markdown": raw_doc,
                "full_package_tokens": effective_full_tokens,
                "injected_tokens": raw_doc_tokens,
                "tokens_saved": tokens_saved,
                "savings_pct": savings_pct,
                "verified_scripts": verified_scripts,
                "verified_references": verified_refs,
                "omitted_sections": [],
            }
        tokens_saved = max(0, effective_full_tokens - injected_tokens)
        savings_pct = round((tokens_saved / effective_full_tokens) * 100.0, 1) if effective_full_tokens > 0 else 0.0
        return {
            "allowed": True,
            "sliced": True,
            "skip_reason": None,
            "quality_tier": tier,
            "sub_tier": sub_tier,
            "substance_score": qg.get("substance_score", 0),
            "hierarchy_path": hier,
            "brief_markdown": brief_md,
            "full_package_tokens": effective_full_tokens,
            "injected_tokens": injected_tokens,
            "tokens_saved": tokens_saved,
            "savings_pct": savings_pct,
            "verified_scripts": verified_scripts,
            "verified_references": verified_refs,
            "omitted_sections": [],
        }

    q_terms = _query_terms(task)
    lit_anchors = extract_literal_anchors(task)

    # Zone A: Fixed skeleton (SKILL.md preamble capped cleanly)
    skeleton_chosen: list[tuple[int, str]] = []
    skeleton_indices: set[int] = set()
    skeleton_budget = min(280, max(120, int(token_budget) // 4))
    skeleton_used = 0
    for sec in sections:
        if sec.level == 0:
            fitted = fit_section_safely(sec, skeleton_budget - skeleton_used, q_terms, lit_anchors)
            if fitted:
                skeleton_chosen.append((sec.idx, fitted))
                skeleton_indices.add(sec.idx)
                skeleton_used += estimate_tokens(fitted)

    # Zone C reservation: compact TOC (~75 tokens) when sections may be omitted
    toc_reserve = 75 if len(sections) > len(skeleton_indices) + 1 else 0
    zone_b_budget = max(120, int(token_budget) - fixed_tokens - skeleton_used - toc_reserve)

    remaining_secs = [s for s in sections if s.idx not in skeleton_indices]
    pre_scored: list[tuple[float, MarkdownSection]] = [
        (score_section(sec, q_terms, lit_anchors), sec)
        for sec in remaining_secs
    ]
    pre_scored.sort(key=lambda item: (-item[0], item[1].idx))

    # P1-v2: Top-1 lightweight semantic scoring on top 20 candidate sections (balanced 4.5x boost)
    enc = get_bge_encoder() if task.strip() else None
    if enc is not None and pre_scored:
        top_n = min(20, len(pre_scored))
        sem_cands = [s for _, s in pre_scored[:top_n]]
        sec_texts = [f"{s.heading_path}\n{s.body[:500]}" for s in sem_cands]
        try:
            is_multi = bool(getattr(enc, "is_native_multilingual", False))
            q_for_enc = task if (is_multi or task.isascii()) else (translate_zh_to_english_query(task)[0] or task)
            q_vec = _encode_query_cached(enc, q_for_enc)
            s_vecs = _encode_sections_cached(enc, sec_texts)
            updated_top: list[tuple[float, MarkdownSection]] = []
            for (base_sc, sec), s_vec in zip(pre_scored[:top_n], s_vecs):
                sem_cos = float(s_vec @ q_vec)
                sem_bonus = (3.0 * max(0.0, sem_cos - 0.45)) if base_sc < 5.0 else 0.0
                updated_top.append((base_sc + sem_bonus, sec))
            scored_sections = sorted(updated_top + pre_scored[top_n:], key=lambda item: (-item[0], item[1].idx))
        except Exception:
            scored_sections = pre_scored
    else:
        scored_sections = pre_scored

    zone_b_chosen: list[tuple[int, str]] = []
    zone_b_indices: set[int] = set()
    used_b = 0
    warning = re.compile(r"Gotcha|Pitfall|Warning|Caution|Never|Breaking|注意|坑|红线", re.I)
    warnings = [sec for _, sec in scored_sections if warning.search(sec.heading_path)]
    main = [sec for _, sec in scored_sections if not warning.search(sec.heading_path)]
    warning_budget = min(zone_b_budget // 2, max(120, int(token_budget * 0.18)))
    # Pack whole short warnings first. Return unused allowance to the main sections.
    warnings.sort(key=lambda sec: sec.est_tokens)

    def add_section(sec: MarkdownSection, ceiling: int) -> bool:
        nonlocal used_b
        if sec.idx in zone_b_indices:
            return False
        left = ceiling - used_b
        if left < 60 and sec.est_tokens > left:
            return False
        if sec.est_tokens <= left:
            fitted = sec.body
            fitted_tokens = sec.est_tokens
        else:
            fitted = fit_section_safely(sec, left, q_terms, lit_anchors)
            if not fitted:
                return False
            fitted_tokens = estimate_tokens(fitted)
        if fitted_tokens > left:
            return False
        zone_b_chosen.append((sec.idx, fitted))
        zone_b_indices.add(sec.idx)
        used_b += fitted_tokens
        return True

    for sec in warnings:
        add_section(sec, warning_budget)

    # A narrow editorial prioritization for already assessed A/B documents,
    # never an admission rule: keep useful query material plus a complete,
    # reasonably sized checklist/constraint before spending on background.
    plain_document = (
        tier in {"A", "B"}
        and bool(assessment.get("file_hashes"))
        and all(str(rel).casefold().endswith((".md", ".mdc")) for rel in assessment["file_hashes"])
        and not verified_scripts
        and not any(sec.has_code for sec in sections)
    )
    if plain_document:
        groups = {sec.idx: _document_section_group(sec, q_terms, lit_anchors) for sec in main}
        # Stable sort preserves existing relevance ranking within a group.
        main.sort(key=lambda sec: groups[sec.idx])
        remaining = zone_b_budget - used_b
        check = next(
            (sec for sec in main if _has_document_check_content(sec) and sec.est_tokens <= remaining // 2),
            None,
        )
        primary = next((sec for sec in main if groups[sec.idx] == 0), None)
        if primary is None:
            # If the task's only hits are background sections, keep the
            # highest scoring hit alongside the reserved check, not instead
            # of it. Unmatched background still stays at the end.
            primary = next(
                (sec for sec in main if groups[sec.idx] == 4
                 and _score_text_relevance(sec.body, q_terms, lit_anchors) > 0),
                None,
            )
        if check is not None:
            # Reserve the whole compact check while packing the top query hit.
            # A partial checklist is not the reserve.
            if primary is not None and primary.idx != check.idx:
                if not _has_document_check_content(primary) or primary.est_tokens > remaining:
                    add_section(primary, zone_b_budget - check.est_tokens)
                    add_section(check, zone_b_budget)
            else:
                add_section(check, zone_b_budget)
        elif primary is not None and groups[primary.idx] == 4:
            add_section(primary, zone_b_budget)

    for sec in main:
        add_section(sec, zone_b_budget)

    all_chosen = sorted([*skeleton_chosen, *zone_b_chosen], key=lambda item: item[0])
    included_indices = skeleton_indices | zone_b_indices
    omitted_sections = [s.heading_path for s in sections if s.idx not in included_indices]

    brief_parts = [header_text, *[txt for _, txt in all_chosen]]
    if omitted_sections:
        toc_preview = ", ".join(omitted_sections[:12])
        if len(omitted_sections) > 12:
            toc_preview += f", ... (+{len(omitted_sections) - 12} more)"
        if root_id and rel_path:
            hint_args = f'skill_id="{canonical_id}", root_id="{root_id}", rel_path="{rel_path}", section="<name>"'
        else:
            hint_args = f'skill_id="{canonical_id}", section="<name>"'
        brief_parts.append(f"[Omitted sections — use read_skill_section({hint_args})]: {toc_preview}")
    if footer_text:
        brief_parts.append(footer_text)

    brief_md = "\n\n".join(part for part in brief_parts if part.strip())
    injected_tokens = estimate_tokens(brief_md)
    if raw_doc and (
        injected_tokens >= effective_full_tokens
        or (not verified_refs and (injected_tokens >= raw_doc_tokens or (raw_doc_tokens - injected_tokens) < MIN_NET_TOKENS_SAVED))
    ):
        tokens_saved = max(0, effective_full_tokens - raw_doc_tokens)
        savings_pct = round((tokens_saved / effective_full_tokens) * 100.0, 1) if effective_full_tokens > 0 else 0.0
        return {
            "allowed": True,
            "sliced": False,
            "skip_reason": "no_net_token_saving",
            "quality_tier": tier,
            "sub_tier": sub_tier,
            "substance_score": qg.get("substance_score", 0),
            "hierarchy_path": hier,
            "brief_markdown": raw_doc,
            "full_package_tokens": effective_full_tokens,
            "injected_tokens": raw_doc_tokens,
            "tokens_saved": tokens_saved,
            "savings_pct": savings_pct,
            "verified_scripts": verified_scripts,
            "verified_references": verified_refs,
            "omitted_sections": [],
        }

    tokens_saved = max(0, effective_full_tokens - injected_tokens)
    savings_pct = round((tokens_saved / effective_full_tokens) * 100.0, 1) if effective_full_tokens > 0 else 0.0

    return {
        "allowed": True,
        "sliced": True,
        "skip_reason": None,
        "quality_tier": tier,
        "sub_tier": sub_tier,
        "substance_score": qg.get("substance_score", 0),
        "hierarchy_path": hier,
        "brief_markdown": brief_md,
        "full_package_tokens": effective_full_tokens,
        "injected_tokens": injected_tokens,
        "tokens_saved": tokens_saved,
        "savings_pct": savings_pct,
        "verified_scripts": verified_scripts,
        "verified_references": verified_refs,
        "omitted_sections": omitted_sections,
    }
