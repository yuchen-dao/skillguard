"""Read-only editorial feedback on a document explicitly chosen by the operator.

This module is intentionally independent of grading and retrieval. Its labels
are structural observations, not a determination of correctness, safety,
authenticity, task match, or permission to import or use a skill.
"""
from __future__ import annotations

from pathlib import Path
import re
import stat

# Bound work on a user-selected file. Never call a remote service or open any
# reference found in its text.
MAX_DOCUMENT_BYTES = 128 * 1024
_HEADING = re.compile(r"^ {0,3}#{1,6}\s+(.*)$")
_FENCE = re.compile(r"^\s*(?:`{3,}|~{3,})")
_LIST = re.compile(r"^\s*(?:[-+*]\s+|\d+[.)、]\s*|[一二三四五六七八九十]+、)\s*")
_WORD = re.compile(r"[a-zA-Z0-9]+|[\u3400-\u9fff]")
_SECTION_LABELS = (
    ("scope", r"\b(?:scope|overview|purpose|when to use|audience|applicability|prerequisites)\b|适用|范围|目的|前提|受众"),
    ("procedure", r"\b(?:procedure|steps?|workflow|process|checklist|method|instructions?)\b|步骤|流程|操作|方法|清单"),
    ("examples", r"\b(?:examples?|samples?|case study|illustration|worked example)\b|示例|实例|案例|样例"),
    ("verification", r"\b(?:verification|validation|review|acceptance|results?|checks?|expected outcome)\b|核对|验收|结果|检查|验证|复核"),
    ("limitations", r"\b(?:limitations?|exceptions?|caveats?|trade.?offs?|constraints?|when not to use)\b|限制|局限|例外|注意事项|权衡|不适用"),
    ("explanation", r"\b(?:rationale|background|concepts?|principles?|why|definition)\b|原理|定义|概念|原因|背景"),
)
_CONTENT_LABELS = (
    ("scope", r"\b(?:applies? to|use (?:this )?when|intended for|before starting|prerequisite)\b|适用于|适合|用于|前提是|开始前"),
    ("procedure", r"\b(?:first|then|next|finally|step [0-9]|afterwards)\b|首先|然后|其次|最后|接下来"),
    ("examples", r"\b(?:for example|for instance|e\.g\.|such as|sample case)\b|例如|比如|举例"),
    ("verification", r"\b(?:verify that|check whether|confirm that|expected result|compare the|ensure that)\b|确认是否|核对|检查是否|验收标准|预期结果"),
    ("limitations", r"\b(?:does not apply|do not use when|except when|unless|not suitable|limitation)\b|不适用|不适合|仅限|除非|例外|局限"),
    ("explanation", r"\b(?:because|therefore|as a result|means that|in contrast)\b|因为|因此|指的是|所以|不同于"),
)
_SECTION = {key: re.compile(pattern, re.I) for key, pattern in _SECTION_LABELS}
_CONTENT = {key: re.compile(pattern, re.I) for key, pattern in _CONTENT_LABELS}
_DIMENSIONS = tuple(_SECTION)


def _base(status: str, reason: str) -> dict:
    return {
        "status": status,
        "reason": reason,
        "advisory_only": True,
        "authorization": "not_evaluated",
        "classification": "not_evaluated",
        "observed_dimensions": [],
        "review_next": [],
    }


def _units(text: str) -> list[str]:
    return [match.casefold() for match in _WORD.findall(text)]


def _sections(lines: list[str]) -> list[tuple[str, list[str]]]:
    groups: list[tuple[str, list[str]]] = [("", [])]
    for line in lines:
        heading = _HEADING.match(line)
        if heading:
            groups.append((heading.group(1), []))
        elif line.strip():
            groups[-1][1].append(line.strip())
    return groups


def review_document_text(text: str) -> dict:
    """Characterize plain prose structure; never assign or revise a skill tier."""
    if len(text.encode("utf-8")) > MAX_DOCUMENT_BYTES:
        return _base("unavailable", "document_too_large")
    if not text.strip():
        return _base("empty", "no_prose")
    if "\0" in text:
        return _base("unavailable", "invalid_text")
    lines = text.splitlines()
    # Exclude metadata from substance and don't try to interpret fenced code.
    if lines and lines[0].strip() == "---":
        end = next((i for i in range(1, len(lines)) if lines[i].strip() in {"---", "..."}), None)
        if end is None:
            return _base("not_applicable", "metadata_without_body")
        lines = lines[end + 1:]
    if any(_FENCE.match(line) for line in lines):
        return _base("not_applicable", "mixed_prose_and_code")

    dimensions: set[str] = set()
    unique_statements: set[tuple[str, ...]] = set()
    count = 0
    units_count = 0
    for title, section_lines in _sections(lines):
        nontrivial: list[str] = []
        unique_items: set[tuple[str, ...]] = set()
        for line in section_lines:
            parts = re.split(r"[.!?。！？]+\s*", _LIST.sub("", line))
            for part in parts:
                units = tuple(_units(part))
                if len(units) < 5:
                    continue
                count += 1
                if units in unique_statements:
                    continue
                unique_statements.add(units)
                units_count += len(units)
                nontrivial.append(part)
                if _LIST.match(line):
                    unique_items.add(units)
        if not nontrivial:
            continue
        # Heading alone is not evidence. Inspect the corresponding substantive
        # text (or unstructured body); this deliberately handles plain prose too.
        body = " ".join(nontrivial)
        body_units = len(_units(body))
        for key in _DIMENSIONS:
            if _CONTENT[key].search(body) or (body_units >= 12 and _SECTION[key].search(title)):
                dimensions.add(key)
        if len(unique_items) >= 3:
            dimensions.add("procedure")

    if not any(line.strip() for line in lines):
        return _base("empty", "no_prose")
    repeated = count >= 4 and 2 * len(unique_statements) <= count
    sufficiently_developed = (
        len(unique_statements) >= 4
        and units_count >= 42
        and len(dimensions) >= 3
        and bool(dimensions & {"procedure", "explanation", "examples"})
        and bool(dimensions & {"verification", "limitations", "examples"})
        and not repeated
    )
    review = _base("reviewed", "editorial_observation")
    review["classification"] = (
        "potentially_substantive" if sufficiently_developed
        else "needs_development" if dimensions and not repeated
        else "insufficient_evidence"
    )
    review["observed_dimensions"] = [key for key in _DIMENSIONS if key in dimensions]
    review["review_next"] = [key for key in _DIMENSIONS if key not in dimensions]
    if repeated:
        review["review_next"].append("reduce_repetition")
    review["review_next"].append("manually_verify_facts_and_applicability")
    return review


def review_document(path: Path) -> dict:
    """Review a bounded local text file without following document references."""
    # Reject explicit network-share syntax; the operator must supply a local file.
    if str(path).startswith(("//", "\\")):
        return _base("unavailable", "nonlocal_path")
    if path.suffix.lower() not in {".md", ".txt"}:
        return _base("not_applicable", "unsupported_file_type")
    try:
        # Explicit file input only, no directory walk or automatic discovery.
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 1024)):
            return _base("unavailable", "not_regular_file")
        if info.st_size > MAX_DOCUMENT_BYTES:
            return _base("unavailable", "document_too_large")
        with path.open("rb") as fh:
            raw = fh.read(MAX_DOCUMENT_BYTES + 1)
    except (OSError, ValueError):
        return _base("unavailable", "file_unavailable")
    if len(raw) > MAX_DOCUMENT_BYTES:
        return _base("unavailable", "document_too_large")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return _base("unavailable", "invalid_text")
    return review_document_text(text)
