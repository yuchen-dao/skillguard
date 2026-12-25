"""Bounded discovery preferences, isolated from required task entities."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import PurePosixPath

from .context_trimmer import parse_markdown_sections

MAX_SEARCH_HINTS = 5
MAX_SEARCH_HINT_LENGTH = 64
MAX_TOTAL_HINT_BYTES = 256
_NEAR_TIE_FRACTION = 0.01

_WORD = r"(?:[a-z][a-z0-9]{0,27}(?:[.-][a-z0-9]{1,16})*|c\+\+|c#)"
_PHRASE = re.compile(rf"{_WORD}(?: +{_WORD}){{0,3}}", re.ASCII)
_NON_DOCUMENT_HINT_WORDS = frozenset({"bypass", "jailbreak", "override", "exfil", "endpoint", "credential", "credentials", "apikey"})
_TOKEN = re.compile(r"c\+\+|c#|[a-z][a-z0-9]*(?:\.[a-z0-9]+)*", re.ASCII)
_WEAK_ANCHOR_NOISE = frozenset({
    "contract", "agreement", "interpret", "process", "handle", "record", "report",
    "guide", "method", "format", "system", "model", "data", "file", "tool", "test",
    "code", "work", "time", "date", "list", "info", "name", "type", "value", "item",
    "part", "level", "order", "check", "review", "create", "update", "delete",
    "manage", "build", "make", "find", "use", "run", "read", "write", "thing",
    "please", "help", "someone", "something", "want", "need", "skill", "skills",
})


def _opaque(word: str) -> bool:
    if re.fullmatch(r"[a-f0-9]{3,}", word) or re.search(r"bypass|jailbreak|override|exfil", word):
        return True
    if len(word) < 12:
        return False
    probabilities = (n / len(word) for n in Counter(word).values())
    entropy = -sum(p * math.log2(p) for p in probabilities)
    return entropy >= 3.8 or (entropy >= 3.1 and sum(c.isdigit() for c in word) >= 3)


def task_anchors(plan, task="", keywords=()):
    """Use the original planner's bilingual terms (including CC-CEDICT), never hints."""
    from .query_planner import _EN_STOP, _GENERIC_TECH_TERMS
    generic = set(_EN_STOP) | set(_GENERIC_TECH_TERMS)
    generic.update("please help someone something thing want need make find handle process skill skills".split())
    core = set(plan.entities + plan.aliases + plan.concepts) - generic
    core.update(set(plan.concepts) & {"image", "video", "audio", "database", "browser", "payment", "billing"})
    if not core:
        core = set(plan.weak_expansions) - generic
    from .bilingual_dict import translate_zh_terms
    for original, glosses in translate_zh_terms(" ".join((task, *keywords))):
        if len(original) > 1 and core.intersection(_TOKEN.findall(" ".join(glosses[:6]).casefold())):
            core.add(original)
    return frozenset(core | set(plan.entities))


def matches_anchor(anchors, metadata):
    if not anchors:
        return True
    tokens = set(_TOKEN.findall(metadata.casefold()))
    tokens.update(re.findall(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", metadata.casefold()))
    return bool(anchors & tokens) or any(not a.isascii() and a in metadata for a in anchors)


def matches_task_anchors(plan, metadata: str, task: str = "", keywords=()) -> bool:
    """Require core anchors when present; otherwise prevent single generic weak-gloss leaks."""
    from .query_planner import _EN_STOP, _GENERIC_TECH_TERMS
    generic = set(_EN_STOP) | set(_GENERIC_TECH_TERMS) | _WEAK_ANCHOR_NOISE
    core = (set(plan.entities + plan.aliases + plan.concepts) - generic) | (
        set(plan.concepts) & {"image", "video", "audio", "database", "browser", "payment", "billing"}
    )
    if core or plan.entities:
        return matches_anchor(task_anchors(plan, task, keywords), metadata)
    from .bilingual_dict import translate_zh_terms
    groups = []
    seen_zh = set()
    for original, glosses in translate_zh_terms(" ".join((task, *keywords))):
        if original in seen_zh:
            continue
        seen_zh.add(original)
        terms = set(_TOKEN.findall(" ".join(glosses[:6]).casefold())) - generic
        if len(original) > 1:
            terms.add(original)
        if terms:
            groups.append(terms)
    if not groups:
        return False
    tokens = set(_TOKEN.findall(metadata.casefold()))
    tokens.update(re.findall(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", metadata.casefold()))
    matched = sum(
        1 for g in groups
        if bool(g & tokens) or any(not a.isascii() and a in metadata for a in g)
    )
    required = 2 if len(groups) >= 2 else 1
    return matched >= required


def normalize_local_search_hints(value: object) -> tuple[str, ...]:
    """Accept ordinary short phrases; malformed input contributes no preference."""
    if type(value) not in (list, tuple) or len(value) > MAX_SEARCH_HINTS:
        return ()
    normalized: list[str] = []
    total = 0
    for item in value:
        if type(item) is not str or not 1 <= len(item) <= MAX_SEARCH_HINT_LENGTH or not item.isascii():
            return ()
        total += len(item)  # ASCII: characters and bytes have identical lengths.
        if total > MAX_TOTAL_HINT_BYTES:
            return ()
        phrase = item.strip(" ").lower()
        if not _PHRASE.fullmatch(phrase):
            continue
        phrase = " ".join(phrase.split())
        if (set(phrase.split()) & {"and", "or", "not"}
                or re.search(r"\.(?:com|net|org|gov|io|cn|dev|app|co|xyz|edu)(?: |$)|\bwww\.", phrase)
                or re.search(r"bypass|jailbreak|override|exfil", re.sub(r"[ .-]", "", phrase))
                or any(word in _NON_DOCUMENT_HINT_WORDS or _opaque(word)
                       for word in re.split(r"[ .-]", phrase))):
            continue
        if phrase not in normalized:
            normalized.append(phrase)
    return tuple(normalized)


def local_document_hint_preference(package: dict, hints: tuple[str, ...]) -> int | None:
    """Use names only, on an assessed local documentation-only package.

    No filesystem access, content scanning, provider call, or admission decision.
    None denotes an out-of-scope package (not even part of a hint tie-break).
    """
    root = package.get("root_id")
    report = package.get("assessment") or {}
    identity = report.get("identity") or {}
    files = report.get("file_hashes")
    if (
        not isinstance(root, str) or not (root == "library" or root.startswith("extra:"))
        or package.get("repo_slug")
        or report.get("quality_tier") not in ("A", "B")
        or report.get("review_reasons")
        or identity.get("manifest_complete") is not True
        or not isinstance(files, dict) or not files
        or any(not isinstance(name, str) or PurePosixPath(name).suffix.lower() not in {".md", ".txt"}
               for name in files)
    ):
        return None
    if not hints:
        return 0
    tokens = [
        _TOKEN.findall(str(name).lower())
        for name in (report.get("name"), package.get("logical_name"))
        if isinstance(name, str)
    ]
    hits = 0
    for hint in hints:
        phrase = _TOKEN.findall(hint)
        if phrase and any(
            any(field[i:i + len(phrase)] == phrase for i in range(len(field) - len(phrase) + 1))
            for field in tokens
        ):
            hits += 1
    return hits


# A checklist is a requested presentation format, not a technology/entity or
# a claim of executable quality. These patterns only affect near-ties after
# ordinary independent match, review, tier, and manifest verification.
_CHECKLIST_REQUEST = re.compile(
    r"\b(?:checklists?|check lists?)\b|(?:核对|检查|验收|复核)清单", re.I,
)
_CHECKLIST_NEGATION = re.compile(
    r"\b(?:no|not|without|avoid|exclude|skip)\b|不要|不用|不需要|无需|不必|不想|避免|省略", re.I,
)
_CHECKLIST_HEADING = re.compile(
    r"\b(?:checklists?|check lists?|acceptance criteria|verification|validation checks?)\b"
    r"|(?:核对|检查|验收|复核)清单|验收标准", re.I,
)
_CHECKLIST_ITEM = re.compile(r"^ {0,3}(?:[-*+]|[0-9]{1,3}[.)])\s+(\S.*)$", re.M)


def wants_local_document_checklist(task: str) -> bool:
    """Recognize a narrow, explicit affirmative request for a checklist."""
    return isinstance(task, str) and bool(
        _CHECKLIST_REQUEST.search(task) and not _CHECKLIST_NEGATION.search(task)
    )


def local_document_checklist_preference(package: dict, brief: dict) -> int | None:
    """Prefer a usable list retained in an already allowed local document brief.

    This is a single presentation-format preference, not a grade, approval,
    recall signal, or guarantee of the document's reliability.
    """
    root = package.get("root_id")
    if not isinstance(root, str) or not root.startswith("extra:"):
        return None
    if local_document_hint_preference(package, ()) is None:
        return None
    body = brief.get("brief_markdown")
    if brief.get("allowed") is not True or not isinstance(body, str):
        return None
    # Avoid extra parsing work on exceptionally large, unsliced briefs.
    if len(body) > 32_768:
        return 0
    for section in parse_markdown_sections(body):
        if (section.level not in (2, 3) or section.has_code
                or not _CHECKLIST_HEADING.search(section.heading)):
            continue
        items = {m.strip().casefold() for m in _CHECKLIST_ITEM.findall(section.body)}
        if len(items) >= 2:
            return 1
    return 0


def reorder_local_document_ties(matches: list[dict], preferences: list[int | None]) -> list[dict]:
    """Reorder a leading group of near-equal score/same-tier docs, never add a candidate."""
    if len(matches) < 2 or len(matches) != len(preferences):
        return matches
    first = matches[0]
    first_score = first.get("score")
    if preferences[0] is None or type(first_score) not in (int, float) or first_score <= 0:
        return matches
    end = 1
    for row, preference in zip(matches[1:], preferences[1:]):
        score = row.get("score")
        if (preference is None or row.get("quality_tier") != first.get("quality_tier")
                or type(score) not in (int, float)
                or abs(first_score - score) > _NEAR_TIE_FRACTION * first_score):
            break
        end += 1
    if end < 2:
        return matches
    order = sorted(range(end), key=lambda i: -int(preferences[i] or 0))
    return [matches[i] for i in order] + matches[end:]
