"""Ordinary repository metadata relevance, separate from trust and admission."""
from __future__ import annotations

import re

_INTERNAL_ROOTS = (
    (".github", "skills"),
    (".github", "agents"),
    (".gitlab",),
    (".circleci",),
    (".buildkite",),
)

_MAINTENANCE_INTENT = re.compile(
    r"\b(?:github actions|release workflow|bump version|release maintenance|"
    r"maintain(?:ing)? (?:the )?(?:ci|release) workflow)\b",
    re.IGNORECASE,
)


def is_repository_internal_prefix(prefix: str) -> bool:
    """Classify explicitly named repository-root administrative directories."""
    parts = tuple(str(prefix or "").strip("/").casefold().split("/"))
    return any(parts[:len(root)] == root for root in _INTERNAL_ROOTS)


def repository_metadata_allowed(prefix: str, task: str, keywords=(), *, owner="", repo="") -> bool:
    if not is_repository_internal_prefix(prefix):
        return True
    query = " ".join((task, *keywords))
    if _MAINTENANCE_INTENT.search(query):
        return True
    if owner and repo:
        slug = re.escape(f"{owner}/{repo}")
        if re.search(r"(?<![\w./-])" + slug + r"(?![\w./-])", query, re.IGNORECASE):
            return True
    return False
