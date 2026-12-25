"""Live GitHub Agent Skill discovery, snapshot search, and concurrent quarantined multi-file downloader."""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import contextlib
import gzip
import hashlib
from dataclasses import dataclass, replace
from email.utils import parsedate_to_datetime
import io
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import lzma
import zlib

from .bilingual_dict import translate_zh_to_english_query
from .discovery_index import DiscoveryIndex, scanner_ruleset_hash
from .fts_store import FTSCandidate, LocalFTSStore, record_from_snapshot_entry
from .shard_syncer import (
    DEFAULT_MANIFEST_URL,
    LocalSignedSnapshot,
    ShardedIndexSyncer,
    load_local_signed_snapshot,
)
from .local_search_hints import matches_task_anchors, normalize_local_search_hints
from .query_planner import (
    QueryPlan, _EN_STOP, _GENERIC_TECH_TERMS, _has_alpha_and_not_pure_number, build_query_plan, read_skill_text,
    offline_reporting_metadata_plan,
)
from .engine import assess_skill, parse_frontmatter
from .repository_metadata import repository_metadata_allowed
from .integrity import (
    atomic_replace_directory_with_provenance,
    build_package_manifest,
    extract_logical_skill_name,
    file_lock,
    get_unverified_display_metadata,
    get_verified_provenance,
    is_valid_sha256_hex,
    normalized_lock_key,
    validate_ancestor_chain,
)
from .http_client import DiskHTTPCache, RequestBudget, github_resource
from .semantic_provider import SemanticPlanner, SemanticProvider, semantic_status
from .paths import enforce_cache_quota, resolve_asset_path
from .retriever import _light_en_stem, select_candidates

DEFAULT_SKILL_HUBS: tuple[str, ...] = (
    "anthropics/skills",
    "vercel-labs/agent-skills",
    "expo/skills",
    "huggingface/skills",
    "K-Dense-AI/claude-scientific-skills",
)


_SECONDARY_FRAMEWORK_TERMS = frozenset({
    "react", "python", "typescript", "javascript", "node", "nodejs", "js", "ts", "yaml", "json", "sql", "postgres", "postgresql",
})
_UMBRELLA_LEAF_TERMS = frozenset({
    "example", "examples", "sample", "samples", "template", "templates",
    "starter", "starters", "demo", "demos", "cookbook", "showcase", "playground",
})
_PLATFORM_PREFIX_TOKENS = frozenset({
    "expo", "eas", "vercel", "nextjs", "huggingface", "anthropic", "claude",
    "flutter", "swift", "ios", "android", "react-native",
})

_MAX_FILES_PER_SKILL = 35
_MAX_BYTES_PER_FILE = 512_000
_MAX_ARCHIVE_BYTES = 25_000_000
_PROVENANCE_TTL_SECONDS = 86_400
_ALLOWED_SUBDIRS = ("scripts/", "references/", "rules/", "templates/", "examples/", "evals/", "configs/", "assets/", "tests/")
_ALLOWED_CODE_DOC_EXTS = (
    ".py", ".sh", ".bash", ".zsh", ".ps1", ".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx", ".jsx",
    ".md", ".json", ".yaml", ".yml", ".toml",
)
_EXEC_EXTS = (".py", ".sh", ".bash", ".zsh", ".ps1", ".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx", ".jsx")
_TOP_META_NAMES = frozenset({
    "SKILL.md", "LICENSE", "LICENSE.md", "LICENSE.txt",
    "requirements.txt", "pyproject.toml", "package.json",
})
_DOC_REL_REF_RE = re.compile(
    r"(?:scripts|references|assets|rules|templates|examples|evals|prompts|configs|tests)/[\w./-]+\.[\w]+"
)


def is_required_file(rel: str, document: str = "") -> bool:
    script_exts = _EXEC_EXTS + (".cmd", ".bat", ".cts", ".rb", ".pl", ".php", ".lua", ".go", ".rs")
    path = rel.replace("\\", "/").casefold()
    name = path.rsplit("/", 1)[-1]
    if not name or path in urllib.parse.unquote(document).replace("\\", "/").casefold() or ".." in path.split("/"):
        return True
    if (name in {"makefile", "dockerfile", "gemfile", "procfile", "config", "rakefile"}
            or name.startswith((".", "requirements", "config.", "setup."))
            or name.endswith(script_exts + (".jsonc", ".json5", ".yml.in", ".config", ".yaml", ".yml", ".toml", ".json", ".ini", ".cfg", ".conf",
                                            ".xml", ".properties", ".env", ".lock", ".exe", ".vbs", ".psm1"))):
        return True
    return not (name in {"license", "changelog.md", "contributing.md"} or name.startswith("license.")
                or name.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico"))
                or path.startswith("assets/"))


def _bound_commit(provenance):
    p = provenance or {}
    sha = p.get("commit_sha")
    if p.get("commit_bound") is True and isinstance(sha, str) and re.fullmatch(r"[0-9a-fA-F]{40}", sha):
        return sha.lower()
    return None


def evaluate_fetch_coverage(provenance, *, doc_text=""):
    p = provenance or {}
    if (p.get("inventory_complete") is not True or p.get("enumeration_complete") is not True
            or not _bound_commit(p)):
        return {"status": "unknown", "reasons": ["missing_or_unbound_inventory_evidence"]}
    skipped = p.get("skipped_files") or []
    if not isinstance(skipped, list) or any(not isinstance(f, str) for f in skipped):
        return {"status": "unknown", "reasons": ["invalid_inventory"]}
    required = [f for f in skipped if is_required_file(f, doc_text)]
    if required or p.get("skipped_required"):
        return {"status": "required_missing", "reasons": required or ["skipped_required"]}
    remote, local = p.get("remote_file_count"), p.get("downloaded_file_count")
    if remote is not None or local is not None:
        if not (type(remote) is int and type(local) is int and local > 0 and remote == local + len(skipped)):
            return {"status": "unknown", "reasons": ["inventory_count_mismatch"]}
    if skipped:
        return {"status": "optional_missing", "reasons": list(skipped)}
    if p.get("partial_fetch"):
        return {"status": "unknown", "reasons": ["missing_fetch_evidence"]}
    return {"status": "complete", "reasons": []}


def fetch_admissible(provenance, folder=None):
    doc = ""
    if folder and (provenance or {}).get("skipped_files"):
        path = Path(folder)
        try:
            doc = (path / "SKILL.md" if path.is_dir() else path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
    return evaluate_fetch_coverage(provenance, doc_text=doc)["status"] in {"complete", "optional_missing"}


_COVERAGE_KEYS = ("inventory_complete", "enumeration_complete", "commit_bound", "repo_tree_truncated", "commit_sha", "tree_truncated", "remote_file_count", "downloaded_file_count", "partial_fetch", "skipped_files", "skipped_required")


def is_online_provenance(record):
    return bool(record and (record.get("source_kind") == "online_github"
                            or record.get("source_type") == "github"
                            or "source_repo" in record or "source_url" in record
                            or any(key in record for key in _COVERAGE_KEYS)))


_TREE_TTL_SECONDS = 3600


class _RepoTree(list):
    """Carry inventory origin without adding fields to GitHub blob records."""

    def __init__(self, items=(), *, truncated=False, snapshot=False):
        super().__init__(items)
        self.truncated = truncated
        self.snapshot = snapshot


@dataclass(frozen=True)
class LocalInventoryResult:
    downloaded_count: int = 0
    remote_files: tuple[str, ...] = ()
    enumeration_complete: bool = False
    commit_bound: bool = False
    commit_sha: str = ""
    reason: str = ""


def _inventory_result(result):
    """Legacy download counts and lists carry no proof of completeness."""
    if isinstance(result, LocalInventoryResult):
        return result
    count, files = result if isinstance(result, tuple) else (result, ())
    return LocalInventoryResult(int(count or 0), tuple(files or ()), reason="legacy_result")


def _belongs_to_skill(path, nested_prefixes):
    return not any(path.startswith(prefix) for prefix in nested_prefixes)


def collect_skill_rel_files(skill_prefix: str, tree: list[dict], *, include_all: bool = False) -> list[str]:
    """Collect safe candidate relative paths for a skill folder from a Git tree."""
    norm_prefix = skill_prefix.strip("/")
    prefix_slash = f"{norm_prefix}/" if norm_prefix else ""
    sub_prefixes = {
        other["path"][: -len("SKILL.md")]
        for other in tree
        if other.get("type") in (None, "blob")
        and other.get("path", "").endswith("/SKILL.md")
        and other["path"].startswith(prefix_slash)
        and other["path"] != f"{prefix_slash}SKILL.md"
    }
    skill_files: list[str] = []
    for item in tree:
        if item.get("type") not in (None, "blob") or not item.get("path"):
            continue
        p = item["path"]
        if prefix_slash and not p.startswith(prefix_slash):
            continue
        rel = p[len(prefix_slash) :] if prefix_slash else p
        parts = PurePosixPath(rel).parts
        if not rel or ".." in parts or rel.startswith("/"):
            continue
        if not _belongs_to_skill(p, sub_prefixes):
            continue
        is_allowed_asset = rel.startswith(_ALLOWED_SUBDIRS) or rel.endswith(_ALLOWED_CODE_DOC_EXTS)
        if include_all or ((rel in _TOP_META_NAMES or is_allowed_asset) and int(item.get("size") or 0) <= _MAX_BYTES_PER_FILE):
            skill_files.append(rel)
    return skill_files


def prioritize_skill_files(rel_files: list[str], doc_text: str = "", cap: int = _MAX_FILES_PER_SKILL) -> list[str]:
    """Rank SKILL.md, explicitly referenced paths, shallow scripts, and references ahead of deep schemas."""
    referenced = set(_DOC_REL_REF_RE.findall(doc_text)) if doc_text else set()

    def _rank(rel: str) -> tuple[int, int, str]:
        if rel == "SKILL.md":
            bucket = 0
        elif rel in referenced:
            bucket = 1
        elif rel.startswith("scripts/") and rel.count("/") <= 2 and rel.endswith(_EXEC_EXTS):
            bucket = 2
        elif rel.startswith(("references/", "tests/", "evals/", "rules/")):
            bucket = 3
        elif rel in _TOP_META_NAMES or (rel.startswith("assets/") and rel.count("/") <= 2):
            bucket = 4
        else:
            bucket = 5
        return (bucket, rel.count("/"), rel)

    ordered = sorted(dict.fromkeys(rel_files), key=_rank)
    return ordered[:cap]


def default_public_index_path() -> Path | None:
    """Resolve user-updated snapshot in ~/.skillguard/ or package-bundled data/public_skill_index.json.gz."""
    from .paths import resolve_asset_path

    candidates = [
        Path(os.environ["SKILLGUARD_HOME"]) / "public_skill_index.json.gz" if os.environ.get("SKILLGUARD_HOME") else None,
        Path.home() / ".skillguard" / "public_skill_index.json.gz",
        Path(__file__).resolve().parent.parent / "data" / "public_skill_index.json.gz",
    ]
    for cand in candidates:
        if cand is not None and cand.is_file():
            return cand
    try:
        bundled = resolve_asset_path("data/public_skill_index.json.gz")
        if bundled.is_file():
            return bundled
    except FileNotFoundError:
        pass
    return None


def _prefix_priority(prefix: str) -> tuple[int, str]:
    p = prefix.strip("/")
    if "/legacy/" in f"/{p}/":
        return (3, p)
    if p.startswith("skills/") or "/skills/" in f"/{p}/":
        return (0, p)
    if ".claude/" in f"/{p}/" or "mcp-skills/review/" in p:
        return (2, p)
    return (1, p)


def _extract_query_components(task: str, keywords: tuple[str, ...] = (), *, plan=None) -> tuple[list[str], list[str]]:
    plan = plan or build_query_plan(task, keywords, translate=translate_zh_to_english_query)
    core = [t for t in (*plan.entities, *plan.concepts, *plan.weak_expansions) if _has_alpha_and_not_pure_number(t)]
    aliases = [t for t in (*plan.aliases, *plan.related_terms) if _has_alpha_and_not_pure_number(t)]
    return core, aliases


def _metadata_text(entry):
    headings = entry.get("headings") or []
    return "\n".join((
        str(entry.get("name") or ""), str(entry.get("leaf") or PurePosixPath(entry.get("prefix") or "").name),
        str(entry.get("description") or ""), headings if isinstance(headings, str) else "\n".join(headings),
    ))


def _snapshot_target(entry, score):
    owner = str(entry["owner"])
    repo = str(entry["repo"])
    sha = str(entry.get("commit_sha") or "")
    branch = sha.lower() if re.fullmatch(r"[0-9a-fA-F]{40}", sha) else str(entry.get("branch") or "main")
    prefix = str(entry.get("prefix") or "")
    prefix_slash = f"{prefix.strip('/')}/" if prefix.strip("/") else ""
    rel_files = entry.get("files") or ["SKILL.md"]
    synthetic_tree = _RepoTree(
        ({"type": "blob", "path": f"{prefix_slash}{r}", "size": 1} for r in rel_files),
        snapshot=True, truncated=bool(entry.get("repo_tree_truncated") or entry.get("tree_truncated")),
    )
    return score, owner, repo, branch, prefix, synthetic_tree


def _hint_snapshot_hits(snapshot, hints, plan, existing, limit, task="", keywords=()):
    """Fill remaining slots only. A hint never contributes to ordinary ranking."""
    if not hints or len(existing) >= limit:
        return []
    seen = {(t[1], t[2], t[4]) for t in existing}
    extra = []
    for row in snapshot.get("skills") or []:
        key = (row.get("owner"), row.get("repo"), row.get("prefix") or "")
        if key in seen:
            continue
        metadata = f"{_metadata_text(row)} {row.get('slug', '')} {row.get('tags', '')}"
        if not matches_task_anchors(plan, metadata, task, keywords):
            continue
        # CC-CEDICT-only queries have no required entity. Their concept list
        # is empty, so plan.accepts would reject even an exact gloss match.
        if plan.entities and not plan.accepts(metadata):
            continue
        folded = metadata.casefold()
        if not any(re.search(r"(?<![a-z0-9])" + re.escape(h) + r"(?![a-z0-9])", folded) for h in hints):
            continue
        seen.add(key)
        extra.append(_snapshot_target(row, 1.0))
        if len(extra) + len(existing) >= limit:
            break
    return extra


def _is_strong_snapshot_match(
    cand: dict,
    primary_anchors: list[str],
    query_tokens: set[str],
    plan: QueryPlan | None = None,
) -> bool:
    """Return True only if snapshot hit cleanly covers a primary anchor and isn't an umbrella/foreign-platform container."""
    if not primary_anchors or (plan and not plan.accepts(_metadata_text(cand))):
        return False
    anchor = primary_anchors[0].casefold()
    raw_path = str(cand.get("path") or "")
    path_leaf = PurePosixPath(raw_path).parent.name if raw_path.endswith("/SKILL.md") else ""
    leaf = str(cand.get("leaf") or cand.get("name") or path_leaf or "").casefold()
    leaf_tokens = set(_split_subtokens(leaf))
    meta_tokens = set(_split_subtokens(
        f"{cand.get('name', '')} {leaf} {cand.get('description', '')} {cand.get('headings', '')}"
    ))

    if plan and set(plan.aliases) & leaf_tokens:
        return True
    for a in primary_anchors:
        al = a.casefold()
        if al in leaf_tokens or (len(al) >= 4 and al in leaf):
            return True

    matched_prim = meta_tokens & {a.casefold() for a in primary_anchors}
    if anchor not in meta_tokens and len(matched_prim) < min(2, len(primary_anchors)):
        return False

    is_umbrella = bool(leaf_tokens & _UMBRELLA_LEAF_TERMS)
    foreign_platforms = (leaf_tokens & _PLATFORM_PREFIX_TOKENS) - query_tokens
    if is_umbrella or foreign_platforms:
        return False
    return True


def _live_entity_anchors(plan, repo, leaf, raw):
    groups = [plan.equivalents(t) for t in plan.required_entities]
    groups.extend(
        set().union(*(plan.equivalents(t) for t in g))
        for g in getattr(plan, "optional_entity_groups", ())
    )
    if not groups:
        return True
    name = str(parse_frontmatter(raw).get("name") or "")
    body = re.sub(r"\A\ufeff?---[ \t]*\r?\n.*?^---[ \t]*\r?$", "", raw, count=1, flags=re.M | re.S)
    body = re.sub(r"(?ms)^ {0,3}(\x60{3,}|~{3,}).*?^\1[ \t]*$", "", body)
    headings = re.findall(r"(?m)^ {0,3}#[ \t]+(.+)$", body)
    title = " ".join([repo, leaf, name, *headings]).casefold()
    prose = "\n".join(line for line in body.casefold().splitlines()
                      if not re.match(r"^\s*(?:[-*+]|\d+[.)]|[|#>])(?:\s|$)", line)
                      and line.count(",") < 2 and "|" not in line)
    def _term_anchored(term: str) -> bool:
        pattern = r"(?<![a-z0-9])(?:" + "|".join(map(re.escape, plan.equivalents(term))) + r")(?![a-z0-9])"
        return bool(re.search(pattern, title) or len(re.findall(pattern, prose)) >= 3)

    if plan.required_entities and not any(_term_anchored(t) for t in plan.required_entities):
        return False
    for group in getattr(plan, "optional_entity_groups", ()):
        if group and not any(_term_anchored(t) for t in group):
            return False
    return True


def _score_repo_metadata(repo: dict, anchor: str) -> tuple:
    """Rank GitHub repository search candidates prior to zip download."""
    full_name = str(repo.get("full_name") or "").casefold()
    owner, _, name = full_name.partition("/")
    desc = str(repo.get("description") or "").casefold()
    topics = {str(t).casefold() for t in (repo.get("topics") or [])}

    anchor_in_owner_or_name = int(bool(anchor) and (anchor in owner or anchor in name))
    skill_signal = int(
        any(k in name for k in ("skill", "skills", "claude", "agent"))
        or bool(topics & {"claude-skills", "agent-skills", "skills", "mcp", "claude-code"})
        or ("skill" in desc and ("agent" in desc or "claude" in desc))
    )
    not_archived = int(not repo.get("archived", False))
    size_kb = int(repo.get("size") or 0)
    is_compact = int(size_kb <= 5_000)
    stars = min(int(repo.get("stargazers_count") or 0), 5000)
    return (not_archived, anchor_in_owner_or_name, skill_signal, is_compact, stars)


_GH_CLI_TOKEN_CACHE: dict[str, object] = {"checked": False, "token": None}
_GH_CLI_TOKEN_LOCK = threading.Lock()


def _probe_github_token(*, force_refresh: bool = False) -> str | None:
    """Resolve GitHub token from env vars first, falling back to cached `gh auth token` CLI."""
    for var in ("SKILLGUARD_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"):
        val = os.environ.get(var, "").strip()
        if val:
            return val
    with _GH_CLI_TOKEN_LOCK:
        if not force_refresh and _GH_CLI_TOKEN_CACHE["checked"]:
            tok = _GH_CLI_TOKEN_CACHE["token"]
            return str(tok) if tok else None
        tok_val: str | None = None
        try:
            proc = subprocess.run(
                ["gh", "auth", "token"],
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                tok_val = proc.stdout.strip().splitlines()[0].strip()
        except (OSError, subprocess.SubprocessError):
            tok_val = None
        _GH_CLI_TOKEN_CACHE["checked"] = True
        _GH_CLI_TOKEN_CACHE["token"] = tok_val
        return tok_val


def build_github_queries(task: str, keywords: tuple[str, ...] = ()) -> list[str]:
    """Build concise technical English search queries from an English or Chinese task description."""
    plan = build_query_plan(task, keywords, translate=translate_zh_to_english_query)
    core = [*plan.entities, *(t for t in plan.concepts if t not in _EN_STOP and _has_alpha_and_not_pure_number(t))]
    aliases = list(plan.aliases)
    merged = list(dict.fromkeys([*core[:4], *aliases[:3], *core[4:]]))
    queries: list[str] = []
    if core:
        queries.append(" ".join(core[:5]))
    if aliases and core:
        alias_q = " ".join(list(dict.fromkeys([core[0], *aliases[:3], *core[1:3]]))[:5])
        if alias_q not in queries:
            queries.append(alias_q)
    if len(core) > 3:
        short_q = " ".join(core[:3])
        if short_q not in queries:
            queries.append(short_q)
    if not queries and merged:
        queries.append(" ".join(merged[:4]))
    return queries[:3]


def parse_github_target(repo_or_url: str) -> tuple[str, str, str | None, str | None] | None:
    """Parse 'owner/repo' or GitHub URL into (owner, repo, ref_or_none, subpath_or_none)."""
    s = repo_or_url.strip().rstrip("/")
    m_url = re.match(
        r"^https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/(?:tree|blob)/([^/]+)(?:/(.*))?)?$",
        s,
        re.I,
    )
    if m_url:
        return m_url[1], m_url[2], m_url[3], (m_url[4].strip("/") if m_url[4] else None)
    m_slug = re.fullmatch(r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", s)
    if m_slug:
        return m_slug[1], m_slug[2], None, None
    return None


def _safe_slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-")[:96] or "skill"


def _split_subtokens(text: str) -> list[str]:
    low = text.casefold()
    raw = re.findall(r"[a-z0-9][a-z0-9_-]*", low)
    out: list[str] = []
    for tok in raw:
        out.append(tok)
        if "-" in tok or "_" in tok:
            for part in re.split(r"[-_]+", tok):
                if len(part) >= 2:
                    out.append(part)
    return out


def _prefer_focused_a(rows: list[dict], plan: QueryPlan) -> None:
    """Prefer an equally focused grade A without admitting or creating a candidate."""
    if (len(rows) < 2 or rows[0].get("quality_tier") != "B"
            or len(plan.required_entities) != 1 or plan.optional_entity_groups):
        return
    anchor = plan.equivalents(plan.required_entities[0])
    concepts = set(plan.concepts)

    def facets(row):
        report = row.get("assessment") or {}
        if (row.get("quality_tier") != report.get("quality_tier")
                or row.get("review_reasons") or report.get("review_reasons")
                or report.get("impersonation_findings")
                or not fetch_admissible(row, row.get("abs_path"))):
            return None
        label = f"{row.get('logical_name') or ''} {report.get('name') or ''}"
        if not anchor.intersection(_split_subtokens(label)):
            return None
        purpose = (report.get("declared_tags") or {}).get("purpose") or ""
        headings = (report.get("context_profile") or {}).get("headings") or []
        titles = headings if isinstance(headings, str) else " ".join(map(str, headings))
        return concepts.intersection(_split_subtokens(f"{label} {purpose} {titles}"))

    baseline = facets(rows[0])
    if baseline is None or (concepts and not baseline):
        return
    for i, candidate in enumerate(rows[1:], 1):
        if candidate.get("quality_tier") == "A":
            covered = facets(candidate)
            if covered is not None and baseline <= covered:
                rows.insert(0, rows.pop(i))
                return


class OnlineSkillSearcher:
    """Searches compressed Skill index + live GitHub hubs/repos concurrently and downloads into quarantine."""

    def __init__(
        self,
        quarantine_dir: Path,
        *,
        hubs: tuple[str, ...] = DEFAULT_SKILL_HUBS,
        timeout: float = 10.0,
        index_path: Path | str | None = None,
        http_cache_dir: Path | str | None = None,
        budget: RequestBudget | None = None,
        http_get_json=None,
        http_get_bytes=None,
        signed_index_dir: Path | str | None = None,
        signed_index_public_key_file: Path | str | None = None,
        semantic_provider: SemanticProvider | None = None,
        shard_manifest_url: str | None = None,
        shard_public_key: str | None = None,
        shard_http_get=None,
    ) -> None:
        self.quarantine_dir = Path(quarantine_dir)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.discovery_index = DiscoveryIndex(self.quarantine_dir.parent / "state" / "discovered_index.json.gz")
        self.hubs = hubs
        self.timeout = timeout
        self._explicit_index_path = Path(index_path) if index_path else None
        # The local source is opt-in. Never contact a release host to enable it.
        self._signed_dir = signed_index_dir or os.getenv("SKILLGUARD_SIGNED_INDEX_DIR") or None
        self._signed_key_file = signed_index_public_key_file or os.getenv("SKILLGUARD_SIGNED_INDEX_PUBLIC_KEY_FILE") or None
        self._remote_signed_snapshot = LocalSignedSnapshot()
        self._shard_http_get = shard_http_get
        self._shard_syncer: ShardedIndexSyncer | None = None
        env_manifest = (os.getenv("SKILLGUARD_INDEX_MANIFEST_URL") or "").strip()
        env_sync_flag = (os.getenv("SKILLGUARD_INDEX_SYNC_ENABLED") or "").strip().casefold()
        sync_disabled = env_sync_flag in {"0", "off", "false", "disabled", "none"}
        manifest_disabled = sync_disabled or env_manifest.casefold() in {"0", "off", "false", "disabled", "none"}
        resolved_pub_key = (shard_public_key or os.getenv("SKILLGUARD_INDEX_PUBLIC_KEY") or "").strip()
        bundled_key_loaded = False
        if not resolved_pub_key and self._signed_key_file:
            try:
                kp = Path(self._signed_key_file)
                if kp.is_file() and not kp.is_symlink():
                    resolved_pub_key = kp.read_text(encoding="ascii", errors="strict").strip()
            except (OSError, UnicodeDecodeError, ValueError):
                resolved_pub_key = ""
        if not resolved_pub_key and not self._signed_key_file:
            try:
                bundled_key = resolve_asset_path("keys/index_signing.pub")
                if bundled_key and bundled_key.is_file() and not bundled_key.is_symlink():
                    resolved_pub_key = bundled_key.read_text(encoding="ascii", errors="strict").strip()
                    bundled_key_loaded = bool(resolved_pub_key.startswith("ssh-ed25519 "))
            except (OSError, UnicodeDecodeError, ValueError):
                resolved_pub_key = ""
        resolved_manifest_url = (
            shard_manifest_url
            or (env_manifest if (env_manifest and not manifest_disabled) else None)
            or (
                DEFAULT_MANIFEST_URL
                if (not manifest_disabled and (env_sync_flag == "1" or bundled_key_loaded))
                else None
            )
        )
        if (
            resolved_manifest_url
            and resolved_pub_key
            and resolved_pub_key.startswith("ssh-ed25519 ")
            and len(resolved_pub_key) <= 16384
        ):
            self._shard_syncer = ShardedIndexSyncer(
                self.quarantine_dir.parent / "state" / "signed_shards",
                manifest_url=resolved_manifest_url,
                pinned_public_key=resolved_pub_key,
                http_get=shard_http_get,
            )
        self._custom_http = (http_get_json is not None) or (http_get_bytes is not None)
        self.budget = budget or RequestBudget()
        self.semantic_planner = SemanticPlanner(semantic_provider)
        self._active_budget = None
        self._search_lock = threading.Lock()
        self._fts_lock = threading.Lock()
        self._fts_store = None
        self._fts_sources = None
        self._negative_cache = {}
        self._rate_lock = threading.Lock()
        self._disk_cache = (
            None
            if self._custom_http
            else DiskHTTPCache(
                Path(http_cache_dir) if http_cache_dir else self.quarantine_dir.parent / "http_cache",
                before_request=self._before_request,
                on_response=self._record_rate_limit_headers,
                on_error=self._note_http_error,
                on_http_error=self._handle_search_rate_limit,
            )
        )
        self._truncated_trees: set[str] = set()
        self._tree_cache: dict[str, tuple[float, str, list[dict]]] = {}
        self._resolved_commits: dict[tuple[str, str, str], tuple[float, str]] = {}
        self._commit_lock = threading.Lock()
        self._archive_locks: dict[str, threading.Lock] = {}
        self._archive_locks_guard = threading.Lock()
        self._oversized_archives: set[str] = set()
        self._index_cache: dict | None = None
        self._index_cache_path: Path | None = None
        self.blocked_until = {"search": 0.0, "core": 0.0}
        self._core_rate_limit_remaining: int = 60
        self._last_rate_limit_notice: str | None = None
        self._http_get_json = self._wrap_http(http_get_json) if http_get_json else self._default_get_json
        self._http_get_bytes = self._wrap_http(http_get_bytes) if http_get_bytes else self._default_get_bytes

    def _headers(self) -> dict[str, str]:
        hdrs = {"User-Agent": "SkillGuard-Plugin/1.2", "Accept": "application/vnd.github+json"}
        tok = _probe_github_token()
        if tok:
            hdrs["Authorization"] = f"Bearer {tok}"
        return hdrs

    @property
    def _search_rate_limit_until(self):
        return self.blocked_until["search"]

    def _before_request(self, url, timeout):
        resource = github_resource(url)
        if resource and time.time() < self.blocked_until[resource]:
            if self._active_budget:
                self._active_budget.note_rate_limit(resource)
            raise TimeoutError("GitHub rate limited")
        return self._active_budget.reserve(url, timeout) if self._active_budget else timeout

    def _wrap_http(self, getter):
        def request(url):
            self._before_request(url, self.timeout)
            try:
                return getter(url)
            except Exception as exc:
                self._note_http_error()
                self._handle_search_rate_limit(exc, url)
                raise
        return request

    def _note_http_error(self):
        if self._active_budget:
            self._active_budget.incomplete = True

    def _record_rate_limit_headers(self, url, hdrs, status=200, *, explicit_rate_limit=False):
        resource = github_resource(url)
        if not resource:
            return False
        headers = {str(k).casefold(): str(v) for k, v in hdrs.items()}
        try:
            remaining = int(headers.get("x-ratelimit-remaining", -1))
        except ValueError:
            remaining = -1
        if remaining >= 0 and resource == "core":
            self._core_rate_limit_remaining = remaining
        if not (status == 429 or remaining == 0 or
                (status == 403 and (bool(headers.get("retry-after")) or explicit_rate_limit))):
            return False
        now = time.time()
        deadlines = []
        for key in ("retry-after", "x-ratelimit-reset"):
            value = headers.get(key)
            if value:
                try:
                    deadlines.append(float(value) + (now if key == "retry-after" else 0))
                except ValueError:
                    try:
                        deadlines.append(parsedate_to_datetime(value).timestamp())
                    except (ValueError, TypeError, OverflowError):
                        pass
        with self._rate_lock:
            deadline = max((d for d in deadlines if d > now), default=now + 60)
            self.blocked_until[resource] = max(self.blocked_until[resource], deadline)
        if self._active_budget:
            self._active_budget.note_rate_limit(resource)
        self._last_rate_limit_notice = "GitHub rate limited. Using local snapshot."
        return True

    def _handle_search_rate_limit(self, exc, url="https://api.github.com/search/repositories"):
        resource = github_resource(url)
        if not resource:
            return False
        if time.time() < self.blocked_until[resource]:
            if self._active_budget:
                self._active_budget.note_rate_limit(resource)
            return True
        status = getattr(exc, "code", None)
        if status not in (403, 429):
            return False
        headers = getattr(exc, "headers", None) or {}
        if self._record_rate_limit_headers(url, headers, status):
            return True
        # A secondary GitHub limit may return 403 without Retry-After. Inspect only
        # the bounded JSON message locally; never return the response body.
        reason = getattr(exc, "reason", "")
        markers = ("api rate limit exceeded", "secondary rate limit")
        explicit = isinstance(reason, str) and any(m in reason.casefold() for m in markers)
        if not explicit and isinstance(exc, urllib.error.HTTPError):
            try:
                body = exc.read(8193)
                if len(body) <= 8192:
                    data = json.loads(body)
                    message = data.get("message") if isinstance(data, dict) else None
                    explicit = isinstance(message, str) and any(m in message.casefold() for m in markers)
            except Exception:
                pass
        return self._record_rate_limit_headers(url, headers, status, explicit_rate_limit=explicit)

    def _default_get_json(self, url: str) -> dict:
        assert self._disk_cache is not None
        ttl = min(3600, self.budget.negative_cache_ttl) if github_resource(url) == "search" else 21_600
        return self._disk_cache.get_json(url, headers=self._headers(), timeout=self.timeout, ttl_seconds=ttl)

    def _default_get_bytes(self, url: str) -> bytes:
        assert self._disk_cache is not None
        return self._disk_cache.get_bytes(
            url,
            headers={"User-Agent": "SkillGuard-Plugin/1.1"},
            timeout=self.timeout,
            ttl_seconds=43_200,
            max_bytes=_MAX_BYTES_PER_FILE + 1,
        )

    def _remember_discovery(self, owner, repo, branch, prefix, report, manifest):
        if report.get("quality_tier") not in ("A", "B") or report.get("review_reasons"):
            return
        try:
            if not re.fullmatch("[a-fA-F0-9]{40}", branch or ""):
                return
            self.discovery_index.upsert({
                "scanner_ruleset_hash": scanner_ruleset_hash(),
                "owner": owner, "repo": repo, "prefix": prefix,
                "commit_sha": branch.lower(),
                "branch": branch,
                "name": report.get("name") or PurePosixPath(prefix).name or repo,
                "description": report.get("declared_tags", {}).get("purpose") or "",
                "headings": report.get("context_profile", {}).get("headings") or [],
                "skill_md_sha256": manifest["file_hashes"].get("SKILL.md", ""),
                "files": manifest["files"],
            }, report["quality_tier"])
        except OSError:
            pass  # Local hints are optional on read-only or busy filesystems.

    def search_fts_index(self, task: str, keywords=(), limit: int = 20) -> list[FTSCandidate]:
        """Search local metadata without network access or persistent cache writes."""
        signed = self._local_signed_snapshot()
        return self._search_fts_sources(task, keywords, limit, self._discovery_sources(signed))

    def _search_fts_sources(self, task, keywords, limit, sources):
        plan = build_query_plan(task, keywords, translate=translate_zh_to_english_query)
        phrases = re.findall(r"[\u3400-\u9fff]+", " ".join((task, *keywords)))
        if phrases:
            plan = replace(plan, concepts=plan.concepts + tuple(phrases))
        with self._fts_lock:
            public, local = sources
            if self._fts_store is None:
                try:
                    self._fts_store = LocalFTSStore(":memory:")
                except sqlite3.Error:
                    self._fts_store = LocalFTSStore(force_python_fallback=True)
            if sources != self._fts_sources:
                records = [record_from_snapshot_entry(e) for e in (public or {}).get("skills", [])]
                records.extend(record_from_snapshot_entry(e, source_tier="local_discovered")
                               for e in local)
                self._fts_store.rebuild_from_shards(records)
                self._fts_sources = sources
            return self._fts_store.search(plan, limit)

    def _sync_remote_sharded_index(self) -> None:
        """Sync optional Ed25519-signed remote discovery shards (fail-closed, online only)."""
        if self._signed_dir or self._shard_syncer is None:
            return
        if self._custom_http and self._shard_http_get is None:
            return
        try:
            budget = self._active_budget
            if budget is not None:
                budget.reserve("shard-sync", 4.0)
            res = self._shard_syncer.sync_if_stale(ttl_seconds=21600, timeout_sec=4.0, budget=budget)
            if res.sig_mode == "ed25519_verified":
                snap = self._shard_syncer.load_verified_snapshot(budget=budget, deadline=self._snapshot_deadline())
                if budget is not None:
                    budget.reserve("shard-sync", 4.0)
                self._remote_signed_snapshot = (
                    snap if snap.status == "verified_metadata_only" else LocalSignedSnapshot()
                )
            else:
                self._remote_signed_snapshot = LocalSignedSnapshot()
        except Exception:
            self._remote_signed_snapshot = LocalSignedSnapshot()

    def _snapshot_deadline(self):
        budget = self._active_budget
        return budget.started + budget.max_wall_seconds if budget is not None else None

    def _local_signed_snapshot(self):
        if self._signed_dir:
            return load_local_signed_snapshot(self._signed_dir, self._signed_key_file, deadline=self._snapshot_deadline())
        if self._remote_signed_snapshot.status == "verified_metadata_only":
            return self._remote_signed_snapshot
        return LocalSignedSnapshot()

    def _discovery_sources(self, signed=None):
        public = self._load_public_index()
        signed = signed or LocalSignedSnapshot()
        def identity(row):
            return (str(row.get("owner", "")).casefold(), str(row.get("repo", "")).casefold(),
                    row.get("prefix") or "")
        def allowed(row):
            return (str(row.get("skill_md_sha256") or "").lower() not in signed.revoked_hashes
                    and identity(row) not in signed.revoked_identities)
        if signed.status == "verified_metadata_only":
            skills = {identity(row): row for row in (public or {}).get("skills", []) if allowed(row)}
            skills.update({identity(row): row for row in signed.rows})
            public = {**(public or {}), "skills": list(skills.values())}
        try:
            local = self.discovery_index.load(current_ruleset_hash=scanner_ruleset_hash())
        except OSError:
            local = []
        if not local:
            return public, []
        skills = (public or {}).get("skills") or []
        official = {identity(e) for e in skills}
        return public, [e for e in local if identity(e) not in official and allowed(e)]

    def _discovery_snapshot(self, task=None, keywords=(), max_candidates=5, signed=None):
        sources = self._discovery_sources(signed)
        public, local = sources
        if not local and (public is None or task is None):
            return public
        skills = [*((public or {}).get("skills") or []), *local]
        scores = {}
        if task is not None:
            try:
                if (
                    (signed is None or signed.status != "verified_metadata_only")
                    and not self._signed_dir
                    and not self._signed_key_file
                ):
                    matches = self.search_fts_index(task, keywords, limit=max(20, 4 * max_candidates))
                else:
                    matches = self._search_fts_sources(task, keywords, max(20, 4 * max_candidates), sources)
            except (sqlite3.Error, OSError, ValueError, TypeError):
                matches = []
            scores = {
                (h.record.owner.casefold(), h.record.repo.casefold(), h.record.prefix): h.s_norm
                for h in matches
            }
        return {**(public or {}), "skills": skills, "_fts_scores": scores}

    def _load_public_index(self) -> dict | None:
        if self._custom_http and self._explicit_index_path is None:
            return None
        path = self._explicit_index_path if self._explicit_index_path is not None else default_public_index_path()
        if path is None or not path.is_file():
            return None
        if self._index_cache is not None and self._index_cache_path == path:
            return self._index_cache
        try:
            with gzip.open(path, "rt", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("skills"), list):
                for hub_name, ok in (data.get("hub_archive_ok") or {}).items():
                    if ok is False:
                        self._oversized_archives.add(str(hub_name))
                self._index_cache = data
                self._index_cache_path = path
                return data
        except (OSError, ValueError):
            return None
        return None

    def _resolve_skill_subtree_inventory(self, owner, repo, ref, skill_prefix):
        """Resolve a scoped tree, never treating a tree object ID as a commit."""
        api = f"https://api.github.com/repos/{owner}/{repo}"
        if self._custom_http and self._http_get_json == self._default_get_json:
            return None
        try:
            if not re.fullmatch(r"[0-9a-fA-F]{40}", ref):
                key = (owner.lower(), repo.lower(), ref)
                with self._commit_lock:
                    now = time.time()
                    cached = self._resolved_commits.get(key)
                    if not cached or now - cached[0] >= _TREE_TTL_SECONDS:
                        meta = self._http_get_json(f"{api}/commits/{urllib.parse.quote(ref, safe='')}")
                        sha = meta.get("sha") if isinstance(meta, dict) else None
                        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
                            return None
                        self._resolved_commits[key] = (now, sha.lower())
                    ref = self._resolved_commits[key][1]
            scope = f"{ref}:{skill_prefix}" if skill_prefix else ref
            data = self._http_get_json(f"{api}/git/trees/{urllib.parse.quote(scope, safe=':')}?recursive=1")
            rows = data.get("tree")
            if data.get("truncated") is not False or not isinstance(rows, list) or len(rows) > 10000:
                return None
            tree = _RepoTree()
            seen = set()
            for item in rows:
                path = item["path"]
                if (not isinstance(path, str) or "\\" in path or set(path.split("/")) & {"", ".", ".."}
                        or path in seen or item["type"] not in {"blob", "tree"}):
                    return None
                seen.add(path)
                if item["type"] == "blob":
                    tree.append({**item, "path": f"{skill_prefix}/{path}" if skill_prefix else path})
            sha = data.get("commit_sha")
            if sha is not None and sha != "":
                if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
                    return None
                if ref.lower() != sha.lower():
                    return None
                ref = sha.lower()
            if "SKILL.md" not in collect_skill_rel_files(skill_prefix, tree):
                return None
            return ref, tree
        except Exception:
            return None

    def _get_repo_tree(self, owner: str, repo: str, ref: str | None = None) -> tuple[str, list[dict]]:
        cache_key = f"{owner}/{repo}@{ref or 'HEAD'}"
        now = time.time()
        cached = self._tree_cache.get(cache_key)
        if cached and (now - cached[0]) < _TREE_TTL_SECONDS:
            if cache_key in self._truncated_trees and self._active_budget:
                self._active_budget.incomplete = True
            return cached[1], cached[2]

        branch = ref
        if not branch:
            try:
                meta = self._http_get_json(f"https://api.github.com/repos/{owner}/{repo}")
                branch = str(meta.get("default_branch") or "main")
            except Exception:
                if self._active_budget:
                    self._active_budget.incomplete = True
                branch = "main"

        data = self._http_get_json(
            f"https://api.github.com/repos/{owner}/{repo}/git/trees/{urllib.parse.quote(branch)}?recursive=1"
        )
        if data.get("truncated") is not False:
            self._truncated_trees.add(cache_key)
            if self._active_budget:
                self._active_budget.incomplete = True
        else:
            self._truncated_trees.discard(cache_key)
        if not isinstance(data.get("tree"), list) and self._active_budget:
            self._active_budget.incomplete = True
        tree = _RepoTree(
            (item for item in data.get("tree", []) if item.get("type") == "blob" and item.get("path")),
            truncated=cache_key in self._truncated_trees,
        )
        self._tree_cache[cache_key] = (now, branch, tree)
        return branch, tree

    @staticmethod
    def _extract_skill_from_archive_bytes(
        archive_bytes: bytes,
        norm_prefix: str,
        dest_root: Path,
        *,
        expected_sha: str = "",
        return_inventory: bool = False,
    ) -> int | LocalInventoryResult:
        """Safely extract prioritized skill files from a GitHub repo archive enforcing zip-slip & size caps."""
        if not archive_bytes or len(archive_bytes) > _MAX_ARCHIVE_BYTES:
            return LocalInventoryResult(reason="archive_unavailable") if return_inventory else 0
        try:
            zf = zipfile.ZipFile(io.BytesIO(archive_bytes))
            synthetic_tree: list[dict] = []
            zip_map: dict[str, zipfile.ZipInfo] = {}
            with zf:
                roots = set()
                seen = set()
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    if ("/" not in info.filename or "\\" in info.filename
                            or info.filename.startswith("/") or ".." in PurePosixPath(info.filename).parts
                            or PurePosixPath(info.filename).as_posix() != info.filename):
                        if return_inventory:
                            raise ValueError("ambiguous archive path")
                        continue
                    repo_rel = info.filename.split("/", 1)[1]
                    if not repo_rel or repo_rel.startswith("/"):
                        continue
                    roots.add(info.filename.split("/", 1)[0])
                    if repo_rel.casefold() in seen:
                        raise ValueError("duplicate archive path")
                    seen.add(repo_rel.casefold())
                    synthetic_tree.append({"type": "blob", "path": repo_rel, "size": info.file_size})
                    zip_map[repo_rel] = info

                if len(roots) != 1:
                    raise ValueError("ambiguous archive root")
                sha = expected_sha.lower()
                bound = bool(re.fullmatch("[0-9a-f]{40}", sha)
                             and next(iter(roots)).lower().endswith("-" + sha)
                             and (not zf.comment or zf.comment.lower() == sha.encode("ascii")))
                if sha and not bound:
                    raise ValueError("archive revision mismatch")
                all_remote_files = collect_skill_rel_files(norm_prefix, synthetic_tree, include_all=True)
                skill_files = collect_skill_rel_files(norm_prefix, synthetic_tree)
                if "SKILL.md" not in skill_files:
                    return LocalInventoryResult(reason="archive_unavailable") if return_inventory else 0
                prefix_slash = f"{norm_prefix}/" if norm_prefix else ""
                md_info = zip_map.get(f"{prefix_slash}SKILL.md")
                if (
                    md_info is None
                    or md_info.file_size > _MAX_BYTES_PER_FILE
                    or ((md_info.external_attr >> 16) & 0o170000) == 0o120000
                ):
                    return LocalInventoryResult(reason="archive_unavailable") if return_inventory else 0
                doc_bytes = zf.read(md_info)
                if len(doc_bytes) > _MAX_BYTES_PER_FILE:
                    return LocalInventoryResult(reason="archive_unavailable") if return_inventory else 0
                doc_text = doc_bytes.decode("utf-8", errors="ignore")
                selected = prioritize_skill_files(skill_files, doc_text=doc_text, cap=_MAX_FILES_PER_SKILL)

                dest_resolved = dest_root.resolve()
                extracted = 0
                for rel in selected:
                    info = zip_map.get(f"{prefix_slash}{rel}")
                    if info is None:
                        continue
                    if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                        continue
                    blob = doc_bytes if rel == "SKILL.md" else zf.read(info)
                    if len(blob) > _MAX_BYTES_PER_FILE:
                        continue
                    out_path = (dest_root / rel).resolve()
                    if not out_path.is_relative_to(dest_resolved):
                        continue
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_path.write_bytes(blob)
                    extracted += 1
                return LocalInventoryResult(
                    extracted, tuple(all_remote_files), True, bound, sha,
                    "" if bound else "unbound_ref",
                ) if return_inventory else extracted
        except (zipfile.BadZipFile, KeyError, OSError, zlib.error, lzma.LZMAError, RuntimeError, NotImplementedError, ValueError, EOFError):
            return LocalInventoryResult(reason="archive_read_failed") if return_inventory else 0

    def _download_skill_from_codeload(
        self,
        owner: str,
        repo: str,
        branch: str,
        norm_prefix: str,
        dest_root: Path,
        *,
        return_inventory: bool = False,
    ) -> int | LocalInventoryResult:
        """Download a cached hub zip via codeload.github.com (single-flight per repo) and extract one skill."""
        if self._custom_http or self._disk_cache is None:
            return LocalInventoryResult(reason="archive_unavailable") if return_inventory else 0
        repo_key = f"{owner}/{repo}"
        if repo_key in self._oversized_archives:
            return LocalInventoryResult(reason="archive_unavailable") if return_inventory else 0
        is_sha = bool(re.fullmatch(r"[0-9a-fA-F]{40}", branch))
        url = (
            f"https://codeload.github.com/{owner}/{repo}/zip/{branch.lower()}"
            if is_sha
            else f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/{urllib.parse.quote(branch)}"
        )
        with self._archive_locks_guard:
            lock = self._archive_locks.setdefault(url, threading.Lock())
        with lock:
            if repo_key in self._oversized_archives:
                return LocalInventoryResult(reason="archive_unavailable") if return_inventory else 0
            try:
                archive_bytes = self._disk_cache.get_bytes(
                    url,
                    headers={"User-Agent": "SkillGuard-Plugin/1.1"},
                    timeout=25.0,
                    ttl_seconds=43_200,
                    max_bytes=_MAX_ARCHIVE_BYTES + 1,
                )
            except Exception:
                return LocalInventoryResult(reason="archive_unavailable") if return_inventory else 0
            if len(archive_bytes) > _MAX_ARCHIVE_BYTES:
                self._oversized_archives.add(repo_key)
                return LocalInventoryResult(reason="archive_unavailable") if return_inventory else 0
        return self._extract_skill_from_archive_bytes(
            archive_bytes, norm_prefix, dest_root, expected_sha=branch if is_sha else "",
            return_inventory=return_inventory
        )

    def _download_skill_from_git_sparse(
        self,
        owner: str,
        repo: str,
        branch: str,
        norm_prefix: str,
        dest_root: Path,
        *,
        return_inventory: bool = False,
    ) -> int | LocalInventoryResult:
        """Fetch only the target skill folder cleanly via blobless git sparse-checkout (no REST quota, fast on >25MB hubs)."""
        if self._custom_http or not norm_prefix:
            return LocalInventoryResult(reason="sparse_unavailable") if return_inventory else 0
        git_bin = shutil.which("git")
        if not git_bin:
            return LocalInventoryResult(reason="git_unavailable") if return_inventory else 0

        git_cfg: list[str] = []
        ca_file = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
        if ca_file and Path(ca_file).is_file():
            git_cfg = ["-c", "http.sslBackend=openssl", "-c", f"http.sslCAInfo={ca_file}"]

        is_sha = bool(re.fullmatch(r"[0-9a-fA-F]{40}", branch))
        repo_hash = hashlib.sha256(f"{owner}/{repo}@{branch}".encode("utf-8")).hexdigest()[:8]
        repo_cache_prefix = _safe_slug(f"{owner}__{repo}__{branch}")[:86].rstrip("_") or "repo"
        repo_cache = self.quarantine_dir.parent / "git_cache" / f"{repo_cache_prefix}__{repo_hash}"
        lock_key = f"git:{owner}/{repo}@{branch}"
        with self._archive_locks_guard:
            lock = self._archive_locks.setdefault(lock_key, threading.Lock())

        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        initializing = False
        with lock:
            try:
                if (repo_cache / ".git").is_dir():
                    try:
                        age = time.time() - (repo_cache / ".git").stat().st_mtime
                        if age > _PROVENANCE_TTL_SECONDS:
                            shutil.rmtree(repo_cache, ignore_errors=True)
                    except OSError:
                        pass

                initializing = not (repo_cache / ".git").is_dir()
                if initializing:
                    repo_cache.parent.mkdir(parents=True, exist_ok=True)
                    if repo_cache.exists():
                        shutil.rmtree(repo_cache, ignore_errors=True)
                    repo_cache.mkdir(parents=True, exist_ok=True)

                def run_git(*args, network=False):
                    result = subprocess.run(
                        [git_bin, *git_cfg, "-c", "core.autocrlf=false", "-C", str(repo_cache), *args],
                        capture_output=True, env=env,
                        timeout=self._before_request("git", 25) if network else 15,
                    )
                    if result.returncode != 0:
                        raise subprocess.CalledProcessError(result.returncode, args)
                    return result.stdout

                if initializing:
                    url = f"https://github.com/{owner}/{repo}.git"
                    if is_sha:
                        run_git("init", "-q")
                        run_git("remote", "add", "origin", url)
                        run_git("sparse-checkout", "init")
                        run_git("sparse-checkout", "set", norm_prefix)
                        run_git("fetch", "--depth", "1", "--filter=blob:none", "origin", branch.lower(), network=True)
                        run_git("checkout", "--detach", "FETCH_HEAD", network=True)
                    else:
                        run_git("clone", "--depth", "1", "--filter=blob:none", "--sparse",
                                "--branch", branch, url, ".", network=True)

                head = run_git("rev-parse", "HEAD").decode("ascii").strip().lower()
                if not re.fullmatch("[0-9a-f]{40}", head) or (is_sha and head != branch.lower()):
                    return LocalInventoryResult(reason="head_mismatch") if return_inventory else 0
                src_dir = (repo_cache / norm_prefix).resolve()
                if not src_dir.is_relative_to(repo_cache.resolve()):
                    raise ValueError("invalid prefix")
                if not (src_dir / "SKILL.md").is_file():
                    run_git("sparse-checkout", "add", norm_prefix, network=True)

                # Enumerate the pinned tree, including blobs missing from a sparse worktree.
                raw = run_git("ls-tree", "-rz", f"{head}:{norm_prefix}")
                entries = {}
                for record in raw.rstrip(b"\0").split(b"\0"):
                    header, name = record.split(b"\t", 1)
                    mode, kind, oid = header.decode("ascii").split()
                    rel = name.decode("utf-8")
                    if (kind != "blob" or mode not in {"100644", "100755", "120000"}
                            or not re.fullmatch("[0-9a-f]{40}", oid)
                            or "\\" in rel or ".." in PurePosixPath(rel).parts or rel.startswith("/")):
                        raise ValueError("unsupported tree entry")
                    entries[rel] = (mode, oid)
                if not raw.endswith(b"\0") or len(set(map(str.casefold, entries))) != len(entries):
                    raise ValueError("incomplete or ambiguous tree")
                all_remote_files = collect_skill_rel_files(
                    "", [{"path": name} for name in entries], include_all=True)
                rel_files = []
                for rel in all_remote_files:
                    p = src_dir / rel
                    if entries[rel][0] == "120000":
                        continue
                    if p.is_symlink() or not p.resolve().is_relative_to(src_dir):
                        raise ValueError("invalid checkout path")
                    if p.stat().st_size <= _MAX_BYTES_PER_FILE:
                        rel_files.append(rel)
                if "SKILL.md" not in rel_files:
                    raise ValueError("missing document")

                def read_blob(rel):
                    data = (src_dir / rel).read_bytes()
                    digest = hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False)
                    if digest.hexdigest() != entries[rel][1]:
                        raise ValueError("checkout differs from pinned tree")
                    return data

                doc = read_blob("SKILL.md")
                selected = prioritize_skill_files(rel_files, doc_text=doc.decode("utf-8", "ignore"), cap=_MAX_FILES_PER_SKILL)
                for rel in selected:
                    out_path = (dest_root / rel).resolve()
                    if not out_path.is_relative_to(dest_root.resolve()):
                        raise ValueError("invalid destination")
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_path.write_bytes(doc if rel == "SKILL.md" else read_blob(rel))
                return LocalInventoryResult(
                    len(selected), tuple(all_remote_files), True, is_sha,
                    head if is_sha else "", "" if is_sha else "unbound_ref",
                ) if return_inventory else len(selected)
            except (OSError, subprocess.SubprocessError, ValueError):
                if initializing:
                    shutil.rmtree(repo_cache, ignore_errors=True)
                return LocalInventoryResult(reason="sparse_failed") if return_inventory else 0

    def _download_skill_folder(
        self,
        owner: str,
        repo: str,
        branch: str,
        skill_prefix: str,
        tree: list[dict],
        commit_sha: str | None = None,
    ) -> Path | None:
        """Concurrently download SKILL.md + safe bundled files into quarantine (never executing code)."""
        norm_prefix = skill_prefix.strip("/")
        prefix_slash = f"{norm_prefix}/" if norm_prefix else ""

        # Preserve the original repository signal even when a scoped inventory succeeds.
        repo_truncated = getattr(tree, "truncated", f"{owner}/{repo}@{branch}" in self._truncated_trees)
        truncated = repo_truncated
        enumeration_complete = not truncated and not getattr(tree, "snapshot", False)
        tree_ref = branch.lower()
        if commit_sha and re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha):
            branch = commit_sha.lower()
        pinned = bool(re.fullmatch(r"[0-9a-fA-F]{40}", branch))
        inventory_complete = enumeration_complete and pinned and tree_ref == branch.lower()
        remote_files = collect_skill_rel_files(norm_prefix, tree, include_all=True)
        skill_files = collect_skill_rel_files(norm_prefix, tree)
        if "SKILL.md" not in skill_files and inventory_complete:
            return None

        path_hash = hashlib.sha256(f"{owner}/{repo}@{branch}:{norm_prefix}".encode("utf-8")).hexdigest()[:8]
        logical_name = PurePosixPath(norm_prefix).name if norm_prefix else repo
        readable_prefix = _safe_slug(f"{owner}__{repo}__{logical_name}")[:86].rstrip("_") or "skill"
        slug = f"{readable_prefix}__{path_hash}"
        final_dest_root = self.quarantine_dir / slug
        state_dir = self.quarantine_dir.parent / "state"

        now_unix = int(time.time())
        if not self._custom_http and (final_dest_root / "SKILL.md").is_file():
            try:
                cur_man = build_package_manifest(final_dest_root, strict=False)["manifest_sha256"]
                old_prov = (
                    get_verified_provenance(state_dir, "quarantine", slug, current_manifest_sha256=cur_man)
                    if is_valid_sha256_hex(cur_man)
                    else None
                )
                if (
                    old_prov is not None
                    and old_prov.get("source_repo") == f"{owner}/{repo}"
                    and old_prov.get("inventory_complete") is True
                    and old_prov.get("enumeration_complete") is True
                    and old_prov.get("commit_bound") is True
                    and pinned and old_prov.get("commit_sha") == branch
                    and old_prov.get("branch") == branch
                    and old_prov.get("skill_prefix") == norm_prefix
                    and (now_unix - int(old_prov.get("fetched_at_unix") or 0)) < _PROVENANCE_TTL_SECONDS
                ):
                    return final_dest_root
            except (OSError, ValueError):
                pass

        validate_ancestor_chain(self.quarantine_dir)
        active_stage: Path | None = None
        stage_lock_stack: contextlib.ExitStack | None = None
        downloaded = 0

        def _drop_active_stage() -> None:
            nonlocal active_stage, stage_lock_stack
            try:
                if active_stage is not None and active_stage.exists():
                    shutil.rmtree(active_stage, ignore_errors=True)
            finally:
                active_stage = None
                if stage_lock_stack is not None:
                    stage_lock_stack.close()
                    stage_lock_stack = None

        def _open_stage() -> Path:
            nonlocal active_stage, stage_lock_stack
            st = Path(tempfile.mkdtemp(prefix=f".stage_{slug}_", dir=str(self.quarantine_dir)))
            active_stage = st
            stack = contextlib.ExitStack()
            try:
                stack.enter_context(file_lock(state_dir / "locks" / f"stage_{normalized_lock_key(st)}.lock"))
            except Exception:
                stack.close()
                raise
            stage_lock_stack = stack
            return st

        try:
            if not self._custom_http and not inventory_complete:
                loaders = [self._download_skill_from_codeload]
                if norm_prefix:
                    loaders.append(self._download_skill_from_git_sparse)
                for loader in loaders:
                    st = _open_stage()
                    result = _inventory_result(loader(
                        owner, repo, branch, norm_prefix, st, return_inventory=True))
                    if (result.downloaded_count > 0 and (st / "SKILL.md").is_file()
                            and result.enumeration_complete is True and "SKILL.md" in result.remote_files):
                        enumeration_complete = True
                        if pinned and result.commit_bound is True and result.commit_sha == branch.lower():
                            downloaded = result.downloaded_count
                            remote_files = list(result.remote_files)
                            inventory_complete = True
                            truncated = False
                            break
                        if not pinned:
                            # Keep the unbound bytes only for an unknown-coverage result.
                            downloaded = result.downloaded_count
                            remote_files = list(result.remote_files)
                            break
                    _drop_active_stage()

            if not inventory_complete:
                scoped = self._resolve_skill_subtree_inventory(owner, repo, branch, norm_prefix)
                if (scoped and re.fullmatch(r"[0-9a-fA-F]{40}", scoped[0])
                        and (not pinned or scoped[0].lower() == branch.lower())
                        and not getattr(scoped[1], "truncated", False)):
                    _drop_active_stage()
                    downloaded = 0
                    branch, tree = scoped
                    inventory_complete = enumeration_complete = pinned = True
                    truncated = False
                    remote_files = collect_skill_rel_files(norm_prefix, tree, include_all=True)
                    skill_files = collect_skill_rel_files(norm_prefix, tree)
                elif self._active_budget:
                    self._active_budget.incomplete = True
            if active_stage is None and "SKILL.md" not in skill_files:
                return None

            if active_stage is None:
                st = _open_stage()

                def _fetch_one(rel: str) -> tuple[str, bytes] | None:
                    raw_path = f"{prefix_slash}{rel}"
                    url = f"https://raw.githubusercontent.com/{owner}/{repo}/{urllib.parse.quote(branch)}/{urllib.parse.quote(raw_path)}"
                    blob: bytes | None = None
                    try:
                        blob = self._http_get_bytes(url)
                    except Exception:
                        if not self._custom_http and self._disk_cache is not None:
                            api_url = (
                                f"https://api.github.com/repos/{owner}/{repo}/contents/{urllib.parse.quote(raw_path)}"
                                f"?ref={urllib.parse.quote(branch)}"
                            )
                            hdrs = {**self._headers(), "Accept": "application/vnd.github.raw+json"}
                            try:
                                blob = self._disk_cache.get_bytes(
                                    api_url,
                                    headers=hdrs,
                                    timeout=self.timeout,
                                    ttl_seconds=43_200,
                                    max_bytes=_MAX_BYTES_PER_FILE + 1,
                                )
                            except Exception:
                                blob = None
                    if blob is None or len(blob) > _MAX_BYTES_PER_FILE:
                        return None
                    return rel, blob

                md_res = _fetch_one("SKILL.md")
                if md_res is None or not md_res[1].strip():
                    _drop_active_stage()
                    return None
                doc_text = md_res[1].decode("utf-8", errors="ignore")

                selected_files = prioritize_skill_files(skill_files, doc_text=doc_text, cap=_MAX_FILES_PER_SKILL)
                to_fetch = [r for r in selected_files if r != "SKILL.md"]

                aux_results: dict[str, tuple[str, bytes] | None] = {}
                if to_fetch:
                    if len(to_fetch) <= 1 or self._custom_http:
                        for rel in to_fetch:
                            aux_results[rel] = _fetch_one(rel)
                    else:
                        with ThreadPoolExecutor(max_workers=min(4, len(to_fetch))) as pool:
                            for rel, res in zip(to_fetch, pool.map(_fetch_one, to_fetch)):
                                aux_results[rel] = res

                results: list[tuple[str, bytes]] = [("SKILL.md", md_res[1])]
                results.extend(res for res in aux_results.values() if res is not None)

                dest_resolved = active_stage.resolve()
                for rel, blob in results:
                    out_path = (active_stage / rel).resolve()
                    if not out_path.is_relative_to(dest_resolved):
                        continue
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_path.write_bytes(blob)
                    downloaded += 1

            if active_stage is None or not (active_stage / "SKILL.md").is_file() or downloaded == 0:
                return None

            skipped_files = [rel for rel in remote_files if not (active_stage / rel).is_file()]
            doc = (active_stage / "SKILL.md").read_text(encoding="utf-8", errors="ignore")
            doc = urllib.parse.unquote(doc).replace("\\", "/").casefold()
            required = [rel for rel in skipped_files if is_required_file(rel, doc)]
            if skipped_files:
                print(
                    f"[skillguard] partial_fetch for {owner}/{repo}/{norm_prefix or '.'}: "
                    f"kept SKILL.md, skipped {len(skipped_files)} aux file(s)",
                    file=sys.stderr,
                )
            staged_man = build_package_manifest(active_stage, strict=True)
            man_sha = staged_man["manifest_sha256"]
            prov_entry = (
                {
                    "source_repo": f"{owner}/{repo}",
                    "source_owner": owner.casefold(),
                    "branch": branch,
                    "skill_prefix": norm_prefix,
                    "logical_name": logical_name,
                    "source_url": f"https://github.com/{owner}/{repo}/tree/{branch}/{norm_prefix}".rstrip("/"),
                    "verified_manifest_sha256": man_sha,
                    "downloaded_files": downloaded,
                    "commit_sha": branch if pinned else "",
                    "remote_file_count": len(remote_files),
                    "downloaded_file_count": len(remote_files) - len(skipped_files),
                    "inventory_complete": inventory_complete,
                    "enumeration_complete": enumeration_complete,
                    "commit_bound": pinned,
                    "tree_truncated": truncated,
                    "repo_tree_truncated": repo_truncated,
                    "skipped_required": required,
                    "partial_fetch": bool(skipped_files),
                    "skipped_files": list(skipped_files),
                    "fetched_at_unix": now_unix,
                    "source_kind": "online_github",
                }
                if is_valid_sha256_hex(man_sha)
                else None
            )
            atomic_replace_directory_with_provenance(
                active_stage,
                final_dest_root,
                state_dir=state_dir,
                root_id="quarantine",
                rel_path=slug,
                provenance_entry=prov_entry,
                lock_path=state_dir / "locks" / f"swap_{normalized_lock_key(final_dest_root)}.lock",
            )
            active_stage = None
        finally:
            if active_stage is not None and active_stage.exists():
                shutil.rmtree(active_stage, ignore_errors=True)
            if stage_lock_stack is not None:
                stage_lock_stack.close()
                stage_lock_stack = None
        return final_dest_root

    def _scan_repo_skills_zero_quota(
        self,
        owner: str,
        repo: str,
        ref: str | None = None,
        *,
        fallback_api: bool = True,
    ) -> tuple[str, list[dict]]:
        """Scan a GitHub repo for SKILL.md files via codeload zip (0 REST core quota), falling back to API tree."""
        if self._custom_http or self._disk_cache is None:
            return self._get_repo_tree(owner, repo, ref=ref)
        repo_key = f"{owner}/{repo}"
        if repo_key in self._oversized_archives:
            return self._get_repo_tree(owner, repo, ref=ref) if fallback_api else (ref or "main", [])

        candidates = [ref] if ref else ["main", "master"]
        for cand_branch in dict.fromkeys(b for b in candidates if b):
            url = f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/{urllib.parse.quote(cand_branch)}"
            with self._archive_locks_guard:
                lock = self._archive_locks.setdefault(url, threading.Lock())
            with lock:
                try:
                    archive_bytes = self._disk_cache.get_bytes(
                        url,
                        headers={"User-Agent": "SkillGuard-Plugin/1.2"},
                        timeout=15.0,
                        ttl_seconds=43_200,
                        max_bytes=_MAX_ARCHIVE_BYTES + 1,
                    )
                except Exception:
                    continue
            if len(archive_bytes) > _MAX_ARCHIVE_BYTES:
                self._oversized_archives.add(repo_key)
                return self._get_repo_tree(owner, repo, ref=cand_branch) if fallback_api else (cand_branch, [])
            try:
                tree = _RepoTree()
                with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
                    for info in zf.infolist():
                        if info.is_dir() or "/" not in info.filename:
                            continue
                        if ".." in PurePosixPath(info.filename).parts:
                            continue
                        rel_repo = info.filename.split("/", 1)[1]
                        if rel_repo and not rel_repo.startswith("/"):
                            tree.append({"type": "blob", "path": rel_repo, "size": info.file_size})
                return cand_branch, tree
            except zipfile.BadZipFile:
                continue
        return self._get_repo_tree(owner, repo, ref=ref) if fallback_api else (ref or "main", [])

    def _search_public_index(
        self,
        index_data: dict,
        q_terms: set[str],
        alias_terms: set[str],
        *,
        anchor_terms: set[str] | None = None,
        primary_anchors: list[str] | None = None,
        max_hits: int = 5,
        plan: QueryPlan | None = None,
    ) -> list[tuple[float, str, str, str, str, list[dict]]]:
        """Instant zero-API search across prebuilt compressed GitHub skill metadata snapshot."""
        skills = index_data.get("skills") or []
        if not skills or (not q_terms and not alias_terms):
            return []

        deduped_entries: list[dict] = []
        seen_names: set[tuple[str, str, str]] = set()
        for entry in sorted(
            skills,
            key=lambda e: (e.get("owner", ""), e.get("repo", ""), _prefix_priority(str(e.get("prefix") or ""))),
        ):
            if plan and not plan.accepts(_metadata_text(entry)):
                continue
            name_key = (
                str(entry.get("owner", "")).casefold(),
                str(entry.get("repo", "")).casefold(),
                str(entry.get("name", "") or PurePosixPath(str(entry.get("prefix") or "")).name).casefold(),
            )
            if name_key in seen_names:
                continue
            seen_names.add(name_key)
            deduped_entries.append(entry)

        df: Counter[str] = Counter()
        parsed_docs: list[tuple[dict, set[str], set[str], set[str]]] = []
        for entry in deduped_entries:
            leaf = PurePosixPath(str(entry.get("prefix") or "")).name
            name_raw = str(entry.get("name") or leaf).casefold()
            exact_keys = {k for k in (name_raw, leaf.casefold()) if k}
            title_toks = set(_split_subtokens(f"{entry.get('name', '')} {leaf} {entry.get('repo', '')}"))
            body_toks = title_toks | set(
                _split_subtokens(f"{entry.get('description', '')} {' '.join(entry.get('headings', []))}")
            )
            parsed_docs.append((entry, exact_keys, title_toks, body_toks))
            for t in body_toks:
                df[t] += 1

        n_docs = len(parsed_docs)
        idf_floor = 1.2 if n_docs < 15 else 0.0
        eff_anchors = set(anchor_terms) if anchor_terms else set()
        if primary_anchors:
            eff_anchors |= set(primary_anchors)
        if plan:
            eff_anchors.difference_update(plan.weak_expansions)
            eff_anchors.update(plan.aliases)

        scored: list[tuple[float, str, str, str, str, list[dict]]] = []
        for entry, exact_keys, title_toks, body_toks in parsed_docs:
            if eff_anchors and not ((body_toks & eff_anchors) or any(al in body_toks for al in alias_terms if al in eff_anchors)):
                # Enforce anchor specificity when specific non-generic nouns exist (avoids "deployment" matching SageMaker for K8s)
                if not (body_toks & alias_terms and any(t in eff_anchors for t in q_terms)):
                    continue

            score = 0.0
            distinctive_hits = 0
            title_hits = 0
            anchor_hits = len(body_toks & eff_anchors)
            for tok in q_terms:
                if tok in exact_keys:
                    idf = max(idf_floor, math.log(1.0 + (n_docs - df[tok] + 0.5) / (df[tok] + 0.5)))
                    score += 4.0 * idf * (plan.weight(tok) if plan else 1.0)
                    title_hits += 1
                    distinctive_hits += 1
                elif tok in title_toks:
                    idf = max(idf_floor, math.log(1.0 + (n_docs - df[tok] + 0.5) / (df[tok] + 0.5)))
                    score += 2.2 * idf * (plan.weight(tok) if plan else 1.0)
                    title_hits += 1
                    distinctive_hits += 1
                elif tok in body_toks:
                    idf = max(idf_floor, math.log(1.0 + (n_docs - df[tok] + 0.5) / (df[tok] + 0.5)))
                    score += 1.0 * idf * (plan.weight(tok) if plan else 1.0)
                    if idf >= 1.0:
                        distinctive_hits += 1
            for tok in alias_terms:
                if tok in title_toks:
                    idf = max(idf_floor, math.log(1.0 + (n_docs - df[tok] + 0.5) / (df[tok] + 0.5)))
                    score += 1.8 * idf * (plan.weight(tok) if plan else 1.0)
                    title_hits += 1
                    distinctive_hits += 1
                elif tok in body_toks:
                    idf = max(idf_floor, math.log(1.0 + (n_docs - df[tok] + 0.5) / (df[tok] + 0.5)))
                    score += 0.75 * idf * (plan.weight(tok) if plan else 1.0)
                    if idf >= 1.2:
                        distinctive_hits += 1

            # Bonus if leading primary anchor explicitly matches title/body
            leading = primary_anchors[0] if primary_anchors else ""
            equivalents = plan.equivalents(leading) if plan else {leading}
            if leading and equivalents & body_toks:
                score += 2.5 * (plan.weight(leading) if plan else 1.0)
                anchor_hits += 1

            if score >= 2.2 and (title_hits >= 1 or distinctive_hits >= 2) and (not eff_anchors or anchor_hits >= 1):
                scored.append(_snapshot_target(entry, score))

        fts_scores = index_data.get("_fts_scores", {})
        scored.sort(key=lambda x: (-round(float(x[0]), 6),
                                   -fts_scores.get((x[1].casefold(), x[2].casefold(), x[4]), 0.0),
                                   _prefix_priority(x[4]), x[1].casefold(), x[2].casefold(), x[4].casefold()))
        return scored[:max_hits]

    def search_offline_snapshot(
        self,
        task: str,
        *,
        keywords: tuple[str, ...] = (),
        max_candidates: int = 5,
        search_hints=(),
    ) -> dict:
        """Pure-offline zero-network metadata discovery over the bundled compressed public skill index."""
        original_plan = build_query_plan(task, keywords, translate=translate_zh_to_english_query)
        plan = offline_reporting_metadata_plan(original_plan)
        core_tokens, alias_tokens = _extract_query_components(task, keywords, plan=plan)
        base_queries = build_github_queries(task, keywords)
        q_terms = {
            w
            for q in base_queries
            for w in _split_subtokens(q)
            if w not in _EN_STOP and _has_alpha_and_not_pure_number(w)
        } | set(core_tokens)
        alias_set = set(alias_tokens)
        primary_anchors = list(plan.entities) or [
            t for t in plan.concepts if t not in plan.cli_or_generic_tokens
            and t not in _SECONDARY_FRAMEWORK_TERMS and t not in _EN_STOP and _has_alpha_and_not_pure_number(t)
        ]
        anchor_terms = set(primary_anchors) | set(plan.aliases)
        signed = self._local_signed_snapshot()
        snapshot = self._discovery_snapshot(task, keywords, max_candidates, signed=signed)
        if snapshot is None:
            return {
                "abstained": True,
                "abstention_reason": "offline_snapshot_unavailable",
                "candidates": [],
                "source_origin": "offline_snapshot",
                "signed_index_status": signed.status,
            }
        snap_df: Counter[str] = Counter()
        # Deterministic anchor ordering by exact leaf presence + doc frequency
        snap_skills = [
            row for row in (snapshot.get("skills") or [])
            if repository_metadata_allowed(
                row.get("prefix") or "", task, keywords,
                owner=str(row.get("owner") or ""), repo=str(row.get("repo") or ""),
            )
        ]
        snapshot = {**snapshot, "skills": snap_skills}
        if primary_anchors:
            snap_exact_leaves: set[str] = set()
            for e in snap_skills:
                lf = (PurePosixPath(str(e.get("prefix") or "")).name or str(e.get("name") or "")).casefold()
                if lf:
                    snap_exact_leaves.add(lf)
                    snap_exact_leaves.update(pt for pt in _split_subtokens(lf) if len(pt) >= 3)
                body_tok = set(_split_subtokens(f"{e.get('name', '')} {lf} {e.get('description', '')}"))
                for bt in body_tok:
                    snap_df[bt] += 1
            primary_anchors = sorted(
                primary_anchors,
                key=lambda a: (
                    a not in plan.required_entities,
                    not (plan.equivalents(a) & snap_exact_leaves),
                    min(snap_df.get(t, 10**6) for t in plan.equivalents(a)),
                    a.casefold(),
                ),
            )
        hits = self._search_public_index(
            snapshot,
            q_terms,
            alias_set,
            anchor_terms=anchor_terms,
            primary_anchors=primary_anchors,
            max_hits=max_candidates, plan=plan,
        )
        # Strict entity alignment gate: never force-return unrelated snapshot entries when strong anchors miss
        hints = normalize_local_search_hints(search_hints)
        extra = _hint_snapshot_hits(snapshot, hints, original_plan, hits, max_candidates, task, keywords)
        hint_keys = {(t[1], t[2], t[4]) for t in extra}
        hits.extend(extra)
        meta_by_key = {
            (str(e.get("owner", "")), str(e.get("repo", "")), str(e.get("prefix") or "")): e
            for e in snap_skills
        }
        candidates: list[dict] = []
        for score, owner, repo, branch, pref, _tree in hits:
            entry = meta_by_key.get((owner, repo, pref), {})
            leaf = PurePosixPath(pref).name if pref else repo
            hay_text = " ".join([
                str(entry.get("name") or leaf),
                leaf,
                owner,
                repo,
                str(entry.get("description") or ""),
                " ".join(entry.get("headings") or []),
            ])
            cand_toks = set(_split_subtokens(hay_text))
            cand_stems = {_light_en_stem(t) for t in cand_toks}
            supplemental = (owner, repo, pref) in hint_keys
            if primary_anchors and not plan.entities and not supplemental:
                matched = [
                    a.casefold()
                    for a in primary_anchors
                    if (
                        (len(a) <= 3 and a.casefold() in cand_toks)
                        or (len(a) > 3 and (a.casefold() in cand_toks or _light_en_stem(a.casefold()) in cand_stems))
                    )
                ]
                long_anchors = [a.casefold() for a in primary_anchors if len(a) > 3]
                if not matched or (long_anchors and all(len(m) <= 3 for m in matched)):
                    continue
            rel_prefix = pref.strip("/")
            source_url = (
                f"https://github.com/{owner}/{repo}/tree/{branch}/{rel_prefix}"
                if rel_prefix
                else f"https://github.com/{owner}/{repo}/tree/{branch}"
            )
            candidates.append({
                **({"recall_source": "hint_only"} if supplemental else {}),
                "name": str(entry.get("name") or leaf),
                "owner": owner,
                "repo": repo,
                "branch": branch,
                "prefix": rel_prefix,
                "description": str(entry.get("description") or ""),
                "source_url": source_url,
                "score": round(float(score), 6),
                "source_origin": "offline_snapshot",
                "requires_fetch": True,
                "audited_body_available": False,
            })
        candidates.sort(key=lambda c: (-round(float(c["score"]), 6), c["owner"].casefold(), c["repo"].casefold(), c["prefix"].casefold()))
        if not candidates:
            return {
                "abstained": True,
                "abstention_reason": "no_domain_entity_match" if primary_anchors else "no_offline_snapshot_match",
                "candidates": [],
                "source_origin": "offline_snapshot",
                "signed_index_status": signed.status,
            }
        return {
            "abstained": False,
            "abstention_reason": None,
            "candidates": candidates,
            "source_origin": "offline_snapshot",
            "signed_index_status": signed.status,
        }

    def fetch_github_repo_skills(
        self,
        repo_or_url: str,
        *,
        query_terms: set[str] | None = None,
        max_skills: int = 5,
    ) -> list[dict]:
        """Fetch matching SKILL.md folders from a GitHub repo into quarantine and vet each one."""
        parsed = parse_github_target(repo_or_url)
        if not parsed:
            return []
        owner, repo, ref, subpath = parsed
        try:
            branch, tree = self._get_repo_tree(owner, repo, ref=ref)
        except Exception as exc:
            return [{"error": f"Failed to fetch tree for {owner}/{repo}: {exc}", "source_repo": f"{owner}/{repo}"}]

        skill_prefixes = sorted(
            {
                item["path"][: -len("SKILL.md")].rstrip("/")
                for item in tree
                if item["path"] == "SKILL.md" or item["path"].endswith("/SKILL.md")
            }
        )
        if subpath:
            norm_sub = subpath.rstrip("/")
            skill_prefixes = [p for p in skill_prefixes if p == norm_sub or p.startswith(f"{norm_sub}/")]

        if query_terms:
            def _path_score(pref: str) -> tuple[int, str]:
                toks = set(_split_subtokens(f"{repo} {pref}"))
                return (-len(toks & query_terms), pref)
            skill_prefixes.sort(key=_path_score)

        targets = skill_prefixes[:max_skills]

        def _dl_and_vet(pref: str) -> dict | None:
            local_dir = self._download_skill_folder(owner, repo, branch, pref, tree)
            if local_dir is None:
                return None
            try:
                is_quarantine_slug = local_dir.parent.resolve() == self.quarantine_dir.resolve()
            except OSError:
                is_quarantine_slug = False
            try:
                cur_man_obj = build_package_manifest(local_dir, strict=False, include_bytes_snapshot=True)
                cur_man = cur_man_obj["manifest_sha256"]
                state_dir = self.quarantine_dir.parent / "state"
                prov = (
                    get_verified_provenance(state_dir, "quarantine", local_dir.name, current_manifest_sha256=cur_man)
                    if is_valid_sha256_hex(cur_man)
                    else None
                )
                disp = get_unverified_display_metadata(state_dir, "quarantine", local_dir.name) if prov is None else None
                log_name = (
                    (prov.get("logical_name") if prov else None)
                    or (disp.get("logical_name") if disp else None)
                    or (PurePosixPath(pref).name if (is_quarantine_slug and pref) else (repo if is_quarantine_slug else local_dir.name))
                )
                ver_owner = prov.get("source_owner") if prov else None
                rep = assess_skill(
                    local_dir,
                    package_path=local_dir.name,
                    logical_name=log_name,
                    source_url=f"https://github.com/{owner}/{repo}",
                    verified_source_owner=ver_owner,
                    precomputed_manifest=cur_man_obj,
                )
            except Exception as exc:
                return {"path": local_dir.name, "error": str(exc)}
            final_ref = _bound_commit(prov) or branch
            if fetch_admissible(prov, local_dir):
                self._remember_discovery(owner, repo, final_ref, pref, rep, cur_man_obj)
            return {
                "path": local_dir.name,
                **{k: prov[k] for k in _COVERAGE_KEYS if prov and k in prov},
                "dir_name": local_dir.name,
                "logical_name": log_name,
                "repo_slug": f"{owner}/{repo}",
                "abs_path": str(local_dir.resolve()),
                "source_url": f"https://github.com/{owner}/{repo}/tree/{final_ref}/{pref}".rstrip("/"),
                "assessment": rep,
            }

        if len(targets) <= 1 or self._custom_http:
            items = [_dl_and_vet(pref) for pref in targets]
        else:
            with ThreadPoolExecutor(max_workers=min(4, len(targets))) as pool:
                items = list(pool.map(_dl_and_vet, targets))
        return [it for it in items if it is not None]

    def search_and_vet_online(
        self,
        task: str,
        *,
        keywords: tuple[str, ...] = (),
        use_llm: bool = False,
        max_candidates: int = 5,
        search_hints=(),
    ) -> dict:
        hints = normalize_local_search_hints(search_hints)
        hint_options = {"search_hints": hints} if hints else {}
        if type(use_llm) is not bool:
            raise ValueError("use_llm must be a boolean")
        _tok = _probe_github_token()
        auth_scope = hashlib.sha256(_tok.encode("utf-8")).hexdigest()[:16] if _tok else "anon"
        semantic_active = use_llm and self.semantic_planner.configured
        key = (task.casefold().strip(), tuple(keywords), semantic_active, max_candidates, auth_scope, hints)
        with self._search_lock:
            if time.time() >= max(self.blocked_until.values()):
                self._last_rate_limit_notice = None
            budget = replace(self.budget)
            # A configured semantic attempt is not the same evidence as a
            # deterministic no-match. Without a provider the request is Mode 0.
            cached = not semantic_active and self._negative_cache.get(key, 0) > time.monotonic()
            result = {}
            self._active_budget = budget
            try:
                if not cached and budget.max_wall_seconds > 0:
                    self._sync_remote_sharded_index()
                    result = self._search_online(task, keywords, use_llm, max_candidates, **hint_options)
            finally:
                self._active_budget = None
            now = time.time()
            with self._rate_lock:
                cooldowns = dict(self.blocked_until)
            cooldown_until = max(cooldowns.values())
            resources = list(budget.rate_limit_resources)
            resources.extend(r for r, until in cooldowns.items() if until > now and r not in resources)
            limited = bool(resources)
            budget.wall_exhausted = time.monotonic() - budget.started >= budget.max_wall_seconds
            exhausted = budget.search_exhausted or budget.core_exhausted or budget.wall_exhausted
            if not result.get("shortlist") and budget.search_requests >= budget.max_search_requests and not cached:
                budget.search_exhausted = True
                exhausted = True
            if (not semantic_active and budget.search_requests and not (limited or exhausted or budget.incomplete or result.get("rate_limited")
                                                or result.get("budget_exhausted") or result.get("error"))
                    and result.get("candidates_downloaded") == 0 and not result.get("shortlist")
                    and not result.get("errors") and not result.get("quarantined_blocked")
                    and result.get("inventory_complete") is not False and not result.get("tree_truncated")):
                if len(self._negative_cache) >= 512:
                    self._negative_cache.pop(next(iter(self._negative_cache)))
                self._negative_cache[key] = time.monotonic() + budget.negative_cache_ttl
            if limited:
                result["cooldown_until"] = cooldown_until
                result["rate_limit_resource"] = resources[0]
                result["rate_limit_resources"] = resources
                result["degraded_reason"] = "github_rate_limited"
            elif exhausted:
                result["degraded_reason"] = "online_budget_exhausted"
            elif budget.incomplete:
                result["degraded_reason"] = "online_fetch_incomplete"
            if limited or exhausted or cached:
                snapshot = self.search_offline_snapshot(task, keywords=keywords, max_candidates=max_candidates, **hint_options)
                result.update(candidates=snapshot["candidates"], source_origin="offline_snapshot")
                result.setdefault("shortlist", [])
                result.setdefault("abstained", True)
                result.setdefault("quarantined_blocked", [])
                result.setdefault("errors", [])
                result.setdefault("candidates_downloaded", 0)
                if limited:
                    result["rate_limit_notice"] = self._last_rate_limit_notice
            result.update(rate_limited=limited, budget_exhausted=exhausted,
                          github_search_requests=budget.search_requests)
            result.setdefault("semantic", semantic_status(use_llm, "disabled" if not use_llm
                              else "unavailable" if not self.semantic_planner.configured
                              else "budget_exhausted" if exhausted else "not_needed"))
            if (use_llm and result["semantic"]["state"] == "not_needed" and exhausted):
                result["semantic"]["state"] = "budget_exhausted"
            return result

    def _search_online(self, task, keywords, use_llm, max_candidates, search_hints=()):
        """Search compressed public index + curated GitHub hubs + live GitHub repos, download & vet candidates."""
        plan = build_query_plan(task, keywords, translate=translate_zh_to_english_query)
        core_tokens, alias_tokens = _extract_query_components(task, keywords, plan=plan)
        base_queries = build_github_queries(task, keywords)
        # Keep the original query plan and scoring independent of provider hints.
        queries = base_queries
        dispatched_queries: list[str] = []
        semantic = semantic_status(use_llm, "disabled" if not use_llm else
                                   "not_needed" if self.semantic_planner.configured else "unavailable")
        semantic_considered = False
        q_terms = {
            w
            for q in queries
            for w in _split_subtokens(q)
            if w not in _EN_STOP and _has_alpha_and_not_pure_number(w)
        } | set(core_tokens)
        alias_set = set(alias_tokens)
        all_match_terms = q_terms | alias_set

        primary_anchors = list(plan.entities) or [
            t for t in plan.concepts if t not in plan.cli_or_generic_tokens
            and t not in _SECONDARY_FRAMEWORK_TERMS and t not in _EN_STOP and _has_alpha_and_not_pure_number(t)
        ]
        anchor_terms = set(primary_anchors) | set(plan.aliases)
        query_norm_tokens = {t.casefold() for t in (*core_tokens, *q_terms, *alias_set)}

        candidate_targets: list[tuple[float, str, str, str, str, list[dict]]] = []
        errors: list[str] = []

        # 1. Instant local snapshot search across indexed open-source hubs (0 GitHub API calls!)
        snapshot = self._discovery_snapshot(
            task, keywords, max_candidates, signed=self._local_signed_snapshot()
        )
        hint_keys = set()
        snapshot_hubs: set[str] = set()
        if snapshot is not None and primary_anchors:
            snap_exact_leaves: set[str] = set()
            snap_df: Counter[str] = Counter()
            for e in snapshot.get("skills") or []:
                lf = (PurePosixPath(str(e.get("prefix") or "")).name or str(e.get("name") or "")).casefold()
                if lf:
                    snap_exact_leaves.add(lf)
                    snap_exact_leaves.update(pt for pt in _split_subtokens(lf) if len(pt) >= 3)
                body_tok = set(_split_subtokens(f"{e.get('name', '')} {lf} {e.get('description', '')}"))
                for bt in body_tok:
                    snap_df[bt] += 1
            primary_anchors = [
                a
                for _, a in sorted(
                    enumerate(primary_anchors),
                    key=lambda item: (
                        item[1] not in plan.required_entities,
                        not (plan.equivalents(item[1]) & snap_exact_leaves),
                        snap_df.get(item[1].casefold(), 10**6),
                        item[0],
                    ),
                )
            ]
        if snapshot is not None:
            snapshot_hubs = {str(h) for h in snapshot.get("hubs", ())}
            snap_hits = self._search_public_index(
                snapshot,
                q_terms,
                alias_set,
                anchor_terms=anchor_terms,
                primary_anchors=primary_anchors,
                max_hits=max_candidates, plan=plan,
            )
            candidate_targets.extend(snap_hits)
            extra = _hint_snapshot_hits(snapshot, search_hints, plan, snap_hits, max_candidates, task, keywords)
            hint_keys.update((t[1], t[2], t[4]) for t in extra)
            candidate_targets.extend(extra)

        # 2. Concurrent curated hub tree scan for any un-indexed hubs
        hubs_to_query = list(self.hubs) if not snapshot_hubs else [
            h for h in self.hubs if h not in snapshot_hubs
        ]
        if hubs_to_query:
            def _scan_hub(hub: str) -> tuple[str, str | None, list[dict] | None, str | None]:
                owner, repo = hub.split("/", 1)
                try:
                    branch, tree = self._scan_repo_skills_zero_quota(owner, repo)
                    return hub, branch, tree, None
                except Exception as exc:
                    return hub, None, None, f"{hub}: {exc}"

            if len(hubs_to_query) <= 1 or self._custom_http:
                hub_results = [_scan_hub(h) for h in hubs_to_query]
            else:
                with ThreadPoolExecutor(max_workers=min(6, len(hubs_to_query))) as pool:
                    hub_results = list(pool.map(_scan_hub, hubs_to_query))

            for hub, branch, tree, err in hub_results:
                if err:
                    errors.append(err)
                    continue
                if branch is None or tree is None:
                    continue
                owner, repo = hub.split("/", 1)
                for item in tree:
                    p = item["path"]
                    if p == "SKILL.md" or p.endswith("/SKILL.md"):
                        pref = p[: -len("SKILL.md")].rstrip("/")
                        toks = set(_split_subtokens(f"{owner} {repo} {pref}"))
                        hits = len(toks & all_match_terms)
                        if hits > 0 and (not anchor_terms or (toks & anchor_terms)):
                            candidate_targets.append((float(hits), owner, repo, branch, pref, tree))

        # Check whether snapshot hits cleanly cover the leading primary anchor (excluding umbrella/foreign-platform containers)
        snap_by_key: dict[tuple[str, str, str], set[str]] = {}
        snap_meta_by_key: dict[tuple[str, str, str], dict] = {}
        if snapshot is not None:
            for e in snapshot.get("skills") or []:
                pref = str(e.get("prefix") or "")
                leaf_name = PurePosixPath(pref).name if pref else str(e.get("repo", ""))
                desc_txt = str(e.get("description") or "")
                head_txt = " ".join(e.get("headings") or [])
                meta_txt = f"{e.get('name', '')} {leaf_name} {desc_txt} {head_txt}"
                s_key = (str(e.get("owner", "")), str(e.get("repo", "")), pref)
                snap_by_key[s_key] = set(_split_subtokens(meta_txt))
                snap_meta_by_key[s_key] = {
                    "leaf": leaf_name.casefold(),
                    "name": str(e.get("name") or leaf_name),
                    "description": desc_txt,
                    "headings": e.get("headings") or [],
                    "source_kind": e.get("source_kind"),
                }

        top_covers_primary = True
        if snapshot_hubs and candidate_targets and primary_anchors:
            t_owner, t_repo, _, t_pref, _ = candidate_targets[0][1:]
            top_cand_meta = snap_meta_by_key.get((t_owner, t_repo, t_pref))
            if top_cand_meta is not None:
                top_covers_primary = _is_strong_snapshot_match(top_cand_meta, primary_anchors, query_norm_tokens, plan)

        # 3. Pre-filtered relevance + stars Live GitHub Repository Search with Round 1 / Round 2 dedup
        strong_snap = bool(snapshot_hubs and candidate_targets and candidate_targets[0][0] >= 2.2 and top_covers_primary)
        need_live_repo_search = (
            (not snapshot_hubs and len(candidate_targets) < max_candidates)
            or (snapshot_hubs and not strong_snap)
        )
        attempted_repos: set[str] = set()
        unresolved_hubs: set[str] = set()

        def _live_github_search(
            *,
            exclude_repos: set[str] | None = None,
            round_idx: int = 1,
            primary_quarantined_hint: bool = False,
            stats_out: dict | None = None,
        ) -> list[tuple[float, str, str, str, str, list[dict]]]:
            nonlocal semantic, semantic_considered
            if stats_out is not None:
                stats_out.setdefault("had_strong_skill_repo", False)
                stats_out.setdefault("found_any_skill_md", False)
                stats_out.setdefault("rate_limited", False)

            if time.time() < self._search_rate_limit_until:
                if stats_out is not None:
                    stats_out["rate_limited"] = True
                if self._last_rate_limit_notice and self._last_rate_limit_notice not in errors:
                    errors.append(self._last_rate_limit_notice)
                return []

            found: list[tuple[float, str, str, str, str, list[dict]]] = []
            search_terms_src = [
                t
                for t in (primary_anchors or [x for x in plan.concepts if x not in _EN_STOP])
                if _has_alpha_and_not_pure_number(t)
            ]
            lead_anchor = search_terms_src[0] if search_terms_src else ""
            secondary_facets = [
                t
                for t in [*plan.aliases, *plan.entities, *plan.concepts]
                if t != lead_anchor
                and t in (_GENERIC_TECH_TERMS | {"rls"})
                and t not in ("test", "tests", "guide", "build", "run", "check", "app", "web", "code", "end")
                and _has_alpha_and_not_pure_number(t)
            ]
            # Tuples of (query_string, sort_mode_or_none)
            live_queries: list[tuple[str, str | None]] = []
            if lead_anchor:
                if round_idx == 1:
                    live_queries.append((f"{lead_anchor} skills size:<=60000", None))
                    live_queries.append((f"{lead_anchor} claude skill size:<=60000", None))
                    live_queries.append((f"{lead_anchor} SKILL.md size:<=60000", None))
                    if secondary_facets:
                        live_queries.append((f"{lead_anchor} {secondary_facets[0]} skill size:<=60000", None))
                else:
                    live_queries.append((f"{lead_anchor} claude skill size:<=60000", None))
                    live_queries.append((f"{lead_anchor} mcp skill size:<=60000", None))
                    if len(search_terms_src) > 1:
                        live_queries.append((f"{lead_anchor} {search_terms_src[1]} skill size:<=60000", None))
                    elif secondary_facets:
                        live_queries.append((f"{lead_anchor} {secondary_facets[0]} skills size:<=60000", None))
            elif base_queries:
                live_queries.append((f"{base_queries[0]} skill size:<=60000", None))

            anchor_set = anchor_terms
            skip_repos = {r.casefold() for r in (exclude_repos or set())} | {h.casefold() for h in self.hubs}
            skip_repos.difference_update(unresolved_hubs)
            if strong_snap and unresolved_hubs:
                live_queries = live_queries[:1]
            collected_repos_by_name: dict[str, dict] = {}
            high_signal_repos: set[str] = set()
            any_skill_signal = False

            # One bundled supplemental request in the first round, within the same budget.
            hint_query = ""
            hint_repos = set()
            if round_idx == 1 and search_hints and not strong_snap:
                hint_query = " OR ".join(f'"{h}"' for h in search_hints) + " skill size:<=60000"
                live_queries.insert(1, (hint_query, None))

            for q_idx, (live_q, sort_mode) in enumerate(live_queries):
                is_hint = live_q == hint_query
                if hint_query and q_idx >= 2:
                    q_idx -= 1
                budget = self._active_budget
                if budget and budget.search_requests >= budget.max_search_requests:
                    if not collected_repos_by_name:
                        budget.search_exhausted = True
                    break
                if time.time() < self._search_rate_limit_until:
                    break
                is_probe = False
                # Only the second slot, after an actual baseline search; no extra
                # Search or Core quota. The provider never chooses the endpoint.
                if (not is_hint and use_llm and not semantic_considered and q_idx == 1 and
                        self.semantic_planner.configured and budget is not None):
                    semantic_considered = True
                    remaining_ms = int((budget.max_wall_seconds -
                                       (time.monotonic() - budget.started)) * 1000)
                    probe, semantic = self.semantic_planner.propose(
                        task=task, keywords=keywords, required_entities=plan.required_entities,
                        alternatives=plan.optional_entity_groups, primary_anchor=lead_anchor,
                        remaining_ms=remaining_ms)
                    if probe is not None:
                        phrase = " ".join(dict.fromkeys(([lead_anchor] if lead_anchor else []) + probe.split()))
                        suggested = f"{phrase} skill size:<=60000"
                        if suggested != live_q and suggested not in dispatched_queries:
                            live_q = suggested
                            is_probe = True
                if budget and time.monotonic() - budget.started >= budget.max_wall_seconds:
                    budget.wall_exhausted = True
                    break
                q_str = urllib.parse.quote(live_q)
                url = f"https://api.github.com/search/repositories?q={q_str}&per_page=8"
                if sort_mode:
                    url += f"&sort={sort_mode}"
                # Trace the call boundary, not an asserted model output or
                # a guarantee of network traffic (the HTTP cache may serve it).
                dispatched_queries.append("[hint probe]" if is_hint else "[semantic probe]" if is_probe else live_q)
                if is_probe:
                    semantic["issued_probes"] = 1
                try:
                    search_res = self._http_get_json(url)
                except Exception as exc:
                    if self._handle_search_rate_limit(exc):
                        if stats_out is not None:
                            stats_out["rate_limited"] = True
                        if self._last_rate_limit_notice and self._last_rate_limit_notice not in errors:
                            errors.append(self._last_rate_limit_notice)
                    else:
                        errors.append("github_repo_search: hint request failed" if is_hint else f"github_repo_search: {exc}")
                    break  # Avoid burning extra calls on HTTP 403/429 rate-limit responses

                # Only authoritative empty searches qualify for a negative cache entry.
                if budget and (search_res.get("items") != [] or search_res.get("incomplete_results")
                               or search_res.get("total_count") or search_res.get("message")):
                    budget.incomplete = True
                for it in (search_res.get("items") or [])[:8]:
                    fn = str(it.get("full_name") or "")
                    if "/" not in fn or fn.casefold() in skip_repos:
                        continue
                    if int(it.get("size") or 0) > 60_000:
                        continue
                    if is_hint and fn.casefold() not in collected_repos_by_name:
                        hint_repos.add(fn.casefold())
                    elif not is_hint:
                        hint_repos.discard(fn.casefold())
                    collected_repos_by_name.setdefault(fn.casefold(), it)
                    if is_hint:
                        continue
                    md_sc = _score_repo_metadata(it, lead_anchor)
                    if md_sc[2] == 1:
                        any_skill_signal = True
                    if md_sc[1] == 1 and md_sc[2] == 1:
                        high_signal_repos.add(fn.casefold())

                # Early-stop once >= 2 strong repos (anchor + skill signal) are collected
                if len(high_signal_repos) >= 2:
                    break
                # Skip 3rd Round-1 template when neither of the first 2 searches returned any skill_signal repo
                if not is_hint and round_idx == 1 and q_idx == 1 and not any_skill_signal and not primary_quarantined_hint:
                    break

            if stats_out is not None and high_signal_repos:
                stats_out["had_strong_skill_repo"] = True

            strong_items: list[dict] = []
            weak_items: list[dict] = []
            for it in collected_repos_by_name.values():
                md_sc = _score_repo_metadata(it, lead_anchor)
                if md_sc[1] == 1 or md_sc[2] == 1:
                    strong_items.append(it)
                elif int(it.get("size") or 0) <= 2_500:
                    weak_items.append(it)

            strong_items.sort(key=lambda it: _score_repo_metadata(it, lead_anchor), reverse=True)
            weak_items.sort(key=lambda it: _score_repo_metadata(it, lead_anchor), reverse=True)
            repo_items = (strong_items + weak_items[:1])[:6]

            def _scan_repo(ritem: dict) -> list[tuple[float, str, str, str, str, list[dict]]]:
                fn = ritem["full_name"]
                attempted_repos.add(fn.casefold())
                owner, repo = fn.split("/", 1)
                repo_meta_toks = set(_split_subtokens(f"{owner} {repo} {ritem.get('description') or ''}"))
                size_kb = int(ritem.get("size") or 0)
                default_br = ritem.get("default_branch")
                tree: list[dict] | None = None
                branch: str = str(default_br or "main")

                # Lightweight Git Tree pre-check for larger (> 4MB) skill repos to avoid blind multi-MB zip downloads
                if not self._custom_http and size_kb > 4_000 and (
                    _probe_github_token() is not None or self._core_rate_limit_remaining >= 10
                ):
                    try:
                        t_branch, t_tree = self._get_repo_tree(owner, repo, ref=default_br)
                        branch = t_branch
                        if not any(
                            item["path"] == "SKILL.md" or item["path"].endswith("/SKILL.md")
                            for item in t_tree
                        ):
                            return []
                        tree = t_tree
                    except Exception:
                        tree = None

                if tree is None:
                    try:
                        branch, tree = self._scan_repo_skills_zero_quota(
                            owner,
                            repo,
                            ref=default_br,
                            fallback_api=self._custom_http,
                        )
                    except Exception:
                        return []

                hits_list = []
                for item in tree:
                    p = item["path"]
                    if p == "SKILL.md" or p.endswith("/SKILL.md"):
                        if stats_out is not None and fn.casefold() not in hint_repos:
                            stats_out["found_any_skill_md"] = True
                        pref = p[: -len("SKILL.md")].rstrip("/")
                        path_toks = set(_split_subtokens(f"{owner} {repo} {pref}"))
                        combined = path_toks | repo_meta_toks
                        if fn.casefold() in hint_repos:
                            if not any((owner, repo, pref) == (t[1], t[2], t[4]) for t in candidate_targets):
                                hint_keys.add((owner, repo, pref))
                                hits_list.append((1.0, owner, repo, branch, pref, tree))
                            continue
                        if anchor_set and not (combined & anchor_set):
                            continue
                        h = len(path_toks & all_match_terms) + 1.5 * len(path_toks & anchor_set) + 0.5 * len(repo_meta_toks & anchor_set)
                        if h > 0:
                            hits_list.append((float(h), owner, repo, branch, pref, tree))
                return hits_list

            search_deadline = self._active_budget.started + self._active_budget.max_wall_seconds
            repos_with_anchor_hits: set[str] = set()
            for it in repo_items:
                if time.monotonic() >= search_deadline or self._active_budget.wall_exhausted:
                    break
                sub = _scan_repo(it)
                if sub:
                    found.extend(sub)
                    if any(x[0] >= 1.5 for x in sub):
                        repos_with_anchor_hits.add(str(it["full_name"]).casefold())
                    if len(repos_with_anchor_hits) >= 2 and len(found) >= 2:
                        break
            return found

        round1_stats: dict = {"had_strong_skill_repo": False, "found_any_skill_md": False, "rate_limited": False}
        if (queries or search_hints) and need_live_repo_search:
            live_hits = _live_github_search(
                exclude_repos=attempted_repos,
                round_idx=1,
                primary_quarantined_hint=False,
                stats_out=round1_stats,
            )
            if live_hits and not strong_snap and primary_anchors:
                # Filter out un-anchored / umbrella / foreign-platform snapshot hits so snapshot IDF never starves live repos
                candidate_targets = [
                    t
                    for t in candidate_targets
                    if (
                        (t[1], t[2], t[4]) in snap_meta_by_key
                        and _is_strong_snapshot_match(snap_meta_by_key[(t[1], t[2], t[4])], primary_anchors, query_norm_tokens, plan)
                    )
                ]
            candidate_targets.extend(live_hits)

        def _dedupe_and_rank(raw_targets: list[tuple[float, str, str, str, str, list[dict]]]) -> list[tuple[float, str, str, str, str, list[dict]]]:
            ordered = sorted(raw_targets, key=lambda t: (-t[0], _prefix_priority(t[4]), t[1], t[2]))
            deduped: list[tuple[float, str, str, str, str, list[dict]]] = []
            overflow_candidates: list[tuple[float, str, str, str, str, list[dict]]] = []
            seen_keys: set[tuple[str, str, str]] = set()
            seen_leaf_per_repo: set[tuple[str, str, str]] = set()
            repo_counts: Counter[tuple[str, str]] = Counter()
            for sc, owner, repo, branch, pref, tree in ordered:
                key = (owner, repo, pref)
                leaf = (PurePosixPath(pref).name if pref else repo).casefold()
                repo_id = (owner.casefold(), repo.casefold())
                leaf_key = (*repo_id, leaf)
                if key in seen_keys or leaf_key in seen_leaf_per_repo:
                    continue
                seen_keys.add(key)
                seen_leaf_per_repo.add(leaf_key)
                item = (sc, owner, repo, branch, pref, tree)
                if repo_counts[repo_id] < 2:
                    deduped.append(item)
                    repo_counts[repo_id] += 1
                    if len(deduped) >= max_candidates:
                        break
                else:
                    overflow_candidates.append(item)
            if len(deduped) < max_candidates and overflow_candidates:
                deduped.extend(overflow_candidates[: max_candidates - len(deduped)])
            return deduped

        deduped_targets = _dedupe_and_rank(candidate_targets)

        def _fetch_and_assess(tgt: tuple[float, str, str, str, str, list[dict]]) -> tuple[dict | None, str | None]:
            _, owner, repo, branch, pref, tree = tgt
            attempted_repos.add(f"{owner}/{repo}".casefold())
            local_dir = self._download_skill_folder(owner, repo, branch, pref, tree)
            if local_dir is None:
                self._active_budget.incomplete = True
                return None, None
            try:
                is_quarantine_slug = local_dir.parent.resolve() == self.quarantine_dir.resolve()
            except OSError:
                is_quarantine_slug = False
            try:
                cur_man_obj = build_package_manifest(local_dir, strict=False, include_bytes_snapshot=True)
                cur_man = cur_man_obj["manifest_sha256"]
                state_dir = self.quarantine_dir.parent / "state"
                prov = (
                    get_verified_provenance(state_dir, "quarantine", local_dir.name, current_manifest_sha256=cur_man)
                    if is_valid_sha256_hex(cur_man)
                    else None
                )
                disp = get_unverified_display_metadata(state_dir, "quarantine", local_dir.name) if prov is None else None
                log_name = (
                    (prov.get("logical_name") if prov else None)
                    or (disp.get("logical_name") if disp else None)
                    or (PurePosixPath(pref).name if (is_quarantine_slug and pref) else (repo if is_quarantine_slug else local_dir.name))
                )
                ver_owner = prov.get("source_owner") if prov else None
                rep = assess_skill(
                    local_dir,
                    package_path=local_dir.name,
                    logical_name=log_name,
                    source_url=f"https://github.com/{owner}/{repo}",
                    verified_source_owner=ver_owner,
                    precomputed_manifest=cur_man_obj,
                )
            except Exception as exc:
                return None, f"{owner}/{repo}/{pref}: {exc}"
            snap_meta = snap_meta_by_key.get((owner, repo, pref)) if getattr(tree, "snapshot", False) else None
            branch = _bound_commit(prov) or branch
            if not fetch_admissible(prov, local_dir):
                self._active_budget.incomplete = True
            elif snap_meta is None or snap_meta.get("source_kind") == "discovered":
                self._remember_discovery(owner, repo, branch, pref, rep, cur_man_obj)
            return {
                "path": local_dir.name,
                **{k: prov[k] for k in _COVERAGE_KEYS if prov and k in prov},
                "dir_name": local_dir.name,
                "logical_name": log_name,
                "abs_path": str(local_dir.resolve()),
                "source_url": f"https://github.com/{owner}/{repo}/tree/{branch}/{pref}".rstrip("/"),
                "repo_slug": f"{owner}/{repo}",
                "skill_prefix": pref,
                **({"recall_source": "hint_only"} if (owner, repo, pref) in hint_keys else {}),
                "from_snapshot": snap_meta is not None,
                "snap_meta": snap_meta,
                "assessment": rep,
            }, None

        def _run_fetch_batch(batch: list[tuple[float, str, str, str, str, list[dict]]]) -> list[dict]:
            out: list[dict] = []
            if len(batch) <= 1 or self._custom_http:
                dl_results = [_fetch_and_assess(tgt) for tgt in batch]
            else:
                with ThreadPoolExecutor(max_workers=min(2, len(batch))) as pool:
                    dl_results = list(pool.map(_fetch_and_assess, batch))
            for pkg_item, err in dl_results:
                if err:
                    errors.append(err)
                elif pkg_item is not None:
                    out.append(pkg_item)
            return out

        # Progressive hit-early-stop vetting: check top-2 first before fetching tail candidates
        def _matches_primary(pkg: dict) -> bool:
            assess = pkg.get("assessment", {})
            leaf = PurePosixPath(pkg.get("skill_prefix") or "").name or str(pkg.get("logical_name") or "")
            raw = read_skill_text(pkg)
            repo = pkg.get("repo_slug", "").split("/")[-1]
            if pkg.get("recall_source") == "hint_only":
                fields = parse_frontmatter(raw)
                metadata = " ".join((leaf, str(assess.get("name") or ""),
                                     str(fields.get("description") or ""),
                                     str((assess.get("context_profile") or {}).get("headings") or []),
                                     str(fields.get("tags") or [])))
                if not matches_task_anchors(plan, metadata, task, keywords):
                    return False
            if not pkg.get("from_snapshot") and not _live_entity_anchors(plan, repo, leaf, raw):
                return False
            context = leaf if pkg.get("from_snapshot") else f"{repo} {leaf}"
            if not plan.accepts_assessment(context, assess, raw):
                return False
            if plan.entities or not primary_anchors:
                return True
            ctx = assess.get("context_profile") or {}
            hay = " ".join([leaf, assess.get("name") or "",
                            assess.get("declared_tags", {}).get("purpose") or "",
                            *(ctx.get("headings") or []), *(ctx.get("doc_chunks") or []), raw])
            return bool(set(primary_anchors) & set(_split_subtokens(hay)))

        def _sufficient_clean_hits(pkgs: list[dict]) -> bool:
            return any(
                p["assessment"]["quality_tier"] == "A"
                and not p["assessment"]["review_reasons"]
                and fetch_admissible(p, p.get("abs_path"))
                and _matches_primary(p)
                and (not p.get("from_snapshot") or _is_strong_snapshot_match(p["snap_meta"], primary_anchors, query_norm_tokens, plan))
                for p in pkgs
            )

        downloaded_pkgs: list[dict] = []
        if len(deduped_targets) > 2:
            downloaded_pkgs.extend(_run_fetch_batch(deduped_targets[:2]))
            if not _sufficient_clean_hits(downloaded_pkgs):
                downloaded_pkgs.extend(_run_fetch_batch(deduped_targets[2:]))
        else:
            downloaded_pkgs.extend(_run_fetch_batch(deduped_targets))

        clean_ab = [
            p
            for p in downloaded_pkgs
            if (p["assessment"]["quality_tier"] in ("A", "B"))
            and not p["assessment"]["review_reasons"]
            and fetch_admissible(p)
            and _matches_primary(p)
            and (
                not p.get("from_snapshot")
                or _is_strong_snapshot_match(p["snap_meta"], primary_anchors, query_norm_tokens, plan)
            )
        ]
        exact_quarantined = any(
            primary_anchors
            and (p["assessment"]["quality_tier"] == "D" or bool(p["assessment"]["review_reasons"]))
            and extract_logical_skill_name(
                p["path"],
                explicit_name=p.get("logical_name"),
                managed_slug=True,
            ).casefold() == primary_anchors[0]
            for p in downloaded_pkgs
        )
        primary_snap_quarantined_early = any(
            p.get("from_snapshot")
            and (p["assessment"]["quality_tier"] == "D" or bool(p["assessment"]["review_reasons"]))
            and _matches_primary(p)
            for p in downloaded_pkgs
        )
        live_quarantined_anchor = any(
            not p.get("from_snapshot")
            and (p["assessment"]["quality_tier"] == "D" or bool(p["assessment"]["review_reasons"]))
            and _matches_primary(p)
            for p in downloaded_pkgs
        )
        should_run_round2 = (
            not clean_ab
            and not exact_quarantined
            and bool(queries)
            and bool(primary_anchors)
            and not round1_stats.get("rate_limited")
            and (
                not need_live_repo_search
                or primary_snap_quarantined_early
                or live_quarantined_anchor
                or round1_stats["found_any_skill_md"]
                or round1_stats["had_strong_skill_repo"]
            )
        )
        if should_run_round2:
            hubs = {h.casefold() for h in self.hubs}
            unresolved_hubs.update(
                p["repo_slug"].casefold() for p in downloaded_pkgs
                if p.get("from_snapshot") and p.get("inventory_complete") is False
                and p["repo_slug"].casefold() in hubs
            )
            live_extra = _dedupe_and_rank(
                _live_github_search(
                    exclude_repos=attempted_repos,
                    round_idx=(2 if need_live_repo_search else 1),
                    primary_quarantined_hint=primary_snap_quarantined_early,
                )
            )
            already = {(t[1], t[2], t[4]) for t in deduped_targets}
            live_new = [t for t in live_extra if (t[1], t[2], t[4]) not in already
                        or f"{t[1]}/{t[2]}".casefold() in unresolved_hubs][: max(4, max_candidates)]
            if live_new:
                refreshed = _run_fetch_batch(live_new)
                refreshed_keys = {(p["repo_slug"], p["skill_prefix"]) for p in refreshed}
                downloaded_pkgs = [
                    p for p in downloaded_pkgs
                    if (p["repo_slug"], p["skill_prefix"]) not in refreshed_keys
                ] + refreshed

        primary_snap_quarantined = any(
            p.get("from_snapshot")
            and (p["assessment"]["quality_tier"] == "D" or bool(p["assessment"]["review_reasons"]))
            and _matches_primary(p)
            for p in downloaded_pkgs
        )
        live_primary_clean = [
            p
            for p in downloaded_pkgs
            if not p.get("from_snapshot")
            and (p["assessment"]["quality_tier"] in ("A", "B"))
            and not p["assessment"]["review_reasons"]
            and fetch_admissible(p)
            and _matches_primary(p)
        ]

        # Prune off-domain / umbrella snapshot bystanders when live primary clean hits exist OR a primary snapshot skill was quarantined
        pruned_pkgs: list[dict] = []
        for p in downloaded_pkgs:
            is_bad = (p["assessment"]["quality_tier"] == "D") or bool(p["assessment"]["review_reasons"])
            if is_bad:
                # Always keep quarantined D-tier items so select_candidates / caller retains full security audit trail
                pruned_pkgs.append(p)
                continue
            if (p.get("recall_source") or plan.entities or plan.weak_expansions) and not _matches_primary(p):
                continue
            if p.get("from_snapshot"):
                if live_primary_clean and (
                    not _matches_primary(p)
                    or not _is_strong_snapshot_match(p["snap_meta"], primary_anchors, query_norm_tokens, plan)
                ):
                    continue
                if primary_snap_quarantined and not _matches_primary(p):
                    continue
            pruned_pkgs.append(p)

        def _prune_cache_if_needed() -> None:
            if not self._custom_http:
                try:
                    active_paths = {Path(p["abs_path"]) for p in downloaded_pkgs if p.get("abs_path")}
                    enforce_cache_quota(self.quarantine_dir.parent, exclude_paths=active_paths)
                except Exception:
                    pass

        has_clean_survivor = any(
            (p["assessment"]["quality_tier"] in ("A", "B")) and not p["assessment"]["review_reasons"]
            and fetch_admissible(p)
            for p in pruned_pkgs
        )
        if not downloaded_pkgs or (primary_snap_quarantined and not has_clean_survivor):
            if downloaded_pkgs:
                review_only = [
                    {
                        "path": p["path"],
                        "abs_path": p.get("abs_path"),
                        "source_url": p.get("source_url"),
                        "assessment": p["assessment"],
                        "review_reasons": list(p["assessment"].get("review_reasons", [])),
                        "quality_tier": p["assessment"].get("quality_tier"),
                    }
                    for p in pruned_pkgs
                    if (p["assessment"]["quality_tier"] == "D") or bool(p["assessment"]["review_reasons"])
                ]
                out_blocked = {
                    "queries_planned": base_queries,
                    "queries_used": dispatched_queries,
                    "semantic": semantic,
                    "used_llm_refiner": bool(semantic["issued_probes"]),
                    "candidates_downloaded": len(downloaded_pkgs),
                    "abstained": True,
                    "abstention_reason": "primary_candidate_quarantined_no_clean_replacement",
                    "shortlist": [],
                    "quarantined_blocked": review_only,
                    "errors": errors,
                }
                if self._last_rate_limit_notice:
                    out_blocked["rate_limit_notice"] = self._last_rate_limit_notice
                _prune_cache_if_needed()
                return out_blocked
            out_empty = {
                "queries_planned": base_queries,
                "queries_used": dispatched_queries,
                "semantic": semantic,
                "used_llm_refiner": bool(semantic["issued_probes"]),
                "candidates_downloaded": 0,
                "abstained": True,
                "shortlist": [],
                "quarantined_blocked": [],
                "errors": errors,
            }
            if self._last_rate_limit_notice:
                out_empty["rate_limit_notice"] = self._last_rate_limit_notice
            _prune_cache_if_needed()
            return out_empty

        cat = {
            "schema_version": 4,
            "packages": pruned_pkgs,
            "relations": [],
            "errors": [],
            "skipped_directory_links": [],
        }
        ranked = select_candidates(
            cat,
            task,
            keywords=keywords,
            limit=max_candidates,
            primary_anchors=primary_anchors,
        )
        # Relevance filtering must not erase quarantine decisions.
        reviewed = {c["path"] for c in ranked["review"]}
        for pkg in pruned_pkgs:
            report = pkg["assessment"]
            if pkg["path"] not in reviewed and (report["quality_tier"] == "D" or report.get("review_reasons")):
                ranked["review"].append({
                    "path": pkg["path"], "quality_tier": report["quality_tier"],
                    "review_reasons": report.get("review_reasons", []), "score": 0,
                })
        by_path = {p["path"]: p for p in downloaded_pkgs}
        for group in (ranked["shortlist"], ranked["review"]):
            for c in group:
                meta = by_path.get(c["path"], {})
                c.update({k: meta[k] for k in _COVERAGE_KEYS if k in meta})
                c["abs_path"] = meta.get("abs_path")
                c["source_url"] = meta.get("source_url")
                c["logical_name"] = meta.get("logical_name") or extract_logical_skill_name(c["path"], managed_slug=True)
                c["repo_slug"] = meta.get("repo_slug") or ""
                if meta.get("recall_source"):
                    c["recall_source"] = meta["recall_source"]
                c["assessment"] = meta.get("assessment")
                if (c.get("assessment") or {}).get("impersonation_findings"):
                    c["score"] = round(float(c.get("score") or 0.0) * 0.55, 5)
        ranked["shortlist"].sort(
            key=lambda item: (
                -round(float(item.get("score") or 0.0), 6),
                item.get("quality_tier", "Z"),
                str(item.get("logical_name") or item.get("path") or "").casefold(),
                str(item.get("path") or ""),
            )
        )

        post_veto_reason: str | None = None
        if (primary_anchors or plan.weak_expansions) and ranked["shortlist"]:
            filtered_shortlist: list[dict] = []
            for c in ranked["shortlist"]:
                if _matches_primary(by_path[c["path"]]):
                    filtered_shortlist.append(c)
            if not filtered_shortlist:
                ranked["shortlist"] = []
                ranked["abstained"] = True
                post_veto_reason = "online_candidates_missed_primary_entity"
            else:
                ranked["shortlist"] = filtered_shortlist
                if not ranked.get("abstained"):
                    _prefer_focused_a(filtered_shortlist, plan)

        # Restrict results after the existing audit path and search budget have
        # finished; this relevance rule never dispatches another remote query or
        # erases an item's quarantine record.
        if ranked["shortlist"]:
            retained = []
            for candidate in ranked["shortlist"]:
                source = by_path.get(candidate["path"], {})
                owner, _, repo = str(source.get("repo_slug") or "").partition("/")
                if repository_metadata_allowed(
                    source.get("skill_prefix") or "", task, keywords, owner=owner, repo=repo,
                ):
                    retained.append(candidate)
            if not retained:
                ranked["abstained"] = True
                post_veto_reason = "online_candidates_repository_internal_only"
            ranked["shortlist"] = retained

        res_payload = {
            "queries_planned": base_queries,
            "queries_used": dispatched_queries,
            "semantic": semantic,
            "used_llm_refiner": bool(semantic["issued_probes"]),
            "candidates_downloaded": len(downloaded_pkgs),
            "abstained": ranked.get("abstained", False),
            "shortlist": ranked["shortlist"],
            "quarantined_blocked": ranked["review"],
            "errors": errors,
        }
        if post_veto_reason:
            res_payload["abstention_reason"] = post_veto_reason
        if self._last_rate_limit_notice:
            res_payload["rate_limit_notice"] = self._last_rate_limit_notice
        _prune_cache_if_needed()
        return res_payload
