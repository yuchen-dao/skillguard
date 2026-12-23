"""Live GitHub Agent Skill discovery, snapshot search, and concurrent quarantined multi-file downloader."""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import contextlib
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from .bilingual_dict import (
    DOMAIN_ALIASES,
    ZH_LIGHT_STOPWORDS,
    extract_zh_tech_expansions,
    translate_zh_to_english_query,
)
from .engine import assess_skill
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
from .http_client import DiskHTTPCache
from .llm_refiner import refine_search_queries
from .paths import enforce_cache_quota
from .retriever import _light_en_stem, select_candidates

DEFAULT_SKILL_HUBS: tuple[str, ...] = (
    "anthropics/skills",
    "vercel-labs/agent-skills",
    "expo/skills",
    "huggingface/skills",
    "K-Dense-AI/claude-scientific-skills",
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


def collect_skill_rel_files(skill_prefix: str, tree: list[dict]) -> list[str]:
    """Collect safe candidate relative paths for a skill folder from a Git tree."""
    norm_prefix = skill_prefix.strip("/")
    prefix_slash = f"{norm_prefix}/" if norm_prefix else ""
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
        if rel != "SKILL.md" and any(
            other["path"].startswith(f"{prefix_slash}{parts[0]}/") and other["path"].endswith("/SKILL.md")
            for other in tree
            if other.get("path") != f"{prefix_slash}SKILL.md"
        ):
            continue
        is_allowed_asset = rel.startswith(_ALLOWED_SUBDIRS) or rel.endswith(_ALLOWED_CODE_DOC_EXTS)
        if (rel in _TOP_META_NAMES or is_allowed_asset) and int(item.get("size") or 0) <= _MAX_BYTES_PER_FILE:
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


def _has_alpha_and_not_pure_number(tok: str) -> bool:
    return bool(tok) and len(tok) >= 2 and any(ch.isalpha() for ch in tok) and not re.fullmatch(r"\d+(?:\.\d+)*", tok)


def _extract_query_components(task: str, keywords: tuple[str, ...] = ()) -> tuple[list[str], list[str]]:
    """Return ordered (core_technical_tokens, alias_tokens) with Chinese filler verbs & pure numbers stripped."""
    raw = " ".join([task, *keywords]).strip()
    en_tokens = [
        w
        for w in re.findall(r"[a-z0-9][a-z0-9_-]*", raw.casefold())
        if w not in _EN_STOP and _has_alpha_and_not_pure_number(w)
    ]

    zh_tech_hits = extract_zh_tech_expansions(raw)
    zh_tech_tokens: list[str] = []
    matched_zh_phrases = {zh for zh, _ in zh_tech_hits}
    for _, terms in zh_tech_hits:
        for t in terms:
            tl = t.casefold()
            if tl not in _EN_STOP and tl not in zh_tech_tokens and _has_alpha_and_not_pure_number(tl):
                zh_tech_tokens.append(tl)

    _, pairs = translate_zh_to_english_query(raw)
    cedict_tokens: list[str] = []
    for zh, glosses in pairs:
        if zh in ZH_LIGHT_STOPWORDS or any(zh in p and len(zh) < len(p) for p in matched_zh_phrases):
            continue
        added = 0
        for g in glosses[:4]:
            for w in re.findall(r"[a-z0-9]+", g.casefold()):
                if w not in _EN_STOP and _has_alpha_and_not_pure_number(w) and w not in cedict_tokens:
                    cedict_tokens.append(w)
                    added += 1
                    if added >= 2:
                        break
            if added >= 2:
                break

    core = list(dict.fromkeys([*en_tokens, *zh_tech_tokens, *cedict_tokens]))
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
    return core, aliases


def _is_strong_snapshot_match(
    cand: dict,
    primary_anchors: list[str],
    query_tokens: set[str],
) -> bool:
    """Return True only if snapshot hit cleanly covers a primary anchor and isn't an umbrella/foreign-platform container."""
    if not primary_anchors:
        return False
    anchor = primary_anchors[0].casefold()
    raw_path = str(cand.get("path") or "")
    path_leaf = PurePosixPath(raw_path).parent.name if raw_path.endswith("/SKILL.md") else ""
    leaf = str(cand.get("leaf") or cand.get("name") or path_leaf or "").casefold()
    leaf_tokens = set(_split_subtokens(leaf))
    meta_tokens = set(_split_subtokens(
        f"{cand.get('name', '')} {leaf} {cand.get('description', '')} {cand.get('headings', '')}"
    ))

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
    core, aliases = _extract_query_components(task, keywords)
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
    if not queries and task.strip():
        queries.append(task.strip()[:60])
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
        http_get_json=None,
        http_get_bytes=None,
    ) -> None:
        self.quarantine_dir = Path(quarantine_dir)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.hubs = hubs
        self.timeout = timeout
        self._explicit_index_path = Path(index_path) if index_path else None
        self._custom_http = (http_get_json is not None) or (http_get_bytes is not None)
        self._disk_cache = (
            None
            if self._custom_http
            else DiskHTTPCache(Path(http_cache_dir) if http_cache_dir else (self.quarantine_dir.parent / "http_cache"))
        )
        self._tree_cache: dict[str, tuple[float, str, list[dict]]] = {}
        self._archive_locks: dict[str, threading.Lock] = {}
        self._archive_locks_guard = threading.Lock()
        self._oversized_archives: set[str] = set()
        self._index_cache: dict | None = None
        self._index_cache_path: Path | None = None
        self._search_rate_limit_until: float = 0.0
        self._core_rate_limit_remaining: int = 60
        self._last_rate_limit_notice: str | None = None
        self._http_get_json = http_get_json or self._default_get_json
        self._http_get_bytes = http_get_bytes or self._default_get_bytes

    def _headers(self) -> dict[str, str]:
        hdrs = {"User-Agent": "SkillGuard-Plugin/1.2", "Accept": "application/vnd.github+json"}
        tok = _probe_github_token()
        if tok:
            hdrs["Authorization"] = f"Bearer {tok}"
        return hdrs

    def _record_rate_limit_headers(self, url: str, hdrs: dict[str, str]) -> None:
        if not hdrs:
            return
        res = str(hdrs.get("x-ratelimit-resource") or ("search" if "/search/" in url else "core")).casefold()
        rem_raw = hdrs.get("x-ratelimit-remaining")
        reset_raw = hdrs.get("x-ratelimit-reset")
        try:
            rem = int(rem_raw) if rem_raw is not None else None
        except ValueError:
            rem = None
        try:
            reset_ts = float(reset_raw) if reset_raw is not None else (time.time() + 60.0)
        except ValueError:
            reset_ts = time.time() + 60.0
        if res == "core" and rem is not None:
            self._core_rate_limit_remaining = rem
        elif res == "search" and rem is not None and rem <= 0:
            self._search_rate_limit_until = min(max(reset_ts, time.time() + 15.0), time.time() + 300.0)
            self._last_rate_limit_notice = "GitHub Search API quota exhausted; using local snapshot fallback. Run 'gh auth login' or set GITHUB_TOKEN."

    def _handle_search_rate_limit(self, exc: BaseException) -> bool:
        code = getattr(exc, "code", None)
        msg = str(exc).casefold()
        is_rl = (code in (403, 429)) or ("403" in msg) or ("429" in msg) or ("rate limit" in msg)
        if not is_rl:
            return False
        hdrs = getattr(exc, "headers", None) or {}
        reset_ts = time.time() + 60.0
        retry_after = hdrs.get("Retry-After") if hasattr(hdrs, "get") else None
        reset_hdr = hdrs.get("X-RateLimit-Reset") if hasattr(hdrs, "get") else None
        if retry_after:
            try:
                reset_ts = time.time() + float(retry_after)
            except ValueError:
                pass
        elif reset_hdr:
            try:
                reset_ts = float(reset_hdr)
            except ValueError:
                pass
        self._search_rate_limit_until = min(max(reset_ts, time.time() + 15.0), time.time() + 300.0)
        self._last_rate_limit_notice = "GitHub Search API rate limited (403/429); falling back to local snapshot. Run 'gh auth login' or set GITHUB_TOKEN."
        return True

    def _default_get_json(self, url: str) -> dict:
        assert self._disk_cache is not None
        ttl = 3600 if "/search/repositories" in url else 21_600
        res = self._disk_cache.get_json(url, headers=self._headers(), timeout=self.timeout, ttl_seconds=ttl)
        self._record_rate_limit_headers(url, self._disk_cache.last_response_headers)
        return res

    def _default_get_bytes(self, url: str) -> bytes:
        assert self._disk_cache is not None
        return self._disk_cache.get_bytes(
            url,
            headers={"User-Agent": "SkillGuard-Plugin/1.1"},
            timeout=self.timeout,
            ttl_seconds=43_200,
            max_bytes=_MAX_BYTES_PER_FILE + 1,
        )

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

    def _get_repo_tree(self, owner: str, repo: str, ref: str | None = None) -> tuple[str, list[dict]]:
        cache_key = f"{owner}/{repo}@{ref or 'HEAD'}"
        now = time.time()
        cached = self._tree_cache.get(cache_key)
        if cached and (now - cached[0]) < 3600:
            return cached[1], cached[2]

        branch = ref
        if not branch:
            try:
                meta = self._http_get_json(f"https://api.github.com/repos/{owner}/{repo}")
                branch = str(meta.get("default_branch") or "main")
            except Exception:
                branch = "main"

        data = self._http_get_json(
            f"https://api.github.com/repos/{owner}/{repo}/git/trees/{urllib.parse.quote(branch)}?recursive=1"
        )
        tree = [item for item in data.get("tree", []) if item.get("type") == "blob" and item.get("path")]
        self._tree_cache[cache_key] = (now, branch, tree)
        return branch, tree

    @staticmethod
    def _extract_skill_from_archive_bytes(archive_bytes: bytes, norm_prefix: str, dest_root: Path) -> int:
        """Safely extract prioritized skill files from a GitHub repo archive enforcing zip-slip & size caps."""
        if not archive_bytes or len(archive_bytes) > _MAX_ARCHIVE_BYTES:
            return 0
        try:
            zf = zipfile.ZipFile(io.BytesIO(archive_bytes))
        except zipfile.BadZipFile:
            return 0

        synthetic_tree: list[dict] = []
        zip_map: dict[str, zipfile.ZipInfo] = {}
        with zf:
            for info in zf.infolist():
                if info.is_dir() or "/" not in info.filename:
                    continue
                if ".." in PurePosixPath(info.filename).parts:
                    continue
                repo_rel = info.filename.split("/", 1)[1]
                if not repo_rel or repo_rel.startswith("/"):
                    continue
                synthetic_tree.append({"type": "blob", "path": repo_rel, "size": info.file_size})
                zip_map[repo_rel] = info

            skill_files = collect_skill_rel_files(norm_prefix, synthetic_tree)
            if "SKILL.md" not in skill_files:
                return 0
            prefix_slash = f"{norm_prefix}/" if norm_prefix else ""
            md_info = zip_map.get(f"{prefix_slash}SKILL.md")
            if md_info is None or md_info.file_size > _MAX_BYTES_PER_FILE:
                return 0
            doc_bytes = zf.read(md_info)
            if len(doc_bytes) > _MAX_BYTES_PER_FILE:
                return 0
            doc_text = doc_bytes.decode("utf-8", errors="ignore")
            selected = prioritize_skill_files(skill_files, doc_text=doc_text, cap=_MAX_FILES_PER_SKILL)

            dest_resolved = dest_root.resolve()
            extracted = 0
            for rel in selected:
                info = zip_map.get(f"{prefix_slash}{rel}")
                if info is None:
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
            return extracted

    def _download_skill_from_codeload(
        self,
        owner: str,
        repo: str,
        branch: str,
        norm_prefix: str,
        dest_root: Path,
    ) -> int:
        """Download a cached hub zip via codeload.github.com (single-flight per repo) and extract one skill."""
        if self._custom_http or self._disk_cache is None:
            return 0
        repo_key = f"{owner}/{repo}"
        if repo_key in self._oversized_archives:
            return 0
        url = f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/{urllib.parse.quote(branch)}"
        with self._archive_locks_guard:
            lock = self._archive_locks.setdefault(url, threading.Lock())
        with lock:
            if repo_key in self._oversized_archives:
                return 0
            try:
                archive_bytes = self._disk_cache.get_bytes(
                    url,
                    headers={"User-Agent": "SkillGuard-Plugin/1.1"},
                    timeout=25.0,
                    ttl_seconds=43_200,
                    max_bytes=_MAX_ARCHIVE_BYTES + 1,
                )
            except Exception:
                return 0
            if len(archive_bytes) > _MAX_ARCHIVE_BYTES:
                self._oversized_archives.add(repo_key)
                return 0
        return self._extract_skill_from_archive_bytes(archive_bytes, norm_prefix, dest_root)

    def _download_skill_from_git_sparse(
        self,
        owner: str,
        repo: str,
        branch: str,
        norm_prefix: str,
        dest_root: Path,
    ) -> int:
        """Fetch only the target skill folder cleanly via blobless git sparse-checkout (no REST quota, fast on >25MB hubs)."""
        if self._custom_http or not norm_prefix:
            return 0
        git_bin = shutil.which("git")
        if not git_bin:
            return 0

        git_cfg: list[str] = []
        ca_file = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
        if ca_file and Path(ca_file).is_file():
            git_cfg = ["-c", "http.sslBackend=openssl", "-c", f"http.sslCAInfo={ca_file}"]

        repo_hash = hashlib.sha256(f"{owner}/{repo}@{branch}".encode("utf-8")).hexdigest()[:8]
        repo_cache_prefix = _safe_slug(f"{owner}__{repo}__{branch}")[:86].rstrip("_") or "repo"
        repo_cache = self.quarantine_dir.parent / "git_cache" / f"{repo_cache_prefix}__{repo_hash}"
        lock_key = f"git:{owner}/{repo}@{branch}"
        with self._archive_locks_guard:
            lock = self._archive_locks.setdefault(lock_key, threading.Lock())

        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        with lock:
            try:
                if (repo_cache / ".git").is_dir():
                    try:
                        age = time.time() - (repo_cache / ".git").stat().st_mtime
                        if age > _PROVENANCE_TTL_SECONDS:
                            shutil.rmtree(repo_cache, ignore_errors=True)
                    except OSError:
                        pass

                if not (repo_cache / ".git").is_dir():
                    repo_cache.parent.mkdir(parents=True, exist_ok=True)
                    if repo_cache.exists():
                        shutil.rmtree(repo_cache, ignore_errors=True)
                    active_cfg = list(git_cfg)
                    clone_cmd = [
                        git_bin, *active_cfg, "clone", "--depth", "1", "--filter=blob:none", "--sparse",
                        "--branch", branch, f"https://github.com/{owner}/{repo}.git", str(repo_cache),
                    ]
                    p_clone = subprocess.run(clone_cmd, capture_output=True, env=env, timeout=25)
                    if p_clone.returncode != 0 and not active_cfg:
                        # Retry with OpenSSL backend on Windows if Schannel fails on proxy/corporate CA
                        openssl_cfg = ["-c", "http.sslBackend=openssl"]
                        p_clone = subprocess.run(
                            [
                                git_bin, *openssl_cfg, "clone", "--depth", "1",
                                "--filter=blob:none", "--sparse", "--branch", branch,
                                f"https://github.com/{owner}/{repo}.git", str(repo_cache),
                            ],
                            capture_output=True,
                            env=env,
                            timeout=25,
                        )
                        if p_clone.returncode == 0:
                            active_cfg = openssl_cfg
                    if p_clone.returncode != 0:
                        shutil.rmtree(repo_cache, ignore_errors=True)
                        return 0
                else:
                    active_cfg = list(git_cfg)

                src_dir = (repo_cache / norm_prefix).resolve()
                if not src_dir.is_relative_to(repo_cache.resolve()):
                    return 0
                if not (src_dir / "SKILL.md").is_file():
                    p_sparse = subprocess.run(
                        [git_bin, *active_cfg, "-C", str(repo_cache), "sparse-checkout", "add", norm_prefix],
                        capture_output=True,
                        env=env,
                        timeout=45,
                    )
                    if p_sparse.returncode != 0 and not active_cfg:
                        p_sparse = subprocess.run(
                            [git_bin, "-c", "http.sslBackend=openssl", "-C", str(repo_cache), "sparse-checkout", "add", norm_prefix],
                            capture_output=True,
                            env=env,
                            timeout=45,
                        )
                    if p_sparse.returncode != 0 or not (src_dir / "SKILL.md").is_file():
                        return 0

                rel_files: list[str] = []
                for p in src_dir.rglob("*"):
                    if p.is_symlink() or not p.is_file():
                        continue
                    rel = p.relative_to(src_dir).as_posix()
                    parts = PurePosixPath(rel).parts
                    if ".git" in parts or ".." in parts:
                        continue
                    if rel != "SKILL.md" and any((src_dir / parts[0] / "SKILL.md").is_file() for _ in (0,) if len(parts) > 1):
                        continue
                    try:
                        if p.lstat().st_size <= _MAX_BYTES_PER_FILE:
                            rel_files.append(rel)
                    except OSError:
                        continue

                if "SKILL.md" not in rel_files:
                    return 0

                doc_text = (src_dir / "SKILL.md").read_text(encoding="utf-8", errors="ignore")
                selected = prioritize_skill_files(rel_files, doc_text=doc_text, cap=_MAX_FILES_PER_SKILL)
                dest_resolved = dest_root.resolve()
                copied = 0
                for rel in selected:
                    out_path = (dest_root / rel).resolve()
                    if not out_path.is_relative_to(dest_resolved):
                        continue
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_dir / rel, out_path)
                    copied += 1
                return copied
            except Exception:
                return 0

    def _download_skill_folder(
        self,
        owner: str,
        repo: str,
        branch: str,
        skill_prefix: str,
        tree: list[dict],
    ) -> Path | None:
        """Concurrently download SKILL.md + safe bundled files into quarantine (never executing code)."""
        norm_prefix = skill_prefix.strip("/")
        prefix_slash = f"{norm_prefix}/" if norm_prefix else ""

        skill_files = collect_skill_rel_files(norm_prefix, tree)
        if "SKILL.md" not in skill_files:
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
        skipped_files: list[str] = []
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
            if not self._custom_http and len(skill_files) >= 3:
                st = _open_stage()
                cnt = self._download_skill_from_codeload(owner, repo, branch, norm_prefix, st)
                if cnt > 0 and (st / "SKILL.md").is_file():
                    downloaded = cnt
                else:
                    _drop_active_stage()

            if active_stage is None and not self._custom_http and norm_prefix and len(skill_files) >= 3:
                st = _open_stage()
                cnt = self._download_skill_from_git_sparse(owner, repo, branch, norm_prefix, st)
                if cnt > 0 and (st / "SKILL.md").is_file():
                    downloaded = cnt
                else:
                    _drop_active_stage()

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

                skipped_files = [rel for rel, res in aux_results.items() if res is None]
                if skipped_files:
                    print(
                        f"[skillguard] partial_fetch for {owner}/{repo}/{norm_prefix or '.'}: "
                        f"kept SKILL.md, skipped {len(skipped_files)} aux file(s)",
                        file=sys.stderr,
                    )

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
                tree: list[dict] = []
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
                    score += 4.0 * idf
                    title_hits += 1
                    distinctive_hits += 1
                elif tok in title_toks:
                    idf = max(idf_floor, math.log(1.0 + (n_docs - df[tok] + 0.5) / (df[tok] + 0.5)))
                    score += 2.2 * idf
                    title_hits += 1
                    distinctive_hits += 1
                elif tok in body_toks:
                    idf = max(idf_floor, math.log(1.0 + (n_docs - df[tok] + 0.5) / (df[tok] + 0.5)))
                    score += 1.0 * idf
                    if idf >= 1.0:
                        distinctive_hits += 1
            for tok in alias_terms:
                if tok in title_toks:
                    idf = max(idf_floor, math.log(1.0 + (n_docs - df[tok] + 0.5) / (df[tok] + 0.5)))
                    score += 1.8 * idf
                    title_hits += 1
                    distinctive_hits += 1
                elif tok in body_toks:
                    idf = max(idf_floor, math.log(1.0 + (n_docs - df[tok] + 0.5) / (df[tok] + 0.5)))
                    score += 0.75 * idf
                    if idf >= 1.2:
                        distinctive_hits += 1

            # Bonus if leading primary anchor explicitly matches title/body
            if primary_anchors and primary_anchors[0] in body_toks:
                score += 2.5
                anchor_hits += 1

            if score >= 2.2 and (title_hits >= 1 or distinctive_hits >= 2) and (not eff_anchors or anchor_hits >= 1):
                owner = str(entry["owner"])
                repo = str(entry["repo"])
                branch = str(entry.get("branch") or "main")
                prefix = str(entry.get("prefix") or "")
                prefix_slash = f"{prefix.strip('/')}/" if prefix.strip("/") else ""
                rel_files = entry.get("files") or ["SKILL.md"]
                synthetic_tree = [{"type": "blob", "path": f"{prefix_slash}{r}", "size": 1} for r in rel_files]
                scored.append((score, owner, repo, branch, prefix, synthetic_tree))

        scored.sort(key=lambda x: (-round(float(x[0]), 6), _prefix_priority(x[4]), x[1].casefold(), x[2].casefold(), x[4].casefold()))
        return scored[:max_hits]

    def search_offline_snapshot(
        self,
        task: str,
        *,
        keywords: tuple[str, ...] = (),
        max_candidates: int = 5,
    ) -> dict:
        """Pure-offline zero-network metadata discovery over the bundled compressed public skill index."""
        core_tokens, alias_tokens = _extract_query_components(task, keywords)
        base_queries = build_github_queries(task, keywords)
        q_terms = {
            w
            for q in base_queries
            for w in _split_subtokens(q)
            if w not in _EN_STOP and _has_alpha_and_not_pure_number(w)
        } | set(core_tokens)
        alias_set = set(alias_tokens)
        primary_anchors = sorted({
            t
            for t in core_tokens
            if t not in _GENERIC_TECH_TERMS and t not in _SECONDARY_FRAMEWORK_TERMS and _has_alpha_and_not_pure_number(t)
        })
        anchor_terms = (q_terms - _GENERIC_TECH_TERMS - _SECONDARY_FRAMEWORK_TERMS) | set(primary_anchors)
        snapshot = self._load_public_index()
        if snapshot is None:
            return {
                "abstained": True,
                "abstention_reason": "offline_snapshot_unavailable",
                "candidates": [],
                "source_origin": "offline_snapshot",
            }
        has_excel_anchor = any(a.casefold() == "excel" for a in primary_anchors)
        snap_df: Counter[str] = Counter()
        # Deterministic anchor ordering by exact leaf presence + doc frequency
        snap_skills = list(snapshot.get("skills") or [])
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
                    (a.casefold() not in snap_exact_leaves) and not (a.casefold() == "excel" and "xlsx" in snap_exact_leaves),
                    snap_df.get("xlsx" if a.casefold() == "excel" else a.casefold(), 10**6),
                    a.casefold(),
                ),
            )
        snap_alias_set = set(alias_set) | ({"xlsx"} if has_excel_anchor else set())
        snap_anchor_terms = set(anchor_terms) | ({"xlsx"} if has_excel_anchor else set())
        hits = self._search_public_index(
            snapshot,
            q_terms,
            snap_alias_set,
            anchor_terms=snap_anchor_terms,
            primary_anchors=primary_anchors,
            max_hits=max_candidates,
        )
        # Strict entity alignment gate: never force-return unrelated snapshot entries when strong anchors miss
        meta_by_key = {
            (str(e.get("owner", "")), str(e.get("repo", "")), str(e.get("prefix") or "")): e
            for e in snap_skills
        }
        candidates: list[dict] = []
        for score, owner, repo, branch, pref, _tree in hits:
            entry = meta_by_key.get((owner, repo, pref), {})
            leaf = PurePosixPath(pref).name if pref else repo
            exact_name_cf = str(entry.get("name") or leaf).casefold()
            leaf_cf = leaf.casefold()
            is_exact_xlsx = exact_name_cf == "xlsx" or leaf_cf == "xlsx"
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
            if primary_anchors:
                matched = [
                    a.casefold()
                    for a in primary_anchors
                    if (
                        (a.casefold() == "excel" and is_exact_xlsx)
                        or (len(a) <= 3 and a.casefold() in cand_toks)
                        or (len(a) > 3 and (a.casefold() in cand_toks or _light_en_stem(a.casefold()) in cand_stems))
                    )
                ]
                # Reject mixed queries containing any unsupported explicit primary entity (including alphanumeric short tokens like k8s)
                if has_excel_anchor and matched:
                    _excel_domain_modifiers = frozenset({
                        "pivot", "table", "tables", "chart", "charts", "formula", "formulas",
                        "workbook", "worksheet", "column", "columns", "row", "rows", "filter",
                        "sort", "merge", "summary", "summarize", "report", "convert", "export",
                        "import", "parse", "read", "write", "edit", "format", "style", "clean",
                        "analyze", "analysis", "stats", "statistics", "vlookup", "dashboard",
                        "calc", "calculate", "macro", "macros", "spreadsheet", "spreadsheets",
                        "sheet", "sheets", "xlsx", "xls", "csv", "tsv", "data",
                    })
                    other_explicit = [
                        a.casefold()
                        for a in primary_anchors
                        if a.casefold() != "excel"
                        and a.casefold() not in _excel_domain_modifiers
                        and (
                            len(a) > 3
                            or (len(a) >= 2 and any(c.isalpha() for c in a) and any(c.isdigit() for c in a))
                        )
                    ]
                    if other_explicit and any(
                        snap_df.get(o, 0) == 0 and not any(_light_en_stem(o) == _light_en_stem(t) for t in snap_df)
                        for o in other_explicit
                    ):
                        continue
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
            }
        return {
            "abstained": False,
            "abstention_reason": None,
            "candidates": candidates,
            "source_origin": "offline_snapshot",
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
            return {
                "path": local_dir.name,
                "dir_name": local_dir.name,
                "logical_name": log_name,
                "repo_slug": f"{owner}/{repo}",
                "abs_path": str(local_dir.resolve()),
                "source_url": f"https://github.com/{owner}/{repo}/tree/{branch}/{pref}".rstrip("/"),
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
    ) -> dict:
        """Search compressed public index + curated GitHub hubs + live GitHub repos, download & vet candidates."""
        core_tokens, alias_tokens = _extract_query_components(task, keywords)
        base_queries = build_github_queries(task, keywords)
        refinement = refine_search_queries(task, base_queries, use_llm=use_llm)
        queries = refinement["queries"]
        q_terms = {
            w
            for q in queries
            for w in _split_subtokens(q)
            if w not in _EN_STOP and _has_alpha_and_not_pure_number(w)
        } | set(core_tokens)
        alias_set = set(alias_tokens)
        all_match_terms = q_terms | alias_set

        primary_anchors = [
            t
            for t in core_tokens
            if t not in _GENERIC_TECH_TERMS and t not in _SECONDARY_FRAMEWORK_TERMS and _has_alpha_and_not_pure_number(t)
        ]
        anchor_terms = (q_terms - _GENERIC_TECH_TERMS - _SECONDARY_FRAMEWORK_TERMS) | set(primary_anchors)
        query_norm_tokens = {t.casefold() for t in (*core_tokens, *q_terms, *alias_set)}

        candidate_targets: list[tuple[float, str, str, str, str, list[dict]]] = []
        errors: list[str] = []

        # 1. Instant local snapshot search across indexed open-source hubs (0 GitHub API calls!)
        snapshot = self._load_public_index()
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
                        item[1].casefold() not in snap_exact_leaves,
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
                max_hits=max_candidates,
            )
            candidate_targets.extend(snap_hits)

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
                    "headings": head_txt,
                }

        top_covers_primary = True
        if snapshot_hubs and candidate_targets and primary_anchors:
            t_owner, t_repo, _, t_pref, _ = candidate_targets[0][1:]
            top_cand_meta = snap_meta_by_key.get((t_owner, t_repo, t_pref))
            if top_cand_meta is not None:
                top_covers_primary = _is_strong_snapshot_match(top_cand_meta, primary_anchors, query_norm_tokens)

        # 3. Pre-filtered relevance + stars Live GitHub Repository Search with Round 1 / Round 2 dedup
        strong_snap = bool(snapshot_hubs and candidate_targets and candidate_targets[0][0] >= 2.2 and top_covers_primary)
        need_live_repo_search = (
            (not snapshot_hubs and len(candidate_targets) < max_candidates)
            or (snapshot_hubs and not strong_snap)
        )
        attempted_repos: set[str] = set()
        self._last_rate_limit_notice = None

        def _live_github_search(
            *,
            exclude_repos: set[str] | None = None,
            round_idx: int = 1,
            primary_quarantined_hint: bool = False,
            stats_out: dict | None = None,
        ) -> list[tuple[float, str, str, str, str, list[dict]]]:
            if stats_out is not None:
                stats_out.setdefault("had_strong_skill_repo", False)
                stats_out.setdefault("found_any_skill_md", False)
                stats_out.setdefault("rate_limited", False)

            if not self._custom_http and time.time() < self._search_rate_limit_until:
                if stats_out is not None:
                    stats_out["rate_limited"] = True
                if self._last_rate_limit_notice and self._last_rate_limit_notice not in errors:
                    errors.append(self._last_rate_limit_notice)
                return []

            found: list[tuple[float, str, str, str, str, list[dict]]] = []
            search_terms_src = [
                t
                for t in (primary_anchors or [x for x in core_tokens if x not in _EN_STOP])
                if _has_alpha_and_not_pure_number(t)
            ]
            lead_anchor = search_terms_src[0] if search_terms_src else ""
            secondary_facets = [
                t
                for t in [*alias_tokens, *core_tokens]
                if t != lead_anchor
                and t in (_GENERIC_TECH_TERMS | {"rls"})
                and t not in ("test", "tests", "guide", "build", "run", "check", "app", "web", "code", "end")
                and _has_alpha_and_not_pure_number(t)
            ]
            # Tuples of (query_string, sort_mode_or_none)
            live_queries: list[tuple[str, str | None]] = []
            if lead_anchor:
                if round_idx == 1:
                    live_queries.append((f"{lead_anchor} agent skills size:<=60000", "stars"))
                    live_queries.append((f"{lead_anchor} SKILL.md size:<=60000", None))
                    live_queries.append((f"{lead_anchor} skills size:<=60000", None))
                    if secondary_facets:
                        live_queries.append((f"{lead_anchor} {secondary_facets[0]} skill size:<=60000", None))
                else:
                    live_queries.append((f"{lead_anchor} claude skill size:<=60000", None))
                    live_queries.append((f"{lead_anchor} mcp skill size:<=60000", None))
                    if len(search_terms_src) > 1:
                        live_queries.append((f"{lead_anchor} {search_terms_src[1]} skill size:<=60000", None))
                    elif secondary_facets:
                        live_queries.append((f"{lead_anchor} {secondary_facets[0]} skills size:<=60000", None))
            elif queries:
                live_queries.append((f"{queries[0]} skill size:<=60000", None))

            anchor_set = set(primary_anchors)
            skip_repos = {r.casefold() for r in (exclude_repos or set())} | {h.casefold() for h in self.hubs}
            collected_repos_by_name: dict[str, dict] = {}
            high_signal_repos: set[str] = set()
            any_skill_signal = False

            for q_idx, (live_q, sort_mode) in enumerate(live_queries):
                if not self._custom_http and time.time() < self._search_rate_limit_until:
                    break
                q_str = urllib.parse.quote(live_q)
                url = f"https://api.github.com/search/repositories?q={q_str}&per_page=8"
                if sort_mode:
                    url += f"&sort={sort_mode}"
                try:
                    search_res = self._http_get_json(url)
                except Exception as exc:
                    if self._handle_search_rate_limit(exc):
                        if stats_out is not None:
                            stats_out["rate_limited"] = True
                        if self._last_rate_limit_notice and self._last_rate_limit_notice not in errors:
                            errors.append(self._last_rate_limit_notice)
                    else:
                        errors.append(f"github_repo_search: {exc}")
                    break  # Avoid burning extra calls on HTTP 403/429 rate-limit responses

                for it in (search_res.get("items") or [])[:8]:
                    fn = str(it.get("full_name") or "")
                    if "/" not in fn or fn.casefold() in skip_repos:
                        continue
                    if int(it.get("size") or 0) > 60_000:
                        continue
                    collected_repos_by_name.setdefault(fn.casefold(), it)
                    md_sc = _score_repo_metadata(it, lead_anchor)
                    if md_sc[2] == 1:
                        any_skill_signal = True
                    if md_sc[1] == 1 and md_sc[2] == 1:
                        high_signal_repos.add(fn.casefold())

                # Early-stop once >= 2 strong repos (anchor + skill signal) are collected
                if len(high_signal_repos) >= 2:
                    break
                # Skip 3rd Round-1 template when neither of the first 2 searches returned any skill_signal repo
                if round_idx == 1 and q_idx == 1 and not any_skill_signal and not primary_quarantined_hint:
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
                        if stats_out is not None:
                            stats_out["found_any_skill_md"] = True
                        pref = p[: -len("SKILL.md")].rstrip("/")
                        path_toks = set(_split_subtokens(f"{owner} {repo} {pref}"))
                        combined = path_toks | repo_meta_toks
                        if anchor_set and not (combined & anchor_set):
                            continue
                        h = len(path_toks & all_match_terms) + 1.5 * len(path_toks & anchor_set) + 0.5 * len(repo_meta_toks & anchor_set)
                        if h > 0:
                            hits_list.append((float(h), owner, repo, branch, pref, tree))
                return hits_list

            search_deadline = time.monotonic() + 24.0
            repos_with_anchor_hits: set[str] = set()
            for r_idx, it in enumerate(repo_items):
                if not self._custom_http and r_idx >= 1 and time.monotonic() > search_deadline:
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
        if queries and need_live_repo_search:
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
                        and _is_strong_snapshot_match(snap_meta_by_key[(t[1], t[2], t[4])], primary_anchors, query_norm_tokens)
                    )
                ]
            candidate_targets.extend(live_hits)

        def _dedupe_and_rank(raw_targets: list[tuple[float, str, str, str, str, list[dict]]]) -> list[tuple[float, str, str, str, str, list[dict]]]:
            ordered = sorted(raw_targets, key=lambda t: (-t[0], _prefix_priority(t[4]), t[1], t[2]))
            deduped: list[tuple[float, str, str, str, str, list[dict]]] = []
            deferred: list[tuple[float, str, str, str, str, list[dict]]] = []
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
                    deferred.append(item)
            if len(deduped) < max_candidates and deferred:
                deduped.extend(deferred[: max_candidates - len(deduped)])
            return deduped

        deduped_targets = _dedupe_and_rank(candidate_targets)

        def _fetch_and_assess(tgt: tuple[float, str, str, str, str, list[dict]]) -> tuple[dict | None, str | None]:
            _, owner, repo, branch, pref, tree = tgt
            attempted_repos.add(f"{owner}/{repo}".casefold())
            local_dir = self._download_skill_folder(owner, repo, branch, pref, tree)
            if local_dir is None:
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
            snap_meta = snap_meta_by_key.get((owner, repo, pref))
            return {
                "path": local_dir.name,
                "dir_name": local_dir.name,
                "logical_name": log_name,
                "abs_path": str(local_dir.resolve()),
                "source_url": f"https://github.com/{owner}/{repo}/tree/{branch}/{pref}".rstrip("/"),
                "repo_slug": f"{owner}/{repo}",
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
            if not primary_anchors:
                return True
            assess = pkg.get("assessment", {})
            hay = " ".join([
                str(pkg.get("logical_name") or extract_logical_skill_name(pkg.get("path", ""), managed_slug=True)),
                str(pkg.get("repo_slug", "")),
                str(pkg.get("source_url", "")),
                str(assess.get("name", "")),
                str(assess.get("declared_tags", {}).get("purpose", "")),
                " ".join(assess.get("context_profile", {}).get("headings", [])),
            ])
            return primary_anchors[0] in set(_split_subtokens(hay))

        def _sufficient_clean_hits(pkgs: list[dict]) -> bool:
            clean_prim = [
                p
                for p in pkgs
                if (p["assessment"]["quality_tier"] in ("A", "B"))
                and not p["assessment"]["review_reasons"]
                and _matches_primary(p)
                and (not p.get("from_snapshot") or _is_strong_snapshot_match(p["snap_meta"], primary_anchors, query_norm_tokens))
            ]
            return len(clean_prim) >= 2 or any(p["assessment"]["quality_tier"] == "A" for p in clean_prim)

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
            and _matches_primary(p)
            and (
                not p.get("from_snapshot")
                or _is_strong_snapshot_match(p["snap_meta"], primary_anchors, query_norm_tokens)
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
            live_extra = _dedupe_and_rank(
                _live_github_search(
                    exclude_repos=attempted_repos,
                    round_idx=(2 if need_live_repo_search else 1),
                    primary_quarantined_hint=primary_snap_quarantined_early,
                )
            )
            already = {(t[1], t[2], t[4]) for t in deduped_targets}
            live_new = [t for t in live_extra if (t[1], t[2], t[4]) not in already][: max(4, max_candidates)]
            if live_new:
                downloaded_pkgs.extend(_run_fetch_batch(live_new))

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
            if p.get("from_snapshot"):
                if live_primary_clean and (
                    not _matches_primary(p)
                    or not _is_strong_snapshot_match(p["snap_meta"], primary_anchors, query_norm_tokens)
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
                    "queries_used": queries,
                    "used_llm_refiner": refinement["used_llm"],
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
                "queries_used": queries,
                "used_llm_refiner": refinement["used_llm"],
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
        by_path = {p["path"]: p for p in downloaded_pkgs}
        for group in (ranked["shortlist"], ranked["review"]):
            for c in group:
                meta = by_path.get(c["path"], {})
                c["abs_path"] = meta.get("abs_path")
                c["source_url"] = meta.get("source_url")
                c["logical_name"] = meta.get("logical_name") or extract_logical_skill_name(c["path"], managed_slug=True)
                c["repo_slug"] = meta.get("repo_slug") or ""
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
        if primary_anchors and ranked["shortlist"]:
            filtered_shortlist: list[dict] = []
            for c in ranked["shortlist"]:
                assess = c.get("assessment") or {}
                ctx_p = assess.get("context_profile") or {}
                hay_text = " ".join([
                    str(c.get("logical_name") or extract_logical_skill_name(c.get("path", ""), managed_slug=True)),
                    str(c.get("repo_slug", "")),
                    str(c.get("source_url", "")),
                    str(assess.get("name", "")),
                    str((assess.get("declared_tags") or {}).get("purpose", "")),
                    " ".join(ctx_p.get("headings") or []),
                    " ".join((ctx_p.get("doc_chunks") or [])[:4]),
                ])
                cand_toks = set(_split_subtokens(hay_text))
                cand_stems = {_light_en_stem(t) for t in cand_toks}
                matched_anchors: list[str] = []
                for anc in primary_anchors:
                    al = anc.casefold()
                    if len(al) <= 3:
                        if al in cand_toks:
                            matched_anchors.append(al)
                    else:
                        if al in cand_toks or _light_en_stem(al) in cand_stems:
                            matched_anchors.append(al)
                long_anchors = [a.casefold() for a in primary_anchors if len(a) > 3]
                if matched_anchors and not (long_anchors and all(len(m) <= 3 for m in matched_anchors)):
                    filtered_shortlist.append(c)
            if not filtered_shortlist:
                ranked["shortlist"] = []
                ranked["abstained"] = True
                post_veto_reason = "online_candidates_missed_primary_entity"
            else:
                ranked["shortlist"] = filtered_shortlist

        res_payload = {
            "queries_used": queries,
            "used_llm_refiner": refinement["used_llm"],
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
