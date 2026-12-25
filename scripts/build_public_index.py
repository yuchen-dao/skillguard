"""Build compressed metadata index snapshot of curated public GitHub Agent Skill hubs."""

from __future__ import annotations

import argparse
import datetime as _dt
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from skillguard.engine import parse_frontmatter
from skillguard.http_client import urlopen_resilient
from skillguard.repository_metadata import is_repository_internal_prefix
from skillguard.online_discovery import (
    DEFAULT_SKILL_HUBS,
    _MAX_ARCHIVE_BYTES,
    _prefix_priority,
    collect_skill_rel_files,
    prioritize_skill_files,
)


def _gh_headers() -> dict[str, str]:
    hdrs = {"User-Agent": "SkillGuard-IndexBuilder/1.1", "Accept": "application/vnd.github+json"}
    tok = os.environ.get("SKILLGUARD_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if tok:
        hdrs["Authorization"] = f"Bearer {tok}"
    return hdrs


def _fetch_default_branch(owner: str, repo: str, timeout: float = 12.0) -> str:
    url = f"https://api.github.com/repos/{owner}/{repo}"
    req = urllib.request.Request(url, headers=_gh_headers(), method="GET")
    try:
        body, _, _ = urlopen_resilient(req, timeout=timeout)
        return str(json.loads(body.decode("utf-8")).get("default_branch") or "main")
    except Exception:
        return "main"


def _git_inventory(owner: str, repo: str, root, timeout: float):
    """Return a fully enumerated commit tree, or no evidence (never a partial tree)."""
    if not isinstance(root, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", root):
        return None
    limit = 16 * 1024**2
    url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{root}?recursive=1"
    body, _, _ = urlopen_resilient(urllib.request.Request(url, headers=_gh_headers()),
                                   timeout=timeout, max_bytes=limit + 1)
    if len(body) > limit:
        return None
    data = json.loads(body)
    if (not isinstance(data, dict) or data.get("truncated") is not False
            or data.get("sha") != root or not isinstance(data.get("tree"), list)):
        return None
    blobs, other, seen = {}, set(), set()
    for node in data["tree"]:
        if not isinstance(node, dict):
            return None
        path = node.get("path")
        if (not isinstance(path, str) or "\\" in path or re.search(r"[\x00-\x1f\x7f]", path)
                or set(path.split("/")) & {"", ".", ".."} or path.casefold() in seen):
            return None
        seen.add(path.casefold())
        if node.get("type") == "tree" and node.get("mode") == "040000":
            continue
        if (node.get("type") == "blob" and node.get("mode") in {"100644", "100755"}
                and type(node.get("size")) is int and node["size"] >= 0
                and isinstance(node.get("sha"), str) and re.fullmatch(r"[0-9a-f]{40}", node["sha"])):
            blobs[path] = (node["size"], node["sha"])
        else:
            other.add(path)
    return blobs, other


def _index_hub_from_zip(owner: str, repo: str, branch: str, max_per_hub: int, timeout: float = 35.0) -> tuple[list[dict], bool]:
    ref = urllib.parse.quote(branch, safe="")
    commit_sha = ""
    inventory = None
    try:
        api = f"https://api.github.com/repos/{owner}/{repo}/commits/{ref}"
        raw, _, _ = urlopen_resilient(urllib.request.Request(api, headers=_gh_headers()), timeout=timeout)
        meta = json.loads(raw)
        sha = meta["sha"]
        if isinstance(sha, str) and re.fullmatch(r"[0-9a-fA-F]{40}", sha):
            commit_sha = sha.lower()
            inventory = _git_inventory(owner, repo, meta["commit"]["tree"]["sha"], timeout)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    revision = commit_sha or f"refs/heads/{urllib.parse.quote(branch)}"
    url = f"https://codeload.github.com/{owner}/{repo}/zip/{revision}"
    req = urllib.request.Request(url, headers={"User-Agent": "SkillGuard-IndexBuilder/1.1"}, method="GET")
    body, _, _ = urlopen_resilient(req, timeout=timeout)
    archive_ok = len(body) <= _MAX_ARCHIVE_BYTES

    tree: list[dict] = []
    skill_md_texts: dict[str, str] = {}
    md_evidence = {}
    with zipfile.ZipFile(io.BytesIO(body)) as zf:
        if commit_sha and zf.comment and zf.comment.lower() != commit_sha.encode("ascii"):
            inventory = None
        if not commit_sha and re.fullmatch(rb"[0-9a-fA-F]{40}", zf.comment):
            commit_sha = zf.comment.decode("ascii").lower()
        for info in zf.infolist():
            if info.is_dir() or "/" not in info.filename:
                continue
            rel_repo = info.filename.split("/", 1)[1]
            if not rel_repo:
                continue
            tree.append({"type": "blob", "path": rel_repo, "size": info.file_size})
            if (rel_repo == "SKILL.md" or rel_repo.endswith("/SKILL.md")) and not is_repository_internal_prefix(
                rel_repo[: -len("SKILL.md")].rstrip("/")
            ):
                with zf.open(info) as stream:
                    raw_bytes = stream.read(512001)
                skill_md_texts[rel_repo] = raw_bytes[:65536].decode("utf-8", errors="ignore")
                if len(raw_bytes) == info.file_size and len(raw_bytes) <= 512000:
                    framed = f"blob {len(raw_bytes)}\0".encode("ascii") + raw_bytes
                    md_evidence[rel_repo] = (len(raw_bytes),
                                             hashlib.sha1(framed, usedforsecurity=False).hexdigest(),
                                             hashlib.sha256(raw_bytes).hexdigest())

    prefixes = sorted(
        {p[: -len("SKILL.md")].rstrip("/") for p in skill_md_texts},
        key=_prefix_priority,
    )[:max_per_hub]

    rows: list[dict] = []
    seen_names: set[str] = set()
    for norm_pref in prefixes:
        md_path = f"{norm_pref}/SKILL.md" if norm_pref else "SKILL.md"
        doc_text = skill_md_texts.get(md_path, "")
        if not doc_text:
            continue
        skill_files = collect_skill_rel_files(norm_pref, tree)
        files = prioritize_skill_files(skill_files, doc_text=doc_text)
        if "SKILL.md" not in files:
            continue
        fields = parse_frontmatter(doc_text)
        leaf = PurePosixPath(norm_pref).name if norm_pref else repo
        name = str(fields.get("name") or leaf).strip()
        name_key = name.casefold()
        if name_key in seen_names:
            continue
        seen_names.add(name_key)
        desc = " ".join(str(fields.get("description") or "").split())[:320]
        headings = [m[1].strip() for m in re.finditer(r"(?m)^#{1,3}\s+(.+?)\s*$", doc_text)][:6]
        all_files = sorted(collect_skill_rel_files(norm_pref, tree, include_all=True))
        complete = False
        md_hash = ""
        if inventory is not None:
            blobs, other = inventory
            base = norm_pref + "/" if norm_pref else ""
            names = {p[len(base):] for p in blobs if p.startswith(base)}
            nonregular = {p[len(base):] for p in other if p.startswith(base)}
            all_files = sorted(names | nonregular)
            evidence = md_evidence.get(md_path)
            if evidence is not None and evidence[:2] == blobs.get(md_path):
                md_hash = evidence[2]
                complete = (not nonregular and "SKILL.md" in names
                            and not any(p.endswith("/SKILL.md") for p in names))
        rows.append({
            "owner": owner,
            "repo": repo,
            "branch": branch,
            "prefix": norm_pref,
            "name": name,
            "description": desc,
            "license": str(fields.get("license") or "")[:32] or None,
            "headings": headings,
            "commit_sha": commit_sha,
            "all_files": all_files,
            "skill_md_sha256": md_hash,
            "inventory_complete": complete,
            "files": files,
        })
    return rows, archive_ok


def index_hub(hub: str, max_per_hub: int = 250) -> tuple[list[dict], bool, str | None]:
    owner, repo = hub.split("/", 1)
    branch = _fetch_default_branch(owner, repo)
    last_err = f"{hub}: no branches succeeded"
    for cand_branch in dict.fromkeys((branch, "main", "master")):
        try:
            rows, archive_ok = _index_hub_from_zip(owner, repo, cand_branch, max_per_hub)
            if rows:
                return rows, archive_ok, None
        except Exception as exc:
            last_err = f"{hub}@{cand_branch}: {exc}"
    return [], True, last_err


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=PLUGIN_ROOT / "data" / "public_skill_index.json.gz",
    )
    parser.add_argument("--max-per-hub", type=int, default=250)
    args = parser.parse_args(argv)

    all_skills: list[dict] = []
    errors: list[str] = []
    indexed_hubs: list[str] = []
    hub_archive_ok: dict[str, bool] = {}

    for hub in DEFAULT_SKILL_HUBS:
        rows, archive_ok, err = index_hub(hub, args.max_per_hub)
        if err:
            errors.append(err)
            print(f"[WARN] {err}", file=sys.stderr)
        else:
            indexed_hubs.append(hub)
            hub_archive_ok[hub] = archive_ok
            all_skills.extend(rows)
            print(f"[OK] {hub}: indexed {len(rows)} skills (archive_ok={archive_ok})", flush=True)

    if errors or not all_skills:
        print(f"[ERR] Keeping prior snapshot: {errors}", file=sys.stderr)
        return 1

    payload = {
        "schema_version": 1,
        "generated_at_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "hubs": indexed_hubs,
        "hub_archive_ok": hub_archive_ok,
        "total_skills": len(all_skills),
        "errors": errors,
        "skills": all_skills,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    # Publish only after serialization and compression finish on the same filesystem.
    with tempfile.TemporaryDirectory(prefix=".skillguard-snapshot-", dir=args.output.parent) as tmp:
        staged = Path(tmp) / "snapshot.json.gz"
        with gzip.open(staged, "wt", encoding="utf-8", compresslevel=9) as fh:
            json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
        if args.output.is_file() and not args.output.is_symlink():
            staged.chmod(args.output.stat().st_mode & 0o666)
        os.replace(staged, args.output)

    size_kb = round(args.output.stat().st_size / 1024.0, 2)
    print(f"Wrote {len(all_skills)} skills across {len(indexed_hubs)} hubs -> {args.output} ({size_kb} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
