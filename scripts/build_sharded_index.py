"""Build reproducible discovery shards from local trees or sparse GitHub clones."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from skillguard.bilingual_dict import ZH_TECH_PHRASES
from skillguard.shard_syncer import DEFAULT_MANIFEST_URL, HEX, MAX_BYTES, _https, _safe_rel, _validate_inventory


def clone(hub, root):
    if not re.fullmatch(r"[\w-]+/[\w-][\w.-]*", hub, re.ASCII):
        raise ValueError("Expected owner/repo")
    subprocess.run(["git", "clone", "--depth=1", "--filter=blob:none", "--no-checkout",
                    f"https://github.com/{hub}.git", str(root)], check=True)
    for args in (["sparse-checkout", "init", "--no-cone"],
                 ["sparse-checkout", "set", "**/SKILL.md"], ["checkout"]):
        subprocess.run(["git", *args], cwd=root, check=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("Invalid commit")
    return sha


def metadata(text):
    match = re.match(r"\A---[ \t]*\n(.*?)\n---[ \t]*(?:\n|$)", text, re.S)
    if match:
        try:
            fields = yaml.safe_load(match[1])
            if isinstance(fields, dict):
                return fields, text[match.end():]
        except yaml.YAMLError:
            pass
    return {}, text


def git_tree_inventory(root, sha):
    """List git tree objects at the pinned commit, not sparse checkout contents."""
    raw = subprocess.check_output(["git", "ls-tree", "-r", "-z", "--full-tree", sha], cwd=root)
    entries = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        header, path = record.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split()
        try:
            path = path.decode("utf-8", "strict")
        except UnicodeDecodeError:
            return None
        if not _safe_rel(path) or path.casefold() in entries:
            # A nonportable/ambiguous tree cannot establish complete evidence.
            return None
        entries[path.casefold()] = (path, mode, kind, oid)
    return tuple(entries.values())


def inventory_evidence(tree, prefix, sha, raw):
    if tree is None:
        return {}
    base = prefix + "/" if prefix and prefix != "." else ""
    scoped = [(path[len(base):], mode, kind, oid) for path, mode, kind, oid in tree
              if path.startswith(base)]
    if not scoped or len(scoped) > 10000:
        return {}
    all_files = sorted(path for path, *_ in scoped)
    if "SKILL.md" not in all_files:
        return {}
    evidence = dict(all_files=all_files, inventory_complete=False)
    if (any(mode not in ("100644", "100755") or kind != "blob"
            or not re.fullmatch(r"[0-9a-f]{40}", oid) for _, mode, kind, oid in scoped)
            or any(path.endswith("/SKILL.md") for path in all_files)):
        return evidence
    md_blob = hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw, usedforsecurity=False).hexdigest()
    if not any(path == "SKILL.md" and oid == md_blob for path, _, _, oid in scoped):
        return {}  # File sampled at checkout could not be bound to this commit.
    evidence.update(inventory_complete=True, git_tree_entries=[
        dict(path=path, mode=mode, blob_sha=oid) for path, mode, _, oid in sorted(scoped)])
    return evidence


def collect(root, shards, hub=None, sha=""):
    tree = git_tree_inventory(root, sha) if hub and sha else None
    for path in sorted(root.rglob("SKILL.md")):
        if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            continue
        raw = path.read_bytes()
        fields, body = metadata(raw.decode("utf-8-sig", "replace").replace("\r\n", "\n"))
        headings = re.findall(r"^#{1,6}[ \t]+(.+)$", body, re.M)
        title = str(fields.get("name") or fields.get("title") or (headings or [path.parent.name])[0])
        description = str(fields.get("description") or next(
            (s.strip() for s in body.splitlines() if s.strip() and not s.startswith("#")), ""))
        tokens = set(re.findall(r"[a-z][a-z0-9+#.-]*", " ".join([title, description, *headings]).lower()))
        tokens = {part for t in tokens for part in (t.rstrip("."), *t.split("-")) if len(part) > 1}
        tokens -= {"the", "for", "of", "and", "to", "in", "with", "use", "this", "skill"}
        aliases = [zh for zh, terms in ZH_TECH_PHRASES if tokens.intersection(terms)]
        prefix = path.parent.relative_to(root).as_posix()
        if hub:
            owner, repo = hub.split("/")
        else:
            owner = "local"
            repo, _, prefix = prefix.partition("/")
            if repo == ".":
                repo = root.name
        if owner == "anthropics" or repo == "core":
            group = "core"
        elif owner in ("vercel-labs", "expo", "huggingface") or repo == "engineering" or tokens & {
                "python", "rust", "react", "docker", "kubernetes", "git", "typescript"}:
            group = "engineering"
        else:
            group = "community"
        row = dict(
            owner=owner, repo=repo, prefix="" if prefix == "." else prefix, commit_sha=sha,
            source_tier=("local_discovered" if not hub else
                         "tier1_core" if group == "core" else "tier2_curated"),
            name=title, title=title, description=description, headings=headings, files=["SKILL.md"],
            skill_md_sha256=hashlib.sha256(raw).hexdigest(), tech_entities=sorted(tokens),
            zh_aliases=aliases, domain_tags=[group], trust_grade="unverified", scanner_ruleset_hash="")
        row.update(inventory_evidence(tree, prefix, sha, raw))
        _validate_inventory(row)
        shards[group].append(row)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--from-local-dir", type=Path)
    parser.add_argument("--hub", action="append", default=[])
    parser.add_argument("--base-url", default=DEFAULT_MANIFEST_URL.rsplit("/", 1)[0])
    parser.add_argument("--sign-key", type=Path)
    parser.add_argument("--revoked-hash", action="append", default=[])
    args = parser.parse_args()
    if not args.hub and not args.from_local_dir:
        parser.error("Specify --hub or --from-local-dir")
    if any(not HEX.fullmatch(h) for h in args.revoked_hash):
        parser.error("Expected 64 hexadecimal digits")
    base = _https(args.base_url).rstrip("/")
    shards = {name: [] for name in ("core", "engineering", "community")}
    if args.from_local_dir:
        if not args.from_local_dir.is_dir():
            parser.error("Missing local directory")
        collect(args.from_local_dir, shards)
    for hub in sorted(set(args.hub)):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            collect(root, shards, hub, clone(hub, root))

    out = args.output_dir
    out.mkdir(parents=True, exist_ok=True)
    manifest = dict(schema_version=2, shards={}, revoked_hashes=sorted({h.lower() for h in args.revoked_hash}))
    for group, rows in shards.items():
        name = group + ".json.gz"
        raw = json.dumps(rows, ensure_ascii=False, sort_keys=True).encode()
        data = gzip.compress(raw, mtime=0)
        if len(data) > MAX_BYTES or len(raw) > 4 * MAX_BYTES:
            raise ValueError(f"Oversized shard {name}")
        (out / name).write_bytes(data)
        manifest["shards"][name] = dict(url=f"{base}/{name}", bytes=len(data), count=len(rows),
                                        sha256=hashlib.sha256(data).hexdigest())
    path = out / "manifest.json"
    (out / "manifest.json.sig").unlink(missing_ok=True)
    path.write_bytes(json.dumps(manifest, sort_keys=True, indent=2).encode())
    if args.sign_key:
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(args.sign_key),
                        "-n", "skillguard-index", str(path)], check=True)


if __name__ == "__main__":
    main()
