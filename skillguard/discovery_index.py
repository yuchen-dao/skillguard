"""Local discovery hints. Never used for trust or audit decisions."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import time
import zlib

from .integrity import file_lock

_MAX_BYTES = 32 * 1024 * 1024


def scanner_ruleset_hash():
    from . import engine, static_scanner
    digest = hashlib.sha256(engine._vendor_rules_digest().encode())
    digest.update(Path(static_scanner.__file__).read_bytes())
    return digest.hexdigest()


def _relative(value):
    return (isinstance(value, str) and not re.search(r"[\\:\x00-\x1f]", value)
            and all(p not in ("", ".", "..") for p in value.split("/")))


def _valid(row, now, ttl):
    if not isinstance(row, dict) or row.get("source_kind") != "discovered":
        return False
    if row.get("audit_status") not in ("A", "B"):
        return False
    if not all(isinstance(row.get(k), str) for k in (
        "owner", "repo", "prefix", "commit_sha", "name", "description", "skill_md_sha256"
    )):
        return False
    if not all(re.fullmatch(r"[\w.-]+", row[k], re.ASCII) and _relative(row[k]) for k in ("owner", "repo")):
        return False
    if "branch" in row and (not _relative(row["branch"]) or row["branch"].startswith("-")):
        return False
    if row["prefix"] and not _relative(row["prefix"]):
        return False
    if not row["name"].strip() or not re.fullmatch("[a-f0-9]{64}", row["skill_md_sha256"]):
        return False
    if not re.fullmatch("[a-fA-F0-9]{40}", row["commit_sha"]):
        return False
    for key in ("headings", "files"):
        if not isinstance(row.get(key), list) or not all(isinstance(s, str) for s in row[key]):
            return False
    if "SKILL.md" not in row["files"] or not all(map(_relative, row["files"])):
        return False
    first, last = row.get("discovered_at"), row.get("last_checked_at")
    return (type(first) in (int, float) and type(last) in (int, float)
            and 0 <= first <= last <= now and last > now - ttl)


def _key(row):
    return row["owner"].lower(), row["repo"].lower(), row["prefix"]


class DiscoveryIndex:
    def __init__(self, path, *, max_entries=2000, ttl=30 * 86400):
        self.path = Path(path)
        self.max_entries = max_entries
        self.ttl = ttl

    def load(self, current_ruleset_hash=None):
        try:
            with gzip.open(self.path, "rb") as stream:
                raw = stream.read(_MAX_BYTES + 1)
            if len(raw) > _MAX_BYTES:
                return []
            data = json.loads(raw)
            if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("skills"), list):
                return []
            now = time.time()
            rows = (r for r in data["skills"] if _valid(r, now, self.ttl)
                    and (current_ruleset_hash is None or r.get("scanner_ruleset_hash") == current_ruleset_hash))
            return sorted(rows, key=lambda r: -r["last_checked_at"])[:self.max_entries]
        except (OSError, EOFError, ValueError, RecursionError, zlib.error):
            return []

    def upsert(self, metadata, grade):
        if grade not in ("A", "B"):
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(self.path.with_suffix(".lock")):
            rows = {_key(r): r for r in self.load()}
            now = time.time()
            row = dict(metadata, discovered_at=now, last_checked_at=now,
                       source_kind="discovered", audit_status=grade)
            if not _valid(row, now, self.ttl):
                return
            if "scanner_ruleset_hash" not in row:
                row["scanner_ruleset_hash"] = scanner_ruleset_hash()
            old = rows.pop(_key(row), None)
            if old:
                row["discovered_at"] = old["discovered_at"]
            # Keep newest entries within both the count and decompression limits.
            encoded = []
            remaining = _MAX_BYTES - 32
            for item in [row, *rows.values()][:self.max_entries]:
                record = json.dumps(item, separators=(",", ":"))
                if len(record) + 1 > remaining:
                    break
                encoded.append(record)
                remaining -= len(record) + 1
            if not encoded:
                return
            with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as tmp:
                temp_path = Path(tmp.name)
            try:
                with gzip.open(temp_path, "wt", encoding="utf-8") as stream:
                    stream.write('{"version":1,"skills":[' + ",".join(encoded) + "]}")
                for attempt in range(3):
                    try:
                        os.replace(temp_path, self.path)
                        break
                    except PermissionError:
                        if attempt == 2:
                            raise
                        time.sleep(0.025)
            finally:
                temp_path.unlink(missing_ok=True)
