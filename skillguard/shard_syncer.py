"""Verified discovery metadata. Never used as scanner authority."""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from http.client import HTTPException
from typing import Callable
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zlib

from .fts_store import IndexedSkillRecord, record_from_snapshot_entry

DEFAULT_MANIFEST_URL = "https://github.com/yuchen-dao/skillguard/releases/download/index-latest/manifest.json"
MAX_BYTES = 32 * 1024**2
HEX = re.compile(r"[0-9a-fA-F]{64}")
HEX40 = re.compile(r"[0-9a-fA-F]{40}")
MAX_SIGNATURE_BYTES = 65536


def _safe_rel(value):
    return (isinstance(value, str) and bool(value)
            and not re.search(r"[\\:\x00-\x1f\x7f]", value)
            and all(p not in ("", ".", "..") for p in value.split("/")))


def _validate_inventory(row):
    """v2-compatible optional inventory evidence; never grants audit authority."""
    complete = row.get("inventory_complete", False)
    if type(complete) is not bool:
        raise ValueError("invalid_inventory")
    paths = row.get("all_files")
    if paths is None and not complete:
        return
    if (not isinstance(paths, list) or len(paths) > 10000
            or not all(_safe_rel(p) for p in paths)
            or len(set(p.casefold() for p in paths)) != len(paths)
            or "SKILL.md" not in paths or not set(row.get("files", ())) <= set(paths)):
        raise ValueError("invalid_inventory")
    entries = row.get("git_tree_entries")
    if not complete and entries is None:
        return
    if (not isinstance(entries, list) or len(entries) != len(paths)
            or not HEX40.fullmatch(row.get("commit_sha", ""))):
        raise ValueError("invalid_inventory")
    seen = set()
    path_set = set(paths)
    for item in entries:
        if (not isinstance(item, dict) or item.get("path") not in path_set
                or item["path"] in seen or item.get("mode") not in ("100644", "100755")
                or not HEX40.fullmatch(item.get("blob_sha", ""))):
            raise ValueError("invalid_inventory")
        seen.add(item["path"])
    if complete and any(p.endswith("/SKILL.md") for p in paths):
        raise ValueError("invalid_inventory")
Getter = Callable[[str, dict[str, str], float], tuple[int, bytes, dict[str, str]]]
Verifier = Callable[[bytes, bytes, str | None], bool]


@dataclass(frozen=True)
class SyncResult:
    updated_shards: tuple[str, ...]
    sig_mode: str
    revoked_hashes: frozenset[str]
    degraded_reason: str | None = None


def _https(url):
    if not isinstance(url, str) or re.search(r"[\s\\#\x00-\x1f\x7f]", url):
        raise ValueError("invalid_url")
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or "%" in parts.netloc or parts.port == 0):
        raise ValueError("invalid_url")
    return url


class _Redirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, _https(newurl))


def _get(url, headers, timeout):
    try:
        with build_opener(_Redirect()).open(Request(url, headers=headers), timeout=timeout) as r:
            return r.status, r.read(MAX_BYTES + 1), dict(r.headers)
    except HTTPError as exc:
        exc.close()
        return exc.code, b"", {}


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate_key")
    return result


def _validate(doc):
    if (not isinstance(doc, dict) or type(doc.get("schema_version")) is not int
            or doc["schema_version"] != 2 or not isinstance(doc.get("shards"), dict)
            or not doc["shards"]):
        raise ValueError("invalid_manifest")
    for name, item in doc["shards"].items():
        if (not re.fullmatch(r"[\w-][\w.-]*", name) or not isinstance(item, dict)
                or not HEX.fullmatch(item.get("sha256", ""))
                or type(item.get("bytes")) is not int or not 0 < item["bytes"] <= MAX_BYTES
                or type(item.get("count")) is not int or item["count"] < 0):
            raise ValueError("invalid_shard")
        _https(item.get("url"))
    revoked = doc.get("revoked_hashes", [])
    if not isinstance(revoked, list) or not all(HEX.fullmatch(h) for h in revoked):
        raise ValueError("invalid_revocations")
    return frozenset(h.lower() for h in revoked)


def _expired(deadline):
    return deadline is not None and time.monotonic() >= deadline


def _verify(data, signature, key, *, timeout=5, deadline: float | None = None):
    if not isinstance(key, str) or len(key) > 16384 or len(signature) > MAX_SIGNATURE_BYTES:
        return False
    fields = key.split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519":
        return False
    with tempfile.TemporaryDirectory() as tmp:
        allowed = Path(tmp) / "allowed_signers"
        allowed.write_text(f"skillguard-index ssh-ed25519 {fields[1]}\n", encoding="ascii")
        sig = Path(tmp) / "manifest.json.sig"
        sig.write_bytes(signature)
        try:
            if deadline is not None:
                timeout = min(timeout, deadline - time.monotonic())
                if timeout <= 0:
                    return False
            result = subprocess.run(
                ["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", "skillguard-index",
                 "-n", "skillguard-index", "-s", str(sig)], input=data, timeout=timeout,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return result.returncode == 0 and not _expired(deadline)
        except (OSError, subprocess.SubprocessError):
            return False


def _atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
    try:
        tmp.write_bytes(data)
        for attempt in range(3):
            try:
                os.replace(tmp, path)
                return
            except OSError:
                if attempt == 2:
                    raise
                time.sleep(.05 * (attempt + 1))
    finally:
        tmp.unlink(missing_ok=True)


def _entries(data, item):
    if len(data) != item["bytes"] or hashlib.sha256(data).hexdigest() != item["sha256"].lower():
        raise ValueError("shard_integrity_failed")
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        raw = stream.read(4 * MAX_BYTES + 1)
    if len(raw) > 4 * MAX_BYTES:
        raise ValueError("shard_too_large")
    rows = json.loads(raw, object_pairs_hook=_unique)
    if isinstance(rows, dict):
        rows = rows.get("records", rows.get("skills"))
    if not isinstance(rows, list) or len(rows) != item["count"]:
        raise ValueError("invalid_records")
    remote = {"tier1_core", "tier2_curated", "community", "engineering"}
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get("skill_md_sha256"), str)
                or not HEX.fullmatch(row["skill_md_sha256"])):
            raise ValueError("invalid_record")
        identity = ("owner", "repo", "name", "skill_id")
        if any(k in row and (not isinstance(row[k], str) or not row[k].strip()) for k in identity):
            raise ValueError("invalid_record")
        if "skill_id" not in row and not all(k in row for k in ("owner", "repo", "name")):
            raise ValueError("invalid_record")
        for key in ("files", "headings", "tech_entities", "zh_aliases", "domain_tags"):
            values = row.get(key, [])
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                raise ValueError("invalid_record")
        tier = row.get("source_tier")
        sha = row.get("commit_sha", "")
        if (not isinstance(tier, str) or tier not in remote | {"local_discovered", "bundled_snapshot"}
                or not isinstance(sha, str)
                or ((tier in remote or sha) and not re.fullmatch(r"[0-9a-fA-F]{40}", sha))):
            raise ValueError("invalid_record")
        _validate_inventory(row)
    return rows


_INVALID = (ValueError, TypeError, KeyError, EOFError, gzip.BadGzipFile, zlib.error, RecursionError)


class ShardedIndexSyncer:
    def __init__(self, cache_dir: Path, manifest_url: str = DEFAULT_MANIFEST_URL,
                 secondary_manifest_url: str | None = None, pinned_public_key: str | None = None,
                 http_get: Getter | None = None, verify_signature_fn: Verifier | None = None):
        self.cache = Path(cache_dir)
        self.state = self.cache / "state.json"
        self.url = manifest_url
        self.secondary = secondary_manifest_url
        self.key = pinned_public_key
        self.get = http_get or _get
        self.verify = verify_signature_fn
        self.source = [manifest_url, secondary_manifest_url, pinned_public_key]

    def _verified(self, raw, sig, budget, deadline=None):
        if _expired(deadline):
            return False
        timeout = budget.reserve("shard-verification", 5.0) if budget is not None else 5.0
        if self.verify:
            return self.verify(raw, sig, self.key)
        return _verify(raw, sig, self.key, timeout=timeout, deadline=deadline)

    def _cached(self, budget=None, deadline=None):
        try:
            state = json.loads(_read_regular(self.state, 3 * MAX_BYTES), object_pairs_hook=_unique)
            if state["source"] == self.source:
                if state.get("mode") == "ed25519_verified":
                    raw = base64.b64decode(state["manifest_bytes"], validate=True)
                    sig = base64.b64decode(state["signature_bytes"], validate=True)
                    if (len(raw) > MAX_BYTES or len(sig) > MAX_SIGNATURE_BYTES
                            or not self._verified(raw, sig, budget, deadline)
                            or json.loads(raw, object_pairs_hook=_unique) != state["manifest"]):
                        return {}, frozenset()
                elif state.get("mode") != "hash_dual_source" or self.key:
                    return {}, frozenset()
                return state, _validate(state["manifest"])
        except (OSError, subprocess.SubprocessError, *_INVALID):
            pass
        return {}, frozenset()

    def _path(self, item):
        return self.cache / (item["sha256"].lower() + ".json.gz")

    def _authenticate(self, data, request, budget):
        if self.verify or (self.key and shutil.which("ssh-keygen")):
            parts = urlsplit(self.url)
            url = parts._replace(path=parts.path + ".sig").geturl()
            code, sig, _ = request(url, {})
            if code == 200:
                try:
                    if len(sig) <= MAX_SIGNATURE_BYTES and self._verified(data, sig, budget):
                        return "ed25519_verified", sig
                except (OSError, ValueError, subprocess.SubprocessError):
                    pass
                raise ValueError("signature_verification_failed")
            if code not in (404, 410):
                raise OSError
        if self.key:
            raise ValueError("unverified_manifest")
        if self.secondary and self.secondary != self.url:
            code, other, _ = request(self.secondary, {})
            if code != 200:
                raise OSError
            if hashlib.sha256(data).digest() == hashlib.sha256(other).digest():
                return "hash_dual_source", None
        raise ValueError("unverified_manifest")

    def sync_if_stale(self, ttl_seconds: int = 21600, timeout_sec: float = 4.0, *, budget=None) -> SyncResult:
        def checkpoint():
            if budget is not None:
                budget.reserve("shard-sync", timeout_sec)

        def request(url, headers):
            timeout = budget.reserve(url, timeout_sec) if budget is not None else timeout_sec
            response = self.get(url, headers, timeout)
            checkpoint()
            return response

        revoked = frozenset()
        updated = []
        try:
            checkpoint()
            old, revoked = self._cached(budget)
            checkpoint()
            _https(self.url)
            if self.secondary is not None:
                _https(self.secondary)
            if old and 0 <= time.time() - old["checked"] < ttl_seconds:
                return SyncResult((), old["mode"], revoked)
            headers = {"If-None-Match": old["etag"]} if old.get("etag") else {}
            code, raw, response = request(self.url, headers)
            if code == 304 and headers:
                try:
                    for item in old["manifest"]["shards"].values():
                        checkpoint()
                        _entries(_read_regular(self._path(item), item["bytes"]), item)
                except (OSError, *_INVALID):
                    return SyncResult((), "offline_cached", revoked, "cached_shard_missing_or_corrupt")
                state = old
            elif code == 200:
                if len(raw) > MAX_BYTES:
                    raise ValueError("manifest_too_large")
                doc = json.loads(raw, object_pairs_hook=_unique)
                new_revoked = _validate(doc)
                mode, signature = self._authenticate(raw, request, budget)
                for name, item in doc["shards"].items():
                    checkpoint()
                    path = self._path(item)
                    if path.exists():
                        try:
                            _entries(_read_regular(path, item["bytes"]), item)
                            continue
                        except _INVALID:
                            pass
                    status, data, _ = request(item["url"], {})
                    if status != 200:
                        raise OSError
                    _entries(data, item)
                    _atomic(path, data)
                    updated.append(name)
                etag = next((v for k, v in response.items() if k.lower() == "etag"), "")
                state = dict(source=self.source, manifest=doc, mode=mode, etag=etag)
                if signature is not None:
                    state["manifest_bytes"] = base64.b64encode(raw).decode("ascii")
                    state["signature_bytes"] = base64.b64encode(signature).decode("ascii")
            else:
                raise OSError
            checkpoint()
            state["checked"] = time.time()
            _atomic(self.state, json.dumps(state).encode())
            return SyncResult(tuple(updated), state["mode"], new_revoked if code == 200 else revoked)
        except _INVALID as exc:
            reason = ("signature_verification_failed" if str(exc) == "signature_verification_failed"
                      else "invalid_index")
            return SyncResult((), "unsigned_rejected", revoked, reason)
        except TimeoutError:
            return SyncResult((), "offline_cached", revoked, "sync_timeout")
        except (OSError, HTTPException):
            return SyncResult((), "offline_cached", revoked, "index_unavailable")

    def load_records(self) -> list[IndexedSkillRecord]:
        state, revoked = self._cached()
        records = []
        for item in state.get("manifest", {}).get("shards", {}).values():
            try:
                rows = _entries(_read_regular(self._path(item), item["bytes"]), item)
                records.extend(record_from_snapshot_entry(
                    row, source_tier=row.get("source_tier", "tier2_curated"))
                    for row in rows if row["skill_md_sha256"].lower() not in revoked)
            except (OSError, *_INVALID):
                return []
        return records

    def load_verified_snapshot(self, *, budget=None, deadline: float | None = None) -> LocalSignedSnapshot:
        """Return verified Ed25519-signed remote metadata only (never hash_dual_source)."""
        if not self.key:
            return LocalSignedSnapshot()
        try:
            if budget is not None:
                limit = budget.started + budget.max_wall_seconds
                deadline = min(limit, deadline) if deadline is not None else limit
            state, revoked = self._cached(budget, deadline)
            if not state or state.get("mode") != "ed25519_verified":
                return LocalSignedSnapshot(status="signature_not_verified")
            return _project_verified_snapshot(
                state["manifest"],
                revoked,
                lambda _name, item: _read_regular(self._path(item), item["bytes"]), deadline=deadline,
            )
        except (OSError, subprocess.SubprocessError, *_INVALID):
            return LocalSignedSnapshot(status="invalid_or_unavailable")



def _read_regular(path, limit):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise OSError("missing_regular_file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file_too_large")
    return data


@dataclass(frozen=True)
class LocalSignedSnapshot:
    rows: tuple[dict, ...] = ()
    revoked_hashes: frozenset[str] = frozenset()
    status: str = "disabled"
    revoked_identities: frozenset[tuple[str, str, str]] = frozenset()


def _project_verified_snapshot(doc, revoked, read_shard_bytes, *, deadline: float | None = None) -> LocalSignedSnapshot:
    rows = []
    identities = set()
    revoked_identities = set()
    for name, item in doc["shards"].items():
        if not re.fullmatch(r"[a-zA-Z0-9_-]+\.json\.gz", name):
            raise ValueError("invalid_shard_name")
        if _expired(deadline):
            return LocalSignedSnapshot(status="invalid_or_unavailable")
        raw = read_shard_bytes(name, item)
        if _expired(deadline):
            return LocalSignedSnapshot(status="invalid_or_unavailable")
        for row in _entries(raw, item):
            # Offline candidates need real repository identities, not opaque IDs.
            owner, repo, prefix = (row.get("owner"), row.get("repo"), row.get("prefix", ""))
            if (not isinstance(owner, str) or not re.fullmatch(r"[a-zA-Z0-9-]+", owner)
                    or not isinstance(repo, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]+", repo)
                    or repo in (".", "..") or (prefix != "" and not _safe_rel(prefix))
                    or not HEX40.fullmatch(row.get("commit_sha", ""))
                    or row.get("source_tier") in ("local_discovered", "bundled_snapshot")):
                raise ValueError("invalid_remote_identity")
            for field in ("name", "title", "description"):
                if field in row and not isinstance(row[field], str):
                    raise ValueError("invalid_metadata")
            identity = (owner.casefold(), repo.casefold(), prefix)
            if identity in identities:
                raise ValueError("duplicate_remote_identity")
            identities.add(identity)
            if row["skill_md_sha256"].lower() in revoked:
                revoked_identities.add(identity)
                continue
            # Project to the exact existing snapshot metadata fields. Signed
            # inventory is not a downloader tree and does not grant trust.
            rows.append(dict(owner=owner, repo=repo, prefix=prefix,
                name=row.get("name") or row.get("title") or prefix.rsplit("/", 1)[-1] or repo,
                description=row.get("description", ""), headings=row.get("headings", []),
                commit_sha=row["commit_sha"].lower(), skill_md_sha256=row["skill_md_sha256"].lower(),
                files=["SKILL.md"], tech_entities=row.get("tech_entities", []),
                zh_aliases=row.get("zh_aliases", []), domain_tags=row.get("domain_tags", [])))
    if _expired(deadline):
        return LocalSignedSnapshot(status="invalid_or_unavailable")
    return LocalSignedSnapshot(tuple(rows), revoked, "verified_metadata_only", frozenset(revoked_identities))


def load_local_signed_snapshot(directory, public_key_file, *, deadline: float | None = None):
    """Explicit offline source; all-or-nothing validation, no URL requests.

    A valid signature vouches for metadata provenance, not package behavior or
    freshness. Every read revalidates; there is no last-good unverified fallback.
    Old schema v2 remains metadata-only, as does new inventory evidence.
    """
    if _expired(deadline):
        return LocalSignedSnapshot(status="invalid_or_unavailable")
    if directory is None and public_key_file is None:
        return LocalSignedSnapshot()
    if directory is None or public_key_file is None:
        return LocalSignedSnapshot(status="configuration_incomplete")
    if not shutil.which("ssh-keygen"):
        return LocalSignedSnapshot(status="verifier_unavailable")
    try:
        root = Path(directory)
        key = _read_regular(public_key_file, 16384).decode("ascii")
        raw = _read_regular(root / "manifest.json", MAX_BYTES)
        sig = _read_regular(root / "manifest.json.sig", MAX_SIGNATURE_BYTES)
        if _expired(deadline):
            return LocalSignedSnapshot(status="invalid_or_unavailable")
        if not _verify(raw, sig, key, deadline=deadline):
            return LocalSignedSnapshot(status="signature_not_verified")
        doc = json.loads(raw, object_pairs_hook=_unique)
        revoked = _validate(doc)
        return _project_verified_snapshot(
            doc, revoked, lambda name, item: _read_regular(root / name, item["bytes"]), deadline=deadline
        )
    except (OSError, subprocess.SubprocessError, *_INVALID):
        return LocalSignedSnapshot(status="invalid_or_unavailable")


def local_signed_snapshot_status(directory=None, public_key_file=None) -> dict:
    """Inspect the explicitly configured local generation; never refresh or trust it.

    The manifest file timestamp is local filesystem metadata, not a signed
    publication date or a successful network sync timestamp.
    """
    snapshot = load_local_signed_snapshot(directory, public_key_file)
    manifest_mtime = None
    if snapshot.status == "verified_metadata_only":
        try:
            from datetime import datetime, timezone
            manifest = Path(directory) / "manifest.json"
            manifest_mtime = datetime.fromtimestamp(
                manifest.stat().st_mtime, tz=timezone.utc
            ).isoformat()
        except (OSError, ValueError, OverflowError):
            pass
    return {
        "mode": "explicit_local_only",
        "directory_configured": directory is not None,
        "public_key_configured": public_key_file is not None,
        "status": snapshot.status,
        "verified_metadata": snapshot.status == "verified_metadata_only",
        "record_count": len(snapshot.rows),
        "revoked_hash_count": len(snapshot.revoked_hashes),
        "local_manifest_mtime_utc": manifest_mtime,
        "last_network_sync_at_utc": None,
    }
