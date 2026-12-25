"""Incremental, optional local routing hints; never an assessment or authority.

The current assessed catalog controls scope. Per-content features are reused only
for the same inputs and checked document identity. FTS5 returns a non-truncated
superset for the original scoring formula; Python postings are its exact mirror.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3

from .integrity import MAX_PACKAGE_FILE_BYTES, is_valid_sha256_hex, is_symlink_or_reparse, validate_ancestor_chain
from .query_planner import _tokens
from .retriever import _light_en_stem, prepare_route_features, route_inputs

_SCHEMA = "local-route-v3"


def _dump(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _encode(kind, term):
    return kind + term.encode("utf-8").hex()


def _full_tokens(pkg, inputs):
    """Read a bounded, audited document, matching QueryPlan's raw-text semantics."""
    ident = (pkg["assessment"].get("identity") or {}).get("document_sha256")
    if not pkg.get("abs_path") or not is_valid_sha256_hex(ident):
        return None
    p = Path(pkg["abs_path"])
    if p.is_dir():
        p = p / "SKILL.md"
    try:
        validate_ancestor_chain(p)
        if not p.is_file() or is_symlink_or_reparse(p):
            return None
        with p.open("rb") as f:
            data = f.read(MAX_PACKAGE_FILE_BYTES + 1)
        if len(data) > MAX_PACKAGE_FILE_BYTES or hashlib.sha256(data).hexdigest() != ident:
            return None
        # Path.read_text does universal newline conversion; token boundaries
        # are unchanged. Empty raw_md takes the summary path in QueryPlan.
        raw = data.decode("utf-8-sig", errors="replace")
        return _tokens(inputs[3] + "\n" + raw) if raw else None
    except (OSError, ValueError):
        return None


def _new_row(pkg, inputs):
    tf, stf, dl, _, _, lead, chunks, summary = prepare_route_features(inputs)
    full = _full_tokens(pkg, inputs)
    return [dict(tf), dict(stf), dl, lead, chunks, sorted(summary),
            sorted(full) if full is not None else None]


def _restore(payload, checksum, fingerprint):
    if _digest(fingerprint + "\x00" + payload) != checksum:
        raise ValueError("routing cache checksum mismatch")
    tf, stf, dl, lead, chunks, summary, full = json.loads(payload)
    if (not isinstance(tf, dict) or not isinstance(stf, dict) or
        not all(isinstance(k, str) and type(v) is int and v > 0
                for m in (tf, stf) for k, v in m.items()) or
        type(dl) is not int or dl != sum(tf.values()) or
        not isinstance(lead, str) or not all(isinstance(a, list) and
            all(isinstance(t, str) for t in a) for a in [chunks, summary] + ([full] if full is not None else []))):
        raise ValueError("invalid routing feature shape")
    return (Counter(tf), Counter(stf), dl, set(tf), set(stf), lead, chunks,
            set(summary)), set(full) if full is not None else None


class LocalRouteIndex:
    """Build from an already audited generation. Store only deterministic hints."""
    def __init__(self, packages, path, *, force_python_fallback=False):
        self._db_path = Path(path).absolute()
        self.fts5_queries = 0
        self.packages = packages
        self.features = []
        self.full_tokens = []
        self.df = Counter()
        self.stem_df = Counter()
        self._postings = defaultdict(set)
        self._rowid_map = {}
        self._db = None
        self.backend = "python_fallback"
        self.cache_hits = 0
        self.cache_misses = 0
        db = None
        try:
            db = sqlite3.connect(str(path), timeout=0.15, check_same_thread=False)
            with db:
                db.execute("CREATE TABLE IF NOT EXISTS local_route_v1 (address TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, payload TEXT NOT NULL, checksum TEXT NOT NULL)")
            if not force_python_fallback:
                try:
                    db.execute("CREATE VIRTUAL TABLE IF NOT EXISTS route_terms_v1 USING fts5(terms)")
                    db.commit()
                    self.backend = "fts5"
                except sqlite3.Error:
                    self.backend = "python_fallback"
            self._load_rows(db)
            db.close()
            self._db = None
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
            if db is not None:
                db.close()
            self._db = None
            self.backend = "python_fallback"
            self.features.clear()
            self.full_tokens.clear()
            self.df.clear()
            self.stem_df.clear()
            self._postings.clear()
            self._rowid_map.clear()
            self.cache_hits = self.cache_misses = 0
            self._load_rows(None)

    def close(self):
        if self._db is not None:
            self._db.close()
            self._db = None
        self.backend = "python_fallback"

    def _load_rows(self, db):
        old = {}
        if db is not None:
            old = {a: (rowid, fp, payload, digest) for rowid, a, fp, payload, digest
                   in db.execute("SELECT rowid,address,fingerprint,payload,checksum FROM local_route_v1")}
        active = set()
        changed = []
        terms_by_row = {}
        for i, pkg in enumerate(self.packages):
            inputs = route_inputs(pkg)
            address = _dump([pkg.get("root_id"), pkg.get("path"), pkg.get("abs_path")])
            # Bind to the *current* catalog and exact scoring fields. A lookup
            # never restores an assessment, permission, or resolved package.
            ident = (pkg["assessment"].get("identity") or {})
            fp = _digest(_dump([_SCHEMA, address, inputs,
                                ident.get("document_sha256"), ident.get("file_manifest_sha256")]))
            active.add(address)
            cached = old.get(address)
            restored = None
            if cached and cached[1] == fp:
                try:
                    restored = _restore(cached[2], cached[3], fp)
                except (ValueError, TypeError):
                    restored = None
            if restored is None:
                payload = _dump(_new_row(pkg, inputs))
                checksum = _digest(fp + "\x00" + payload)
                restored = _restore(payload, checksum, fp)
                changed.append((address, fp, payload, checksum))
                self.cache_misses += 1
            else:
                self.cache_hits += 1
            features, full = restored
            self.features.append(features)
            self.full_tokens.append(full)
            self.df.update(features[0].keys())
            self.stem_df.update(features[1].keys())
            terms = set()
            for kind, mapping in (("l", features[0]), ("s", features[1])):
                for term in mapping:
                    token = _encode(kind, term)
                    self._postings[token].add(i)
                    terms.add(token)
            terms_by_row[address] = (i, " ".join(sorted(terms)))
        if db is not None:
            with db:
                db.executemany("DELETE FROM local_route_v1 WHERE address=?", [(a,) for a in old.keys() - active])
                db.executemany(
                    "INSERT INTO local_route_v1(address,fingerprint,payload,checksum) VALUES(?,?,?,?) "
                    "ON CONFLICT(address) DO UPDATE SET fingerprint=excluded.fingerprint,payload=excluded.payload,checksum=excluded.checksum",
                    changed,
                )
                wanted = {}
                for rowid, address in db.execute("SELECT rowid,address FROM local_route_v1"):
                    i, terms = terms_by_row[address]
                    self._rowid_map[rowid] = i
                    wanted[rowid] = terms
                if self.backend == "fts5":
                    actual = dict(db.execute("SELECT rowid,terms FROM route_terms_v1"))
                    db.executemany("DELETE FROM route_terms_v1 WHERE rowid=?",
                                   [(i,) for i, text in actual.items() if wanted.get(i) != text])
                    db.executemany("INSERT INTO route_terms_v1(rowid,terms) VALUES (?,?)",
                                   [(i, text) for i, text in wanted.items() if actual.get(i) != text])

    def bm25_hits(self, weights):
        """Every literal or applicable symmetric stem hit, never a top-K cutoff."""
        terms = set()
        for term in weights:
            terms.add(_encode("l", term))
            stem = _light_en_stem(term)
            if stem != term:
                terms.add(_encode("s", stem))
        expected = set()
        for t in terms:
            expected.update(self._postings.get(t, ()))
        # Compare against exact postings in memory, so stale/incomplete FTS
        # matching cannot cause us to silently omit a possible candidate.
        if self.backend == "fts5" and terms:
            try:
                uri = self._db_path.as_uri() + "?mode=ro"
                with closing(sqlite3.connect(uri, uri=True, timeout=0.15)) as db:
                    found = set()
                    ordered = sorted(terms)
                    for k in range(0, len(ordered), 64):
                        match = " OR ".join('"' + t + '"' for t in ordered[k:k+64])
                        found.update(self._rowid_map[i] for i, in db.execute(
                            "SELECT rowid FROM route_terms_v1 WHERE terms MATCH ?", (match,)))
                        self.fts5_queries += 1
                if found == expected:
                    return found
                self.close()
            except (sqlite3.Error, KeyError):
                self.close()
        return expected
