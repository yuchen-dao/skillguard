"""Local retrieval hints only. Neither backend establishes trust."""
from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path, PurePosixPath
import re
import sqlite3
from typing import Literal, Sequence

from .query_planner import QueryPlan, _tokens


@dataclass(frozen=True)
class IndexedSkillRecord:
    skill_id: str
    source_tier: Literal["tier1_core", "tier2_curated", "community", "engineering",
                         "local_discovered", "bundled_snapshot"]
    commit_sha: str
    skill_md_sha256: str
    title: str
    description: str
    tech_entities: tuple[str, ...]
    zh_aliases: tuple[str, ...]
    domain_tags: tuple[str, ...]
    scanner_ruleset_hash: str
    trust_grade: str
    files: tuple[str, ...] = ()
    owner: str = ""
    repo: str = ""
    branch: str = "main"
    prefix: str = ""
    headings: tuple[str, ...] = ()


@dataclass(frozen=True)
class FTSCandidate:
    record: IndexedSkillRecord
    bm25_raw: float
    s_norm: float
    matched_entities: tuple[str, ...]
    missing_required_entities: tuple[str, ...]


def record_from_snapshot_entry(entry: dict, *, source_tier: str = "bundled_snapshot") -> IndexedSkillRecord:
    def strings(key):
        value = entry.get(key) or ()
        return (value,) if isinstance(value, str) else tuple(map(str, value))

    owner, repo, prefix = (str(entry.get(k) or "") for k in ("owner", "repo", "prefix"))
    title = str(entry.get("title") or entry.get("name") or PurePosixPath(prefix).name or repo)
    identity = "/".join(filter(None, (owner, repo, prefix)))
    return IndexedSkillRecord(
        str(entry.get("skill_id") or identity or title), source_tier,
        str(entry.get("commit_sha") or ""), str(entry.get("skill_md_sha256") or ""),
        title, str(entry.get("description") or ""), strings("tech_entities"),
        strings("zh_aliases"), strings("domain_tags"), str(entry.get("scanner_ruleset_hash") or ""),
        str(entry.get("trust_grade") or ""), strings("files"), owner, repo,
        str(entry.get("branch") or "main"), prefix, strings("headings"),
    )


_WEIGHTS = (5.0, 4.0, 3.5, 3.5, 2.5, 2.0)
_HAN = re.compile(r"[\u3400-\u9fff]+")


def _terms(text):
    for word in re.findall(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", text.casefold()):
        yield word
        if "-" in word or "_" in word:
            yield from re.split("[-_]", word)
    for phrase in _HAN.findall(text):
        yield phrase
        if len(phrase) > 2:
            for i in range(len(phrase) - 1):
                yield phrase[i:i+2]


def _fields(record):
    leaf = PurePosixPath(record.prefix or record.skill_id).name
    return (record.title, leaf, "\n".join(record.tech_entities), "\n".join(record.zh_aliases),
            record.description, "\n".join(record.headings))


def _encode(term):
    # One opaque ASCII token per term, including hyphenated identifiers.
    return "t" + term.encode("utf8").hex()


class LocalFTSStore:
    """FTS5 or Python postings with shared BM25F field statistics and scoring."""

    def __init__(self, db_path: str | Path | None = None, *, force_python_fallback: bool = False):
        self.backend = "python_fallback"
        self._db = None  # Only the in-memory database may live with the store.
        self._db_path = None
        self._closed = False
        self._docs = {}
        self._rows = {}
        self._postings = defaultdict(set)
        self._lengths = [0] * len(_WEIGHTS)
        if force_python_fallback:
            return
        path = db_path or ":memory:"
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(str(path), check_same_thread=False)
        try:
            try:
                db.execute("CREATE VIRTUAL TABLE temp._sg_fts5_probe USING fts5(x)")
            except sqlite3.OperationalError:
                return
            db.execute("DROP TABLE temp._sg_fts5_probe")
            with db:
                db.execute("BEGIN")
                db.execute("CREATE VIRTUAL TABLE IF NOT EXISTS sg_fts USING fts5(terms, payload UNINDEXED)")
                for rowid, payload in db.execute("SELECT rowid, payload FROM sg_fts"):
                    data = json.loads(payload)
                    record = record_from_snapshot_entry(data, source_tier=data["source_tier"])
                    self._docs[record.skill_id] = self._prepare(record, rowid)
            self.backend = "fts5"
            self._refresh_stats()
            if str(path) == ":memory:":
                self._db = db
            else:
                self._db_path = Path(path).absolute()
        finally:
            if db is not self._db:
                db.close()

    @contextmanager
    def _connection(self):
        """Use one connection per disk operation and always release its handle."""
        if self.backend != "fts5":
            yield None
            return
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed store.")
        if self._db is not None:
            yield self._db
            return
        db = sqlite3.connect(str(self._db_path), check_same_thread=False)
        try:
            yield db
        finally:
            db.close()

    def close(self):
        self._closed = True
        if self._db is not None:
            self._db.close()
            self._db = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    @staticmethod
    def _prepare(record, rowid):
        fields = _fields(record)
        counts = tuple(Counter(_terms(f)) for f in fields)
        # Sorted index terms have no source positions. Keep them as one list,
        # separate from the original description and heading lines.
        evidence = "\n".join((record.title, fields[1], record.description, *record.headings,
                              " ".join((*record.tech_entities, *record.zh_aliases))))
        return record, rowid, counts, tuple(sum(c.values()) for c in counts), evidence

    def _refresh_stats(self):
        self._postings.clear()
        self._lengths = [0] * len(_WEIGHTS)
        self._rows = {}
        for doc in self._docs.values():
            self._update_stats(doc, 1)

    def _update_stats(self, doc, delta):
        _, rowid, counts, lengths, _ = doc
        if delta > 0:
            self._rows[rowid] = doc
        else:
            del self._rows[rowid]
        for i, length in enumerate(lengths):
            self._lengths[i] += delta * length
            if self.backend != "fts5":
                for term in counts[i]:
                    if delta > 0:
                        self._postings[term].add(rowid)
                    else:
                        self._postings[term].discard(rowid)
                        if not self._postings[term]:
                            del self._postings[term]

    def _insert(self, db, doc):
        record, rowid, counts, _, _ = doc
        terms = " ".join(map(_encode, set().union(*counts)))
        db.execute("INSERT INTO sg_fts(rowid, terms, payload) VALUES (?, ?, ?)",
                         (rowid, terms, json.dumps(asdict(record))))

    def rebuild_from_shards(self, records: Sequence[IndexedSkillRecord]) -> int:
        unique = {r.skill_id: r for r in records}
        docs = {key: self._prepare(r, i) for i, (key, r) in enumerate(unique.items(), 1)}
        with self._connection() as db:
            if db is not None:
                with db:
                    db.execute("DELETE FROM sg_fts")
                    for doc in docs.values():
                        self._insert(db, doc)
        self._docs = docs
        self._refresh_stats()
        return self.count()

    def upsert_discovered(self, record: IndexedSkillRecord) -> None:
        old = self._docs.get(record.skill_id)
        rowid = old[1] if old else max(self._rows, default=0) + 1
        doc = self._prepare(record, rowid)
        with self._connection() as db:
            if db is not None:
                with db:
                    if old:
                        db.execute("DELETE FROM sg_fts WHERE rowid=?", (rowid,))
                    self._insert(db, doc)
        if old:
            self._update_stats(old, -1)
        self._docs[record.skill_id] = doc
        self._update_stats(doc, 1)

    def remove_by_hashes(self, revoked_hashes: set[str] | frozenset[str]) -> int:
        revoked = {digest.lower() for digest in revoked_hashes}
        removed = [(key, doc[1]) for key, doc in self._docs.items()
                   if doc[0].skill_md_sha256.lower() in revoked]
        with self._connection() as db:
            if db is not None:
                with db:
                    db.executemany("DELETE FROM sg_fts WHERE rowid=?", [(i,) for _, i in removed])
        for key, _ in removed:
            self._update_stats(self._docs.pop(key), -1)
        return len(removed)

    def count(self) -> int:
        return len(self._docs)

    def _hits(self, term, db):
        if db is None:
            return self._postings.get(term, set())
        return {i for i, in db.execute("SELECT rowid FROM sg_fts WHERE terms MATCH ?",
                                            ('"' + _encode(term) + '"',))}

    def has_entity_in_corpus(self, normalized_entity: str) -> bool:
        with self._connection() as db:
            return bool(self._hits(normalized_entity.casefold(), db))

    def search(self, query_plan: QueryPlan, limit: int = 20) -> list[FTSCandidate]:
        n = self.count()
        if not n or limit <= 0:
            return []
        plan = query_plan
        weights = {}
        for word in (plan.entities + plan.aliases + plan.concepts +
                     plan.related_terms + plan.weak_expansions):
            for term in _terms(word):
                weights[term] = max(weights.get(term, 0), plan.weight(word))
        for entity in plan.entities:
            for alias in sorted(plan.equivalents(entity)):
                weights.setdefault(alias, 0.95)

        # BM25F: length-normalize each field before saturating combined TF.
        averages = [length / n or 1 for length in self._lengths]
        scores = defaultdict(float)
        ideal_score = 0.0
        k1, b = 1.2, 0.75
        with self._connection() as db:
            for term, weight in weights.items():
                hits = self._hits(term, db)
                factor = weight * math.log1p((n - len(hits) + 0.5) / (len(hits) + 0.5)) * (k1 + 1)
                ideal_score += factor
                for i in hits:
                    _, _, counts, lengths, _ = self._rows[i]
                    tf = sum(w * c[term] / (1 - b + b * length / avg)
                             for w, c, length, avg in zip(_WEIGHTS, counts, lengths, averages)
                             if term in c)
                    scores[i] += factor * tf / (k1 + tf)

        results = []
        for i in sorted(scores, key=lambda i: (-scores[i], self._rows[i][0].skill_id)):
            record, _, _, _, text = self._rows[i]
            # QueryPlan's tokenizer is ASCII-only. Explicit Chinese concepts
            # can anchor a concept-only query, never replace a required entity.
            if not plan.accepts(text):
                if plan.entities or not any(t in text for concept in plan.concepts
                                            for t in _HAN.findall(concept)):
                    continue
            tokens = _tokens(text)
            matched = tuple(t for t in plan.entities if plan.equivalents(t) & tokens)
            missing = tuple(t for t in plan.required_entities if t not in matched)
            norm = min(1.0, max(0.0, scores[i] / ideal_score))
            results.append(FTSCandidate(record, scores[i], norm, matched, missing))
            if len(results) == limit:
                break
        return results

