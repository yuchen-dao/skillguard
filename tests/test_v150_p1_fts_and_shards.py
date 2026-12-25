import gzip
import hashlib
import shutil
import subprocess
import sys
import time
import yaml
from skillguard.shard_syncer import ShardedIndexSyncer
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import perf_counter
import unittest
from unittest.mock import patch

from skillguard.fts_store import LocalFTSStore, record_from_snapshot_entry
from skillguard.online_discovery import OnlineSkillSearcher
from skillguard.query_planner import QueryPlan, build_query_plan


def record(key, **fields):
    return record_from_snapshot_entry(dict(skill_id=key, skill_md_sha256=key, **fields))


def query(*terms):
    return QueryPlan(terms, (), (), ())


class StoreTests(unittest.TestCase):
    def test_probe_and_reopen(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "state" / "index.sqlite"
            db = sqlite3.connect(":memory:")
            try:
                db.execute("CREATE VIRTUAL TABLE probe USING fts5(x)")
            except sqlite3.OperationalError:
                expected = "python_fallback"
            else:
                expected = "fts5"
            finally:
                db.close()
            with LocalFTSStore(path) as store:
                self.assertEqual(store.backend, expected)
                store.upsert_discovered(record("tool", title="excel"))
            if expected == "fts5":
                with LocalFTSStore(path) as reopened:
                    self.assertEqual(reopened.search(query("excel"))[0].record.skill_id, "tool")

    def test_weighting_and_parity(self):
        rows = [record("a", title="excel"), record("b", prefix="tools/excel"),
                record("c", tech_entities=["excel"]), record("d", description="excel"),
                record("e", title="xlsx"), record("f", title="rust")]
        results = []
        for force in (False, True):
            with LocalFTSStore(force_python_fallback=force) as store:
                if force:
                    self.assertEqual(store.backend, "python_fallback")
                self.assertEqual(store.rebuild_from_shards(rows), 6)
                hits = store.search(build_query_plan("excel"))
                results.append(hits)
                ids = [h.record.skill_id for h in hits]
                for key in "abc":
                    self.assertLess(ids.index(key), ids.index("d"))
                self.assertIn("e", ids)
                for h in hits:
                    self.assertTrue(0 < h.s_norm <= 1)
                    self.assertEqual(h.matched_entities, ("excel",))
                    self.assertEqual(h.missing_required_entities, ())
                self.assertTrue(store.has_entity_in_corpus("excel"))
                self.assertFalse(store.has_entity_in_corpus("tokio"))
                self.assertFalse(store.search(QueryPlan(("tokio",), (), (), ("rust",))))
                self.assertFalse(store.search(build_query_plan("excel tokio")))
                self.assertEqual(store.search(query("excel"), 0), [])
        self.assertEqual(*results)

    def test_chinese_and_optional_groups(self):
        with LocalFTSStore() as store:
            store.rebuild_from_shards([record("k8s", zh_aliases=["排查 pod 重启", "容器运维助手"])])
            self.assertTrue(store.search(build_query_plan("排查 pod 重启")))
            self.assertTrue(store.search(QueryPlan((), (), ("运维",), ())))
            self.assertTrue(store.search(build_query_plan("excel or kubernetes")))

    def test_arbitrary_input(self):
        with LocalFTSStore(":memory:") as store:
            store.upsert_discovered(record("unrelated", title="excel"))
            for text in ("hf://buckets/", "--expand", '"unclosed', "a:b", "foo*", "NOT OR AND",
                         "' OR 1=1;--", 'NEAR("x")', "()", "\x00"):
                with self.subTest(text=text):
                    self.assertFalse(store.search(QueryPlan((), (), (text,), ())))
                    store.search(build_query_plan(text))
                    self.assertFalse(store.has_entity_in_corpus(text))
            self.assertTrue(store.search(query("excel")))

    def test_update_and_revocation(self):
        for force in (False, True):
            with LocalFTSStore(force_python_fallback=force) as store:
                store.upsert_discovered(record("one", title="excel", description="excel"))
                store.upsert_discovered(record("one", title="tokio"))
                store.upsert_discovered(record("two", title="rust"))
                self.assertFalse(store.has_entity_in_corpus("excel"))
                self.assertTrue(store.search(query("tokio")))
                self.assertEqual(store.remove_by_hashes(frozenset({"one"})), 1)
                self.assertFalse(store.search(query("tokio")))
                self.assertEqual(store.count(), 1)
                self.assertEqual(store.remove_by_hashes({"one"}), 0)
                self.assertTrue(store.search(query("rust")))

    def test_latency(self):
        rows = [record(str(i), title=f"excel tool {i}", description="spreadsheet helper")
                for i in range(3000)]
        for force in (False, True):
            with LocalFTSStore(force_python_fallback=force) as store:
                self.assertEqual(store.rebuild_from_shards(rows), 3000)
                plan = query("excel")
                start = perf_counter()
                hits = store.search(plan)
                elapsed = perf_counter() - start
                self.assertEqual(len(hits), 20)
                self.assertLess(elapsed, 0.2, store.backend)

    def test_offline_integration(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            index = root / "snapshot.gz"
            with gzip.open(index, "wt", encoding="utf8") as stream:
                json.dump({"skills": [{"name": "excel"}, {"name": "k8s", "zh_aliases": ["排查 pod 重启"]}]}, stream)
            with patch.dict(os.environ, HOME=str(home), USERPROFILE=str(home)):
                searcher = OnlineSkillSearcher(root / "quarantine", index_path=index)
                self.assertIsNone(searcher._fts_store)
                self.assertFalse(searcher.search_fts_index("excel tokio"))
                self.addCleanup(searcher._fts_store.close)
                self.assertEqual(searcher.search_fts_index("excel")[0].record.title, "excel")
                self.assertEqual(searcher.search_fts_index("排查 pod 重启")[0].record.title, "k8s")
                with patch.object(searcher.discovery_index, "load", return_value=[
                    dict(owner="org", repo="tools", prefix="tokio", name="tokio")
                ]):
                    hit = searcher.search_fts_index("tokio")[0]
                    self.assertEqual(hit.record.source_tier, "local_discovered")
                self.assertFalse(searcher.search_fts_index("tokio"))
                self.assertFalse(home.exists())


ROOT = Path(__file__).resolve().parents[1]


class ShardTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cache = self.root / "cache"
        self.url = "https://primary.test/manifest.json"
        self.other = "https://mirror.test/manifest.json"
        self.row = dict(skill_id="demo", title="scanpy", source_tier="tier1_core",
                        commit_sha="a"*40, skill_md_sha256="b"*64, files=["SKILL.md"],
                        tech_entities=["scanpy"], zh_aliases=["单细胞"], domain_tags=["bio"],
                        scanner_ruleset_hash="unknown", trust_grade="test", headings=["Demo"])
        self.data = gzip.compress(json.dumps([self.row]).encode())
        self.item = dict(url="https://primary.test/core.json.gz", count=1,
                         bytes=len(self.data), sha256=hashlib.sha256(self.data).hexdigest())
        self.doc = dict(schema_version=2, shards={"core": self.item})
        self.calls = []

    def get(self, url, headers, timeout):
        self.calls.append((url, headers))
        if url in (self.url, self.other):
            return 200, json.dumps(self.doc).encode(), {"ETag": '"v1"'}
        if url == self.url + ".sig":
            return 200, b"sig", {}
        self.assertEqual(url, self.item["url"])
        return 200, self.data, {}

    def syncer(self, **kwargs):
        return ShardedIndexSyncer(self.cache, self.url, self.other, http_get=self.get, **kwargs)

    def test_verified_store_and_isolation(self):
        from skillguard import engine, static_scanner
        digest = engine._vendor_rules_digest.__wrapped__
        before = digest()
        authority = dict(static_scanner._load_trusted_authority_map())
        sync = self.syncer(verify_signature_fn=lambda data, sig, key: sig == b"sig")
        with patch.object(static_scanner, "_load_trusted_authority_map") as lookup:
            result = sync.sync_if_stale()
            self.assertEqual(result.sig_mode, "ed25519_verified")
            self.assertEqual(result.updated_shards, ("core",))
            rows = sync.load_records()
            self.assertEqual(rows, [record_from_snapshot_entry(self.row, source_tier="tier1_core")])
            with LocalFTSStore() as store:
                store.rebuild_from_shards(rows)
                self.assertEqual(store.search(query("scanpy"))[0].record, rows[0])
            lookup.assert_not_called()
        self.assertEqual(authority, static_scanner._load_trusted_authority_map())
        self.assertEqual(before, digest())

    def test_dual_source_etag_ttl_offline(self):
        sync = self.syncer()
        self.assertEqual(sync.sync_if_stale().sig_mode, "hash_dual_source")
        self.assertIn((self.other, {}), self.calls)
        with patch.object(sync, "get", return_value=(304, b"", {})) as get:
            with patch("skillguard.shard_syncer.time.time", return_value=time.time()+22000):
                self.assertFalse(sync.sync_if_stale().updated_shards)
                sync.sync_if_stale()
            get.assert_called_once_with(self.url, {"If-None-Match": '"v1"'}, 4.0)
        with patch.object(sync, "get", side_effect=TimeoutError):
            result = sync.sync_if_stale(0)
            self.assertEqual(result.sig_mode, "offline_cached")
            self.assertTrue(result.degraded_reason)
            self.assertEqual(len(sync.load_records()), 1)

    def test_signature_failure_never_falls_back(self):
        sync = self.syncer(verify_signature_fn=lambda *_: False)
        result = sync.sync_if_stale()
        self.assertEqual(result.sig_mode, "unsigned_rejected")
        self.assertEqual(result.degraded_reason, "signature_verification_failed")
        self.assertEqual(len(self.calls), 2)
        self.assertFalse(self.cache.exists())

    def test_tamper_and_revocations(self):
        sync = self.syncer()
        original = self.data
        self.data = b"x" + original[1:]
        self.assertEqual(sync.sync_if_stale().sig_mode, "unsigned_rejected")
        self.assertFalse(self.cache.exists())
        self.data = original
        sync.sync_if_stale()
        self.doc["revoked_hashes"] = ["B"*64]
        result = sync.sync_if_stale(0)
        self.assertEqual(result.revoked_hashes, {"b"*64})
        self.assertFalse(self.syncer().load_records())

    def test_bad_urls_and_schema(self):
        for url in ("http://test", "file:///tmp/index", "https://user:pw@test/index"):
            sync = ShardedIndexSyncer(self.cache, url, http_get=self.get)
            self.assertEqual(sync.sync_if_stale().sig_mode, "unsigned_rejected")
        self.assertFalse(self.calls)
        for change in (dict(bytes=33554433), dict(count=True), dict(sha256="x"*64),
                       dict(url="http://test")):
            with patch.dict(self.item, change):
                self.assertEqual(self.syncer().sync_if_stale().sig_mode, "unsigned_rejected")
        self.assertTrue(all(url == self.url for url, _ in self.calls))

    def test_local_build(self):
        src = self.root / "src"
        path = src / "repo" / "demo" / "SKILL.md"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"---\nname: scanpy\ndescription: single-cell\n---\n# Example\n")
        out = self.root / "out"
        command = [sys.executable, "-B", str(ROOT / "scripts/build_sharded_index.py"),
                   "--output-dir", str(out), "--from-local-dir", str(src),
                   "--base-url", "https://primary.test"]
        subprocess.run(command, check=True)
        manifest = (out / "manifest.json").read_bytes()
        self.assertEqual(set(json.loads(manifest)["shards"]),
                         {"core.json.gz", "engineering.json.gz", "community.json.gz"})
        subprocess.run(command, check=True)
        self.assertEqual(manifest, (out / "manifest.json").read_bytes())

        def get(url, headers, timeout):
            return 200, (out / url.split("/")[-1]).read_bytes(), {}

        sync = ShardedIndexSyncer(self.cache, self.url, self.other, http_get=get)
        self.assertEqual(sync.sync_if_stale().sig_mode, "hash_dual_source")
        with LocalFTSStore() as store:
            store.rebuild_from_shards(sync.load_records())
            row = store.search(query("scanpy"))[0].record
            self.assertIn("单细胞", row.zh_aliases)
            self.assertEqual(row.headings, ("Example",))
            self.assertEqual(row.skill_md_sha256, hashlib.sha256(path.read_bytes()).hexdigest())

    def test_missing_signature_and_mismatched_mirror(self):
        sync = self.syncer(verify_signature_fn=lambda *_: self.fail("no signature"))

        def get(url, headers, timeout):
            if url.endswith(".sig"):
                return 404, b"", {}
            if url == self.other:
                return 200, json.dumps(self.doc).encode() + b" ", {}
            return self.get(url, headers, timeout)

        with patch.object(sync, "get", side_effect=get):
            self.assertEqual(sync.sync_if_stale().sig_mode, "unsigned_rejected")
            self.assertFalse(self.cache.exists())
        with patch.object(sync, "get", side_effect=lambda url, h, t:
                          (404, b"", {}) if url.endswith(".sig") else self.get(url, h, t)):
            self.assertEqual(sync.sync_if_stale().sig_mode, "hash_dual_source")

    def test_replace_retry_and_failed_refresh(self):
        sync = self.syncer()
        replace = os.replace
        attempts = []

        def flaky(src, dst):
            attempts.append(dst)
            if len(attempts) <= 2:
                raise PermissionError
            replace(src, dst)

        with patch("skillguard.shard_syncer.os.replace", side_effect=flaky):
            self.assertEqual(sync.sync_if_stale().updated_shards, ("core",))
        self.assertEqual(len(attempts), 4)
        before = sync.load_records()
        self.item["sha256"] = "0"*64
        self.doc["revoked_hashes"] = ["b"*64]
        self.assertEqual(sync.sync_if_stale(0).sig_mode, "unsigned_rejected")
        self.assertEqual(sync.load_records(), before)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH unavailable")
    def test_real_signature(self):
        key = self.root / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                       check=True)
        path = self.root / "manifest.json"
        path.write_bytes(json.dumps(self.doc).encode())
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "skillguard-index",
                        str(path)], check=True, capture_output=True)

        def get(url, headers, timeout):
            if url.endswith(".sig"):
                return 200, (self.root / "manifest.json.sig").read_bytes(), {}
            return self.get(url, headers, timeout)

        sync = ShardedIndexSyncer(self.cache, self.url, pinned_public_key=key.with_suffix(
            ".pub").read_text(), http_get=get)
        self.assertEqual(sync.sync_if_stale().sig_mode, "ed25519_verified")
        self.doc["revoked_hashes"] = ["b"*64]
        self.assertEqual(sync.sync_if_stale(0).degraded_reason, "signature_verification_failed")

    def test_workflow(self):
        flow = yaml.safe_load((ROOT / ".github/workflows/build-skill-index.yml").read_bytes())
        self.assertEqual(flow["on"]["schedule"], [{"cron": "17 3 * * *"}])
        self.assertIn("workflow_dispatch", flow["on"])
