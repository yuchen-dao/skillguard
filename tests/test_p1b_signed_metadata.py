"""Benign local publication and verification contracts; no external I/O."""
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from skillguard.online_discovery import OnlineSkillSearcher
from skillguard.shard_syncer import ShardedIndexSyncer, load_local_signed_snapshot


@unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH verifier unavailable")
class SignedMetadataTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.release = self.root / "release"
        self.release.mkdir()
        self.key = self.root / "fixture-key"
        self.pub = self.key.with_suffix(".pub")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
                       check=True, capture_output=True)
        self.row = dict(owner="fixture-owner", repo="fixture-catalog", prefix="skills/tokio",
                        name="tokio", title="tokio", description="tokio asynchronous runtime",
                        headings=["tokio runtime"], files=["SKILL.md"], tech_entities=["tokio"],
                        source_tier="engineering", commit_sha="a"*40, skill_md_sha256=hashlib.sha256(
                            b"# tokio runtime notes\n").hexdigest())
        self.index = self.root / "legacy.json.gz"
        self.write_bundle([])
        self.publish()

    def write_bundle(self, rows):
        self.index.write_bytes(gzip.compress(json.dumps({"skills": rows}).encode()))

    def publish(self, revoked=(), row=None):
        content = gzip.compress(json.dumps([self.row if row is None else row]).encode(), mtime=0)
        (self.release / "engineering.json.gz").write_bytes(content)
        manifest = dict(schema_version=2, shards={"engineering.json.gz": dict(
            url="https://metadata.example.invalid/engineering.json.gz", bytes=len(content), count=1,
            sha256=hashlib.sha256(content).hexdigest())}, revoked_hashes=list(revoked))
        path = self.release / "manifest.json"
        path.write_bytes(json.dumps(manifest, sort_keys=True).encode())
        path.with_suffix(".json.sig").unlink(missing_ok=True)
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(self.key), "-n", "skillguard-index",
                        str(path)], check=True, capture_output=True)

    def load(self):
        return load_local_signed_snapshot(self.release, self.pub)

    def searcher(self, configured=True):
        return OnlineSkillSearcher(self.root / "quarantine", index_path=self.index,
            signed_index_dir=self.release if configured else None,
            signed_index_public_key_file=self.pub if configured else None,
            http_get_json=lambda _: self.fail("unexpected network request"),
            http_get_bytes=lambda _: self.fail("unexpected network request"))

    def test_disabled_default(self):
        with patch.dict("os.environ", {"SKILLGUARD_SIGNED_INDEX_DIR": "", "SKILLGUARD_SIGNED_INDEX_PUBLIC_KEY_FILE": ""}):
            searcher = self.searcher(False)
            self.assertEqual(searcher.search_offline_snapshot("tokio")["signed_index_status"], "disabled")
            self.assertFalse(searcher.search_fts_index("tokio"))

    def test_signed_legacy_v2_metadata_only(self):
        with patch("skillguard.shard_syncer._get", side_effect=AssertionError("network disabled")):
            searcher = self.searcher()
            result = searcher.search_offline_snapshot("tokio")
            self.assertEqual(result["signed_index_status"], "verified_metadata_only")
            candidate = result["candidates"][0]
            self.assertEqual((candidate["name"], candidate["branch"]), ("tokio", "a"*40))
            self.assertIs(candidate["requires_fetch"], True)
            self.assertIs(candidate["audited_body_available"], False)
            self.assertEqual(searcher.search_fts_index("tokio")[0].record.title, "tokio")
            self.assertFalse(searcher._discovery_snapshot("tokio")["skills"])

    def test_inventory_is_not_a_downloader_tree(self):
        row = dict(self.row, all_files=["SKILL.md", "references/guide.md"], inventory_complete=True,
                   git_tree_entries=[dict(path="SKILL.md", mode="100644", blob_sha="b"*40),
                                     dict(path="references/guide.md", mode="100644", blob_sha="c"*40)])
        self.publish(row=row)
        result = self.load()
        self.assertEqual(result.status, "verified_metadata_only")
        self.assertNotIn("inventory_complete", result.rows[0])
        self.assertEqual(result.rows[0]["files"], ["SKILL.md"])
        self.assertNotIn("trust_grade", result.rows[0])

    def test_signed_inventory_incomplete_is_metadata_only(self):
        self.publish(row=dict(self.row, all_files=["SKILL.md"], inventory_complete=False))
        self.assertEqual(self.load().status, "verified_metadata_only")

    def test_signing_key_required(self):
        self.assertEqual(load_local_signed_snapshot(self.release, None).status, "configuration_incomplete")
        with patch("skillguard.shard_syncer.shutil.which", return_value=None):
            self.assertEqual(self.load().status, "verifier_unavailable")

    def test_revocation_refresh_rebuilds_warm_offline_fts(self):
        legacy = dict(self.row)
        legacy.pop("skill_md_sha256")  # old bundled row has no digest
        self.write_bundle([legacy])
        searcher = self.searcher()
        self.assertEqual(searcher.search_fts_index("tokio")[0].record.title, "tokio")
        self.publish([self.row["skill_md_sha256"]])
        self.assertFalse(searcher.search_fts_index("tokio"))
        self.assertFalse(searcher.search_offline_snapshot("tokio")["candidates"])
        self.assertFalse(self.searcher().search_fts_index("tokio"))

    def test_unavailable_shard_drops_signed_metadata(self):
        searcher = self.searcher()
        self.assertTrue(searcher.search_fts_index("tokio"))
        (self.release / "engineering.json.gz").unlink()
        self.assertFalse(searcher.search_fts_index("tokio"))
        self.assertEqual(searcher.search_offline_snapshot("tokio")["signed_index_status"], "invalid_or_unavailable")

    def test_signed_sync_cache_requires_signature_evidence_on_restart(self):
        def local_get(url, headers, timeout):
            return 200, (self.release / url.rsplit("/", 1)[-1]).read_bytes(), {}
        def syncer():
            return ShardedIndexSyncer(self.root / "cache", "https://metadata.example.invalid/manifest.json",
                                      pinned_public_key=self.pub.read_text(), http_get=local_get)
        self.assertEqual(syncer().sync_if_stale().sig_mode, "ed25519_verified")
        self.assertEqual(syncer().load_records()[0].title, "tokio")
        state_path = self.root / "cache" / "state.json"
        state = json.loads(state_path.read_bytes())
        del state["signature_bytes"]  # older cache format lacked signature evidence
        state_path.write_text(json.dumps(state))
        self.assertFalse(syncer().load_records())


@unittest.skipUnless(shutil.which("git"), "git unavailable")
class BuilderInventoryTests(unittest.TestCase):
    def test_fixed_commit_inventory_contains_reference(self):
        from scripts.build_sharded_index import collect
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "skills" / "tokio"
            (path / "references").mkdir(parents=True)
            (path / "SKILL.md").write_bytes(b"---\nname: tokio\ndescription: tokio notes\n---\n# tokio\n")
            ref = path / "references" / "guide.md"
            ref.write_bytes(b"# Reference note\n")
            def git(*args):
                return subprocess.check_output(["git", "-c", "core.autocrlf=false", "-c", "core.hooksPath=/dev/null", *args], cwd=root)
            git("init", "-q")
            git("add", "skills")
            git("-c", "user.name=Local fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
            sha = git("rev-parse", "HEAD").decode().strip()
            # A sparse working tree need not contain every tracked reference.
            ref.unlink()
            shards = {name: [] for name in ("core", "engineering", "community")}
            collect(root, shards, "fixture/catalog", sha)
            row = next(r for shard in shards.values() for r in shard)
            self.assertIs(row["inventory_complete"], True)
            self.assertEqual(row["commit_sha"], sha)
            self.assertEqual(row["all_files"], ["SKILL.md", "references/guide.md"])
            self.assertEqual({e["path"] for e in row["git_tree_entries"]}, set(row["all_files"]))
