"""P8: zero-Core-API local full inventory + ShardedIndexSyncer runtime wiring (offline)."""
from __future__ import annotations

import hashlib
import io
import json
import lzma
from skillguard import shard_syncer
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

from skillguard.http_client import RequestBudget
from skillguard.integrity import get_verified_provenance, build_package_manifest
from skillguard.online_discovery import (
    LocalInventoryResult,
    OnlineSkillSearcher,
    _RepoTree,
    evaluate_fetch_coverage,
)


class ZeroQuotaLocalInventoryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def _make_zip(self, files: dict[str, bytes], ref="main") -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel, content in files.items():
                zf.writestr(f"repo-{ref}/{rel}", content)
        return buf.getvalue()

    def test_extract_archive_returns_full_inventory_and_skips_symlinks(self):
        dest = self.root / "dest"
        dest.mkdir()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("repo-main/skills/demo/SKILL.md", b"---\nname: demo\ndescription: demo\n---\n# Demo\n")
            zf.writestr("repo-main/skills/demo/helper.py", b"print(1)\n")
            sym = zipfile.ZipInfo("repo-main/skills/demo/evil.py")
            sym.external_attr = (0o120777 << 16)
            zf.writestr(sym, b"/etc/passwd")
        result = OnlineSkillSearcher._extract_skill_from_archive_bytes(
            buf.getvalue(), "skills/demo", dest, return_inventory=True
        )
        self.assertTrue(result.enumeration_complete)
        self.assertFalse(result.commit_bound)
        self.assertEqual(result.downloaded_count, 2)
        self.assertEqual(set(result.remote_files), {"SKILL.md", "helper.py", "evil.py"})
        self.assertFalse((dest / "evil.py").exists())

    def test_unbound_branch_and_legacy_results_require_authority(self):
        tree = _RepoTree([{"path": "demo/SKILL.md"}], truncated=True)
        for n, evidence in enumerate((LocalInventoryResult(1, ("SKILL.md",), True), 1, (1, ["SKILL.md"]))):
            searcher = OnlineSkillSearcher(self.root / "quarantine")

            def download(owner, repo, branch, prefix, dest, **kwargs):
                (dest / "SKILL.md").write_bytes(b"# demo")
                return evidence

            with patch.object(searcher, "_download_skill_from_codeload", side_effect=download), \
                 patch.object(searcher, "_download_skill_from_git_sparse", return_value=0), \
                 patch.object(searcher, "_resolve_skill_subtree_inventory", return_value=None) as resolve, \
                 patch.object(searcher, "_http_get_bytes", return_value=b"# demo"):
                out = searcher._download_skill_folder("org", f"repo{n}", "main", "demo", tree)
            resolve.assert_called_once()
            sha = build_package_manifest(out, strict=False)["manifest_sha256"]
            prov = get_verified_provenance(self.root / "state", "quarantine", out.name, current_manifest_sha256=sha)
            self.assertEqual(prov["enumeration_complete"], n == 0)
            self.assertFalse(prov["commit_bound"])
            self.assertFalse(prov["inventory_complete"])
            self.assertEqual(evaluate_fetch_coverage(prov)["status"], "unknown")

    def test_untruncated_branch_is_reenumerated_and_staged_bytes_replaced(self):
        sha = "c" * 40
        tree = _RepoTree([{"path": "demo/SKILL.md"}])
        searcher = OnlineSkillSearcher(self.root / "quarantine")
        archive = self._make_zip({"demo/SKILL.md": b"# branch"})
        with patch.object(searcher._disk_cache, "get_bytes", return_value=archive), \
             patch.object(searcher, "_resolve_skill_subtree_inventory", return_value=(sha, tree)) as resolve, \
             patch.object(searcher, "_http_get_bytes", return_value=b"# pinned") as get:
            out = searcher._download_skill_folder("org", "repo", "main", "demo", tree)
        resolve.assert_called_once_with("org", "repo", "main", "demo")
        self.assertIn(sha, get.call_args.args[0])
        self.assertEqual((out / "SKILL.md").read_bytes(), b"# pinned")
        digest = build_package_manifest(out, strict=False)["manifest_sha256"]
        prov = get_verified_provenance(self.root / "state", "quarantine", out.name, current_manifest_sha256=digest)
        self.assertTrue(prov["inventory_complete"] and prov["commit_bound"])
        self.assertEqual(prov["commit_sha"], sha)

    def test_default_core_budget_and_branch_cache(self):
        sha = "a" * 40
        calls = []

        def github(url):
            calls.append(url.split("/repo/")[-1])
            if "/commits/" in url:
                return {"sha": sha}
            if "/git/trees/" not in url:
                return {"default_branch": "main"}
            path = "SKILL.md" if ":" in url.split("/trees/")[1] else "demo/SKILL.md"
            return {"tree": [{"path": path, "type": "blob"}], "truncated": False}

        searcher = OnlineSkillSearcher(self.root / "q", http_get_json=github)
        budget = searcher._active_budget = RequestBudget()
        branch, _ = searcher._get_repo_tree("org", "repo", "main")
        resolve = searcher._resolve_skill_subtree_inventory
        self.assertEqual(resolve("org", "repo", branch, "demo")[0], sha)
        self.assertEqual(calls, ["git/trees/main?recursive=1", "commits/main",
                                 f"git/trees/{sha}:demo?recursive=1"])
        self.assertEqual(budget.core_requests, 3)
        self.assertFalse(budget.core_exhausted)
        searcher._active_budget = RequestBudget()
        self.assertEqual(resolve("ORG", "repo", branch, "other")[0], sha)
        self.assertEqual(calls[3:], [f"git/trees/{sha}:other?recursive=1"])

        self.assertEqual(searcher._active_budget.core_requests, 1)
        sha = "b" * 40
        searcher._active_budget = RequestBudget()
        with patch("skillguard.online_discovery.time.time", return_value=searcher._tree_cache["org/repo@main"][0] + 2 * 86400):
            branch, _ = searcher._get_repo_tree("org", "repo", "main")
            self.assertEqual(resolve("org", "repo", branch, "demo")[0], sha)
        self.assertEqual(calls[4:], ["git/trees/main?recursive=1", "commits/main",
                                     f"git/trees/{sha}:demo?recursive=1"])
        self.assertEqual(searcher._active_budget.core_requests, 3)

        # An unknown default branch needs one more Core request. Never trust the branch tree.
        cold = OnlineSkillSearcher(self.root / "cold", http_get_json=github)
        cold._active_budget = RequestBudget()
        branch, _ = cold._get_repo_tree("org", "repo")
        self.assertIsNone(cold._resolve_skill_subtree_inventory("org", "repo", branch, "demo"))
        self.assertTrue(cold._active_budget.core_exhausted)

    def test_local_snapshot_and_projection_deadlines(self):
        searcher = OnlineSkillSearcher(self.root / "q", signed_index_dir=self.root,
                                       signed_index_public_key_file=self.root / "key")
        searcher._active_budget = RequestBudget(max_wall_seconds=0)
        with patch.object(shard_syncer, "_verify") as verify:
            self.assertEqual(searcher._local_signed_snapshot().status, "invalid_or_unavailable")
            verify.assert_not_called()

        with patch("time.monotonic", return_value=10), patch("subprocess.run") as run:
            run.return_value.returncode = 0
            self.assertTrue(shard_syncer._verify(b"x", b"s", "ssh-ed25519 key", deadline=10.5))
            self.assertEqual(run.call_args.kwargs["timeout"], 0.5)
            self.assertTrue(shard_syncer._verify(b"x", b"s", "ssh-ed25519 key"))
            self.assertEqual(run.call_args.kwargs["timeout"], 5)

        doc = {"shards": {"a.json.gz": {}, "b.json.gz": {}}}
        with patch("time.monotonic", side_effect=[1, 1, 2]), patch.object(
                shard_syncer, "_entries", return_value=[]) as parse, patch.object(
                shard_syncer, "_read_regular", return_value=b"data") as read:
            snapshot = shard_syncer._project_verified_snapshot(doc, frozenset(), read, deadline=2)
            self.assertEqual(snapshot.status, "invalid_or_unavailable")
            self.assertFalse(snapshot.rows)
            read.assert_called_once_with("a.json.gz", {})
            parse.assert_called_once()

    def test_archive_failure_and_revision_mismatch_fall_back(self):
        sha = "b" * 40
        files = {"demo/SKILL.md": b"# demo", "demo/helper.py": b"pass"}
        archive = self._make_zip(files, sha)
        extract = OnlineSkillSearcher._extract_skill_from_archive_bytes
        for error in (zipfile.BadZipFile("CRC"), lzma.LZMAError(), NotImplementedError()):
            for effects in ([error], [b"# demo", error]):
                with patch.object(zipfile.ZipFile, "read", side_effect=effects):
                    result = extract(archive, "demo", self.root, expected_sha=sha, return_inventory=True)
                    self.assertEqual(result.reason, "archive_read_failed")
        for data in (b"broken", self._make_zip(files)):
            result = extract(data, "demo", self.root, expected_sha=sha, return_inventory=True)
            self.assertFalse(result.enumeration_complete)
            self.assertFalse(result.commit_bound)
        searcher = OnlineSkillSearcher(self.root / "quarantine")
        tree = _RepoTree([{"path": "demo/SKILL.md"}], truncated=True)
        with patch.object(searcher._disk_cache, "get_bytes", return_value=archive), \
             patch.object(zipfile.ZipFile, "read", side_effect=[b"# demo", lzma.LZMAError()]), \
             patch.object(searcher, "_download_skill_from_git_sparse", return_value=0), \
             patch.object(searcher, "_resolve_skill_subtree_inventory", return_value=(sha, list(tree))) as resolve, \
             patch.object(searcher, "_http_get_bytes", return_value=b"# authoritative"):
            out = searcher._download_skill_folder("org", "repo", sha, "demo", tree)
        resolve.assert_called_once()
        self.assertEqual((out / "SKILL.md").read_bytes(), b"# authoritative")

    def test_sparse_commands_and_head_binding(self):
        sha = "a" * 40
        commands = ["init", "remote add", "sparse-checkout init", "sparse-checkout set",
                    "fetch", "checkout", "rev-parse", "sparse-checkout add", "ls-tree"]
        for n, failure in enumerate([*commands, "mismatch", None]):
            calls = []

            def run(cmd, **kwargs):
                pos = cmd.index("-C")
                args = cmd[pos + 2:]
                step = " ".join(args[:2]) if args[0] in ("remote", "sparse-checkout") else args[0]
                calls.append(step)
                output = b""
                if step == "rev-parse":
                    output = ("b" * 40 if failure == "mismatch" else sha).encode()
                if step == "ls-tree":
                    root = Path(cmd[pos + 1]) / "demo"
                    root.mkdir()
                    (root / "SKILL.md").write_bytes(b"demo")
                    oid = hashlib.sha1(b"blob 4\0demo", usedforsecurity=False).hexdigest()
                    output = b"".join(f"100644 blob {oid}\t{name}\0".encode()
                                      for name in ("SKILL.md", "sub/deep/SKILL.md", "sub/deep/a.py"))
                return subprocess.CompletedProcess(cmd, int(step == failure), stdout=output)

            searcher = OnlineSkillSearcher(self.root / "quarantine")
            with self.subTest(failure=failure), patch("shutil.which", return_value="git"), \
                 patch("subprocess.run", side_effect=run):
                res = searcher._download_skill_from_git_sparse(
                    "org", f"repo{n}", sha, "demo", self.root / "dest", return_inventory=True)
                self.assertEqual(res.enumeration_complete, failure is None)
                self.assertEqual(res.commit_bound, failure is None)
                last = "rev-parse" if failure == "mismatch" else failure or "ls-tree"
                self.assertEqual(calls, commands[:commands.index(last) + 1])
                if not failure:
                    self.assertEqual(res.remote_files, ("SKILL.md",))
                    self.assertEqual(res.commit_sha, sha)

    def test_codeload_complete_inventory_skips_git_trees_api(self):
        searcher = OnlineSkillSearcher(self.root / "quarantine")
        tree = _RepoTree([{"type": "blob", "path": "skills/demo/SKILL.md"}], truncated=True)

        archive = self._make_zip({
            "skills/demo/SKILL.md": b"# Demo",
            "skills/demo/helper.py": b"pass",
            "skills/demo/sub/deep/SKILL.md": b"# child",
            "skills/demo/sub/deep/helper.py": b"pass",
        }, "a" * 40)
        with patch.object(searcher._disk_cache, "get_bytes", return_value=archive), \
             patch.object(searcher, "_resolve_skill_subtree_inventory", side_effect=AssertionError("git/trees must not be called")):
            out = searcher._download_skill_folder("demo-owner", "demo-repo", "a" * 40, "skills/demo", tree)
        self.assertIsNotNone(out)
        man_sha = build_package_manifest(out, strict=False)["manifest_sha256"]
        prov = get_verified_provenance(self.root / "state", "quarantine", out.name, current_manifest_sha256=man_sha)
        self.assertIsNotNone(prov)
        self.assertTrue(prov["inventory_complete"])
        self.assertFalse(prov["tree_truncated"])
        self.assertTrue(prov["repo_tree_truncated"])
        self.assertEqual(prov["remote_file_count"], 2)
        self.assertTrue(prov["commit_bound"])
        self.assertEqual(prov["commit_sha"], "a" * 40)
        self.assertEqual(prov["skipped_files"], [])
        self.assertEqual(evaluate_fetch_coverage(prov)["status"], "complete")

    def test_git_sparse_complete_inventory_fails_closed_when_required_file_skipped(self):
        searcher = OnlineSkillSearcher(self.root / "quarantine")
        tree = _RepoTree([{"type": "blob", "path": "skills/demo/SKILL.md"}], truncated=True)

        def fake_sparse(owner, repo, branch, norm_prefix, dest_root, *, return_inventory=False):
            (dest_root / "SKILL.md").write_bytes(b"---\nname: demo\ndescription: demo\n---\n# Demo\nRun helper.py\n")
            return LocalInventoryResult(1, ("SKILL.md", "helper.py"), True, True, branch) if return_inventory else 1

        with patch.object(searcher, "_download_skill_from_codeload", return_value=(0, [])), \
             patch.object(searcher, "_download_skill_from_git_sparse", side_effect=fake_sparse), \
             patch.object(searcher, "_resolve_skill_subtree_inventory", side_effect=AssertionError("git/trees must not be called")):
            out = searcher._download_skill_folder("demo-owner", "demo-repo", "a" * 40, "skills/demo", tree)
        self.assertIsNotNone(out)
        man_sha = build_package_manifest(out, strict=False)["manifest_sha256"]
        prov = get_verified_provenance(self.root / "state", "quarantine", out.name, current_manifest_sha256=man_sha)
        self.assertIsNotNone(prov)
        self.assertTrue(prov["inventory_complete"])
        self.assertEqual(prov["skipped_required"], ["helper.py"])
        cov = evaluate_fetch_coverage(prov, doc_text=(out / "SKILL.md").read_text("utf-8"))
        self.assertEqual(cov["status"], "required_missing")


@unittest.skipUnless(
    shutil.which("ssh-keygen"),
    "local OpenSSH verifier required",
)
class RuntimeShardedSyncerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.key = self.root / "sign_key"
        self.pub = self.key.with_suffix(".pub")
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
            check=True, capture_output=True,
        )
        self.pub_text = self.pub.read_text(encoding="ascii").strip()

    def _build_signed_assets(self) -> dict[str, bytes]:
        from scripts import build_sharded_index as builder

        out = self.root / "release"

        def fixture_clone(hub, target):
            target.mkdir()
            skill = target / "skills" / "sharddemo"
            skill.mkdir(parents=True)
            (skill / "SKILL.md").write_bytes(
                b"---\nname: sharddemo\ndescription: sharddemo verification helper\n---\n# sharddemo\n"
            )
            return "a" * 40

        def fixture_tree(root, sha):
            name = "skills/sharddemo/SKILL.md"
            data = (root / name).read_bytes()
            oid = hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()
            return ((name, "100644", "blob", oid),)

        base_url = "https://metadata.example.invalid/release"
        argv = [
            "build_sharded_index.py", "--output-dir", str(out),
            "--base-url", base_url, "--hub", "fixture-owner/fixture-hub",
            "--sign-key", str(self.key),
        ]
        with patch.object(builder, "clone", side_effect=fixture_clone), \
             patch.object(builder, "git_tree_inventory", side_effect=fixture_tree), patch("sys.argv", argv):
            builder.main()
        assets = {f"{base_url}/{p.name}": p.read_bytes() for p in out.iterdir() if p.is_file()}
        self.key.unlink()
        return assets

    def test_key_file_only_shared_cache_and_restart(self):
        assets = self._build_signed_assets()
        calls = []

        def get(url, headers, timeout):
            calls.append(url)
            return 200, assets[url], {}

        def new(**kwargs):
            return OnlineSkillSearcher(
                self.root / "shared" / "quarantine", shard_http_get=get,
                shard_manifest_url="https://metadata.example.invalid/release/manifest.json",
                signed_index_public_key_file=self.pub, **kwargs)

        first, second = new(), new()
        first._sync_remote_sharded_index()
        expected = first._local_signed_snapshot()
        self.assertEqual(expected.status, "verified_metadata_only")
        count = len(calls)
        self.assertGreater(count, 2)
        for other in (second, new()):
            other._sync_remote_sharded_index()
            self.assertEqual(other._local_signed_snapshot(), expected)
        local = new(signed_index_dir=self.root / "missing")
        local._sync_remote_sharded_index()
        self.assertNotEqual(local._local_signed_snapshot().status, "verified_metadata_only")
        self.pub.write_bytes(b"\xff")
        self.assertIsNone(new()._shard_syncer)
        self.assertEqual(len(calls), count)

    def test_shared_budget_stops_remote_refresh(self):
        assets = self._build_signed_assets()
        clock = [10.0]
        timeouts = []

        def get(url, headers, timeout):
            timeouts.append(timeout)
            clock[0] += 1
            return 200, assets[url], {}

        searcher = OnlineSkillSearcher(
            self.root / "quarantine", shard_http_get=get, shard_public_key=self.pub_text,
            shard_manifest_url="https://metadata.example.invalid/release/manifest.json")
        with patch("time.monotonic", side_effect=lambda: clock[0]):
            for seconds in (0, 2.5):
                searcher._active_budget = RequestBudget(max_wall_seconds=seconds)
                searcher._sync_remote_sharded_index()
                self.assertTrue(searcher._active_budget.wall_exhausted)
                self.assertEqual(timeouts, [] if seconds == 0 else [2.5, 1.5, 0.5])
                self.assertEqual(searcher._local_signed_snapshot().status, "disabled")
                self.assertFalse(searcher._shard_syncer.state.exists())

    def test_online_sync_merges_verified_shards_and_tampered_sig_fails_closed(self):
        assets = self._build_signed_assets()

        def good_get(url, headers, timeout):
            if url in assets:
                return 200, assets[url], {}
            return 404, b"", {}

        searcher = OnlineSkillSearcher(
            self.root / "home1" / "quarantine",
            hubs=(),
            shard_manifest_url="https://metadata.example.invalid/release/manifest.json",
            shard_public_key=self.pub_text,
            shard_http_get=good_get,
            http_get_json=lambda _u: {"items": []},
        )
        searcher._sync_remote_sharded_index()
        snap = searcher._local_signed_snapshot()
        self.assertEqual(snap.status, "verified_metadata_only")
        self.assertEqual([r["name"] for r in snap.rows], ["sharddemo"])
        found = searcher.search_offline_snapshot("sharddemo")
        self.assertEqual(found["signed_index_status"], "verified_metadata_only")
        self.assertTrue(any(c["name"] == "sharddemo" for c in found["candidates"]))

        def bad_get(url, headers, timeout):
            if url.endswith("manifest.json.sig"):
                return 200, b"-----BEGIN SSH SIGNATURE-----\ntampered\n-----END SSH SIGNATURE-----\n", {}
            return good_get(url, headers, timeout)

        searcher2 = OnlineSkillSearcher(
            self.root / "home2" / "quarantine",
            hubs=(),
            shard_manifest_url="https://metadata.example.invalid/release/manifest.json",
            shard_public_key=self.pub_text,
            shard_http_get=bad_get,
            http_get_json=lambda _u: {"items": []},
        )
        searcher2._sync_remote_sharded_index()
        self.assertEqual(searcher2._local_signed_snapshot().status, "disabled")


if __name__ == "__main__":
    unittest.main()
