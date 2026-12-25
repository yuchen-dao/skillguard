"""Offline integration gates against the shipped snapshot and simulated GitHub."""
from dataclasses import replace
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import unquote_plus

from skillguard.fts_store import LocalFTSStore
from skillguard.library_manager import SkillLibraryManager
from skillguard.online_discovery import OnlineSkillSearcher, _prefer_focused_a
from skillguard.paths import resolve_asset_path
from skillguard.query_planner import build_query_plan
from skillguard.shard_syncer import ShardedIndexSyncer

SHA = "a" * 40
SCAN = "scanpy single-cell RNA analysis"
PLAY = "Playwright end-to-end browser testing automation"
EXPO = "build CI/CD pipelines in YAML for Expo apps using EAS Workflows"
SUPA = "Supabase Postgres RLS policies and Edge Functions"


def document(name, topic):
    return f"""---
name: {name}
description: Use this guide for {topic}. Validate inputs and compare expected results.
---
# {topic}
## Prerequisites
Check the project configuration and save a copy of the input before making changes.
## Workflow
1. Select a small representative fixture and record the expected output.
2. Run the {name} workflow with the project settings and capture diagnostics.
3. Compare the observed output with the baseline and report differences.
## Example
For {topic}, use a sample project with two known cases.
Verify that the valid case succeeds and the invalid case returns a clear error.
~~~python
import json
from pathlib import Path

expected = json.loads(Path("baseline.json").read_text())
actual = json.loads(Path("results.json").read_text())
assert actual == expected, "Unexpected output"
~~~
## Troubleshooting
If validation fails, check the input format and retry with the original fixture.
""".encode()


class WorkBuddyTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for _p in (
            patch.dict(os.environ, SKILLGUARD_EXTRA_DIRS=""),
            patch("skillguard.retriever.get_bge_encoder", return_value=None),
        ):
            _p.start()
            self.addCleanup(_p.stop)
        self.calls = []
        self.queries = []
        self.index = resolve_asset_path("data/public_skill_index.json.gz")
        self.assertTrue(self.index.is_file())

    def manager(self, name="", topic="", *, missing="", broken=False, grade_d=False,
                extra_dirs=(), drift=False):
        repo, prefix = {
            "scanpy": ("K-Dense-AI/claude-scientific-skills", "skills/scanpy"),
            "eas-workflows": ("expo/skills", "plugins/expo/skills/eas-workflows"),
        }.get(name, ("fixture/" + name + "-skills", "skills/" + name))
        self.expected_source = (f"https://github.com/{repo}", prefix)
        live = name not in ("scanpy", "eas-workflows", "")
        files = ["SKILL.md"] + ([missing] if missing else [])

        def github(url):
            self.calls.append(url)
            if "/search/repositories" in url:
                self.queries.append(unquote_plus(url).lower())
                if drift:
                    return {"items": [dict(full_name=n + "/" + n, description="tools: css, expo, html")
                                      for n in ("apple-design", "web-clone")]}
                return {"items": [dict(full_name=repo, description=topic, default_branch="main")]
                        if live else []}
            if "/git/trees/" not in url:
                return {"default_branch": "main", "sha": SHA}
            if drift:
                leaf = url.split("/git/")[0].split("/")[-1]
                return {"tree": [dict(type="blob", path=leaf + "/SKILL.md")], "truncated": False}
            if not name or f"/{repo}/" not in url:
                return {"tree": [], "truncated": False}
            tree_spec = url.split("/git/trees/")[1].split("?")[0]
            scoped = ":" in tree_spec
            if scoped and broken:
                return {}
            paths = files if scoped else [prefix + "/" + f for f in files]
            return dict(tree=[dict(type="blob", path=p) for p in paths],
                        truncated=not scoped and (broken or name == "scanpy"))

        def raw(url):
            self.calls.append(url)
            if drift:
                return document(url.split("/")[-2], "design tools") + b"\n- css, expo, html\n"
            if f"/{repo}/" not in url:
                raise FileNotFoundError(url)
            if url.endswith(prefix + "/SKILL.md"):
                return document(name, topic) + (b"Run `scripts/missing.py`.\n" if grade_d else b"")
            if f"/{prefix}/" in url and not (missing and url.endswith("/" + missing)):
                if url.endswith(".json"):
                    return b"{}\n"
                if url.endswith(".yaml") or url.endswith(".yml"):
                    return b"name: fixture\n"
                return b"# benign fixture\n"
            raise FileNotFoundError(url)

        searcher = OnlineSkillSearcher(self.root / "quarantine", index_path=self.index,
                                       hubs=() if live or drift else (repo,) if name else (),
                                       http_get_json=github, http_get_bytes=raw)
        if name == "playwright" and self.index is not None:
            # The bundled webapp-testing candidate consumes one Core call before live discovery.
            searcher.budget.max_core_requests = 4
        return SkillLibraryManager(self.root, searcher=searcher, extra_dirs=extra_dirs)

    def positive(self, name, topic, task=None, **options):
        result = self.manager(name, topic, **options).resolve_for_task(task or topic)
        self.assertEqual(result["status"], "resolved_online_vetted",
                         (self.calls[-4:], result.get("errors"), result.get("skipped_low_tier_fluff")))
        selected = result["selected"]
        self.assertIsNotNone(selected)
        origin, marker, tail = selected["source_url"].partition("/tree/")
        revision, slash, prefix = tail.partition("/")
        self.assertTrue(marker and revision and slash, selected["source_url"])
        self.assertEqual((origin, prefix), self.expected_source)
        self.assertIn(selected["quality_tier"], {"A", "B"})
        self.assertEqual(result["skipped_low_tier_fluff"], [])
        self.assertIs(selected["brief"]["allowed"], True)

    def abstain(self, task, *args, **options):
        result = self.manager(*args, **options).resolve_for_task(task)
        self.assertEqual(result["status"], "abstained_no_vetted_match")
        self.assertIsNone(result["selected"])
        return result

    def test_scanpy(self):
        self.positive("scanpy", SCAN)
        self.assertTrue(any(":skills/scanpy" in unquote_plus(u) for u in self.calls))
        self.assertTrue(any(re.search(r"/[0-9a-f]{40}/skills/scanpy/SKILL\.md$", u) for u in self.calls))

    def test_scanpy_truncated_repo(self):
        manager = self.manager("scanpy", SCAN)
        row, = manager.searcher.fetch_github_repo_skills("K-Dense-AI/claude-scientific-skills")
        self.assertIn(row["assessment"]["quality_tier"], {"A", "B"})
        self.assertTrue(row["inventory_complete"])
        self.assertFalse(row["tree_truncated"])
        self.assertTrue(row["repo_tree_truncated"])
        self.assertIn(f"/tree/{SHA}/", row["source_url"])
        self.assertTrue(any("/git/trees/main?" in u for u in self.calls))
        self.assertTrue(any(":skills/scanpy" in unquote_plus(u) for u in self.calls))
        self.assertTrue(any(f"/{SHA}/skills/scanpy/SKILL.md" in u for u in self.calls))

    def test_scanpy_zh(self):
        self.positive("scanpy", SCAN, "使用 scanpy 进行单细胞 RNA 聚类分析")

    def test_playwright(self):
        self.positive("playwright", PLAY)

    def test_live_playwright_default_budget(self):
        self.index = None
        with patch.object(OnlineSkillSearcher, "_load_public_index", return_value=None):
            self.positive("playwright", PLAY)
        core = [u for u in self.calls if "api.github.com/repos/" in u]
        self.assertEqual(len(core), 3, core)
        self.assertIn("/commits/main", core[1])
        self.assertIn(f"/git/trees/{SHA}:skills/playwright", unquote_plus(core[2]))

    def test_playwright_zh(self):
        self.positive("playwright", PLAY, "使用 Playwright 进行浏览器自动化测试")
        self.assertTrue(self.queries)
        self.assertIn("q=playwright skills size:<=60000", self.queries[0])
        self.assertNotIn("sort=stars", self.queries[0])
        self.assertNotIn("beta", " ".join(self.queries))

    def test_prefer_focused_a(self):
        # Unit-test ranking only; mock the upstream fetch decision explicitly.
        # Actual integrity is tested by the separate provenance/coverage gates.
        plan = build_query_plan("playwright browser automation")
        def row(skill, tier, purpose):
            return dict(path=skill, logical_name=skill, quality_tier=tier,
                        assessment=dict(name=skill, quality_tier=tier,
                                        declared_tags={"purpose": purpose}))

        leader = row("playwright-quickstart", "B", "browser automation")
        small = row("playwright-browser", "A", "browser")
        focused = row("playwright-workflows", "A", "browser automation")
        other = row("browser-only", "A", "browser automation")
        inadmissible = {**focused}
        reviewed = {**focused, "assessment": {**focused["assessment"], "review_reasons": ["manual"]}}
        with patch("skillguard.online_discovery.fetch_admissible",
                   side_effect=lambda candidate, folder=None: candidate is not inadmissible):
            for runner in (small, other, inadmissible, reviewed):
                rows = [leader, runner]
                _prefer_focused_a(rows, plan)
                self.assertIs(rows[0], leader)
            rows = [leader, small, focused]
            _prefer_focused_a(rows, plan)
            self.assertEqual([r["path"] for r in rows],
                             ["playwright-workflows", "playwright-quickstart", "playwright-browser"])

    def test_expo(self):
        self.positive("eas-workflows", EXPO)

    def test_expo_zh(self):
        self.positive("eas-workflows", EXPO, "使用 Expo EAS Workflows 配置移动应用自动化构建流水线")

    def test_supabase(self):
        self.positive("supabase", SUPA)
        self.assertTrue(self.queries)

    def test_bread(self):
        self.abstain("bake sourdough bread at home with wild yeast starter fermentation")

    def test_market(self):
        self.abstain("周末去菜市场买菜做红烧肉的详细步骤")

    def test_extra_dirs(self):
        extra = self.root / "extra"
        folder = extra / "playwright"
        folder.mkdir(parents=True)
        (folder / "SKILL.md").write_bytes(document("playwright", PLAY))
        manager = self.manager(extra_dirs=[extra])
        self.assertEqual(manager.get_status()["total_local_skills"], 1)
        result = manager.resolve_for_task(PLAY, enable_online_search=False)
        self.assertEqual(result["status"], "resolved_local")
        self.assertEqual(self.calls, [])

    def test_root_bound_candidates_and_legacy_paths(self):
        from skillguard.engine import ProgressiveEvaluationPipeline

        roots = []
        for label in ("first", "second"):
            folder = self.root / label
            folder.mkdir()
            (folder / "SKILL.md").write_bytes(document("playwright-" + label, PLAY))
            roots.append(folder)

        query = ProgressiveEvaluationPipeline.query_tasks

        def with_root(label):
            def local_query(pipeline, *args, **kwargs):
                raw = query(pipeline, *args, **kwargs)
                self.assertTrue(raw["shortlist"])
                found = dict(raw["shortlist"][0], root_id=label)
                return {**raw, "shortlist": [found]}
            return local_query

        for count, root_label, expected in (
            (2, "extra:1", "extra:1"), (2, None, None), (2, "extra:7", None),
            (1, None, "extra:0"),
        ):
            with self.subTest(count=count, label=root_label):
                manager = self.manager(extra_dirs=roots[:count])
                with patch.object(ProgressiveEvaluationPipeline, "query_tasks", with_root(root_label)):
                    result = manager.resolve_for_task(PLAY, enable_online_search=False)
                chosen = result["selected"]
                if expected is None:
                    self.assertIsNone(chosen)
                    self.assertEqual(result["local_rejected_reasons"]["catalog_identity_mismatch"], 1)
                else:
                    self.assertEqual((chosen["root_id"], chosen["rel_path"]), (expected, "."))
                    self.assertEqual(Path(chosen["abs_path"]).resolve(), roots[1 if expected == "extra:1" else 0].resolve())
        self.assertEqual(self.calls, [])

    def test_extra_dirs_environment_mcp(self):
        from skillguard.mcp_server import SkillGuardMCPServer

        for layout in ("collection", "package"):
            with self.subTest(layout=layout):
                root = self.root / layout
                folder = root / "playwright"
                folder.mkdir(parents=True)
                (folder / "SKILL.md").write_bytes(document("playwright", PLAY))
                mount = root if layout == "collection" else folder
                with patch.dict(os.environ, SKILLGUARD_EXTRA_DIRS=f" {mount} "):
                    server = SkillGuardMCPServer(self.manager())

                def call(tool, **arguments):
                    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": tool, "arguments": arguments}}
                    reply = server.handle_message(msg)["result"]
                    self.assertFalse(reply["isError"], reply["content"])
                    return json.loads(reply["content"][0]["text"])

                status = call("library_status")
                self.assertEqual(status["total_local_skills"], 1)
                self.assertEqual(status["extra_dirs"], [str(mount.resolve())])
                identities = []
                for task in (PLAY, "end-to-end browser testing"):
                    result = call("resolve_skill_for_task", task=task, enable_online_search=False)
                    self.assertEqual(result["status"], "resolved_local",
                                     result.get("local_rejected_reasons"))
                    chosen = result["selected"]
                    self.assertEqual(chosen["root_id"], "extra:0")
                    self.assertEqual(chosen["logical_name"], "playwright")
                    self.assertIs(chosen["brief"]["allowed"], True)
                    identities.append((chosen["root_id"], chosen["rel_path"]))
                self.assertEqual(identities[0], identities[1])
                unrelated = call("resolve_skill_for_task", task="terraform provision infrastructure",
                                 enable_online_search=False)
                self.assertIsNone(unrelated["selected"])
                self.assertEqual(self.calls, [])

    def test_snapshot(self):
        manager = self.manager()
        with patch.object(manager.searcher, "search_fts_index", wraps=manager.searcher.search_fts_index) as fts:
            result = manager.resolve_for_task(SCAN, enable_online_search=False)
        self.assertEqual(fts.call_count, 1)
        self.assertEqual(result["status"], "offline_snapshot_hit")
        self.assertIsNone(result["selected"])
        self.assertEqual(result["alternatives"], [])
        self.assertIs(result["online_searched"], False)
        self.assertIs(result["offline_snapshot_hit"], True)
        self.assertEqual(result["discovery_status"], "offline_snapshot_hit")
        first = result["offline_snapshot_candidates"][0]
        self.assertEqual(first["name"], "scanpy")
        self.assertIs(first["requires_fetch"], True)
        self.assertEqual(self.calls, [])

    def test_snapshot_fts_fallback(self):
        manager = self.manager()
        with patch.object(manager.searcher, "search_fts_index", side_effect=OSError("fixture fallback")):
            result = manager.resolve_for_task(SCAN, enable_online_search=False)
        self.assertEqual(result["status"], "offline_snapshot_hit")
        self.assertEqual(result["offline_snapshot_candidates"][0]["name"], "scanpy")
        self.assertIsNone(result["selected"])
        self.assertEqual(self.calls, [])

    def test_live_drift(self):
        for repo_name in ("apple-design", "web-clone"):
            for query in ("expo", "expo or scanpy"):
                with self.subTest(repo=repo_name, query=query):
                    calls = []
                    queries = []

                    def github(url, _r=repo_name, _c=calls, _q=queries):
                        _c.append(url)
                        if "/search/repositories" in url:
                            _q.append(unquote_plus(url).lower())
                            return {"items": [{"full_name": f"{_r}/{_r}", "description": "tools: css, expo, html", "default_branch": "main"}]}
                        if "/git/trees/" not in url:
                            return {"default_branch": "main", "sha": SHA}
                        return {"tree": [{"type": "blob", "path": f"{_r}/SKILL.md"}], "commit_sha": SHA, "truncated": False}

                    def raw(url, _r=repo_name, _c=calls):
                        _c.append(url)
                        return document(_r, "design tools") + b"\n- css, expo, html\n"

                    searcher = OnlineSkillSearcher(self.root / f"q_{repo_name}_{len(query)}", index_path=None,
                                                   hubs=(), http_get_json=github, http_get_bytes=raw)
                    mgr = SkillLibraryManager(self.root, searcher=searcher)
                    result = mgr.resolve_for_task(query)
                    self.assertIsNone(result["selected"])
                    self.assertTrue(any(u.endswith(f"/{repo_name}/SKILL.md") for u in calls), calls)
                    self.assertTrue(any("expo" in q for q in queries), queries)

    def test_truncated_non_hub(self):
        result = self.abstain(PLAY, "playwright", PLAY, broken=True)
        self.assertTrue(result["skipped_incomplete_fetch"])
        self.assertEqual(result["skipped_low_tier_fluff"], [])

    def test_missing_script(self):
        result = self.abstain(PLAY, "playwright", PLAY, missing="scripts/run.py")
        self.assertTrue(result["skipped_incomplete_fetch"])

    def test_optional_license(self):
        self.positive("playwright", PLAY, missing="LICENSE")
        self.assertTrue(any(u.endswith("/LICENSE") for u in self.calls))

    def test_grade_d(self):
        result = self.abstain(PLAY, "playwright", PLAY, grade_d=True)
        self.assertEqual(result["quarantined_blocked"][0]["quality_tier"], "D")


class ShardGateTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.url = "https://fixture.test/manifest.json"

    def syncer(self, row):
        data = gzip.compress(json.dumps([row]).encode())
        item = dict(count=1, bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                    url="https://fixture.test/core.json.gz")
        manifest = json.dumps(dict(schema_version=2, shards={"core": item})).encode()

        def get(url, headers, timeout):
            if url == self.url:
                if headers.get("If-None-Match"):
                    return 304, b"", {}
                return 200, manifest, {"ETag": '"one"'}
            return 200, data if url == item["url"] else b"sig", {}

        return ShardedIndexSyncer(self.root, self.url, http_get=get,
                                  verify_signature_fn=lambda data, sig, key: sig == b"sig")

    def test_schema(self):
        valid = dict(owner="demo", repo="skills", name="demo", source_tier="community",
                     commit_sha=SHA, skill_md_sha256="b" * 64)
        bad = [{"skill_md_sha256": "b" * 64}, dict(valid, owner=" "), dict(valid, repo=1),
               dict(valid, name=""), dict(valid, source_tier="other"), dict(valid, commit_sha="main")]
        for key in ("files", "headings", "tech_entities", "zh_aliases", "domain_tags"):
            bad.extend([dict(valid, **{key: "wrong"}), dict(valid, **{key: [42]})])
        for row in bad:
            with self.subTest(row=row):
                sync = self.syncer(row)
                self.assertEqual(sync.sync_if_stale().degraded_reason, "invalid_index")
                self.assertEqual(sync.load_records(), [])

    def test_304(self):
        sync = self.syncer(dict(skill_id="demo", source_tier="engineering",
                                commit_sha=SHA, skill_md_sha256="b" * 64))
        self.assertEqual(sync.sync_if_stale().sig_mode, "ed25519_verified")
        self.assertEqual(len(sync.load_records()), 1)
        path, = self.root.glob("*.json.gz")
        path.write_bytes(bytes(path.stat().st_size))
        for missing in (False, True):
            if missing:
                path.unlink()
            result = sync.sync_if_stale(ttl_seconds=0)
            self.assertEqual(result.sig_mode, "offline_cached")
            self.assertEqual(result.degraded_reason, "cached_shard_missing_or_corrupt")

    def test_builder_and_revocation(self):
        src = self.root / "src"
        src.mkdir()
        (src / "SKILL.md").write_bytes(
            b"---\nname: catalog\ndescription: '| excel | react | terraform | k8s | tokio |'\n---\n")
        out = self.root / "out"
        script = Path(__file__).resolve().parents[1] / "scripts/build_sharded_index.py"
        subprocess.run([sys.executable, "-B", str(script), "--from-local-dir", str(src),
                        "--output-dir", str(out), "--base-url", "https://fixture.test"], check=True)

        def get(url, headers, timeout):
            return 200, (out / url.split("/")[-1]).read_bytes(), {}

        sync = ShardedIndexSyncer(self.root / "cache", self.url, "https://mirror.test/manifest.json",
                                  http_get=get)
        self.assertEqual(sync.sync_if_stale().sig_mode, "hash_dual_source")
        row, = sync.load_records()
        for force in (False, True):
            with LocalFTSStore(force_python_fallback=force) as store:
                self.assertEqual(store.backend, "python_fallback" if force else "fts5")
                store.rebuild_from_shards([row])
                self.assertTrue(store.search(build_query_plan("excel")))
                self.assertEqual(store.search(build_query_plan("excel tokio")), [])
                self.assertEqual(store.remove_by_hashes({row.skill_md_sha256.upper()}), 1)
                store.rebuild_from_shards([replace(row, skill_md_sha256=row.skill_md_sha256.upper())])
                self.assertEqual(store.remove_by_hashes({row.skill_md_sha256}), 1)
                self.assertEqual(store.count(), 0)
