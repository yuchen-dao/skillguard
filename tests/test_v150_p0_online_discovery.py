import gzip
import hashlib
from urllib.error import HTTPError
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from skillguard import engine, static_scanner
from skillguard.context_trimmer import build_token_efficient_brief
from skillguard.http_client import DiskHTTPCache, RequestBudget
from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer, project_prompt_safe_result
from skillguard.discovery_index import DiscoveryIndex
from skillguard.online_discovery import OnlineSkillSearcher, evaluate_fetch_coverage, fetch_admissible
from skillguard.query_planner import build_query_plan
from skillguard.retriever import select_candidates


BOUND = dict(inventory_complete=True, enumeration_complete=True, commit_bound=True, commit_sha="b" * 40)


def entry(name):
    return dict(owner="fixture", repo="skills", prefix=name, name=name, description="",
                headings=[], files=["SKILL.md"], skill_md_sha256="a" * 64, commit_sha="b" * 40)


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.searcher = OnlineSkillSearcher(self.root / "q", hubs=(), http_get_json=lambda _: {})
        self.path = self.root / "state" / "discovered_index.json.gz"

    def test_truncated_and_pinned_coverage(self):
        tree = [{"type": "blob", "path": "demo/" + name} for name in
                ("SKILL.md", "scripts/run.py", "references/help.md", "references/extra.md")]
        urls = []

        def raw(url):
            urls.append(url)
            if url.endswith("SKILL.md"):
                return b"# Demo\nSee [help](references/help.md)"
            raise FileNotFoundError()

        s = OnlineSkillSearcher(self.root / "q", hubs=(), http_get_bytes=raw,
                                http_get_json=lambda _: {"tree": tree, "truncated": True})
        self.assertEqual(s._get_repo_tree("o", "r", "main"), ("main", tree))
        self.assertIn("o/r@main", s._truncated_trees)
        with patch("skillguard.online_discovery.atomic_replace_directory_with_provenance") as swap:
            s._download_skill_folder("o", "r", "main", "demo", tree, commit_sha="a" * 40)
        self.assertTrue(urls and all("/" + "a" * 40 + "/" in url for url in urls))
        prov = swap.call_args.kwargs["provenance_entry"]
        self.assertEqual((prov["remote_file_count"], prov["downloaded_file_count"]), (4, 1))
        self.assertTrue(prov["partial_fetch"])
        self.assertTrue(prov["tree_truncated"])
        self.assertFalse(prov["inventory_complete"])
        self.assertCountEqual(prov["skipped_required"], ["scripts/run.py", "references/help.md", "references/extra.md"])

    def test_legacy_fetch_flags_need_evidence(self):
        flags = dict(partial_fetch=False, skipped_files=[])
        self.assertEqual(evaluate_fetch_coverage(flags),
                         dict(status="unknown", reasons=["missing_or_unbound_inventory_evidence"]))
        flags.update(remote_file_count=1, downloaded_file_count=1)
        self.assertEqual(evaluate_fetch_coverage(flags)["status"], "unknown")
        self.assertEqual(evaluate_fetch_coverage(dict(skipped_files=["LICENSE"]))["status"], "unknown")
        flags.update(inventory_complete=True)
        for invalid in (flags, dict(BOUND, enumeration_complete=False), dict(BOUND, commit_bound=1),
                        dict(BOUND, commit_bound=False), dict(BOUND, commit_sha="g" * 40),
                        dict(BOUND, commit_sha="main"), dict(BOUND, commit_sha=None)):
            self.assertEqual(evaluate_fetch_coverage(invalid),
                             dict(status="unknown", reasons=["missing_or_unbound_inventory_evidence"]))
            self.assertFalse(fetch_admissible(invalid))
        flags.update(BOUND)
        self.assertEqual(evaluate_fetch_coverage(flags)["status"], "complete")

    def test_nested_inventory_keeps_parent_script(self):
        from skillguard.online_discovery import collect_skill_rel_files
        tree = [{"path": "demo/" + p} for p in
                ("SKILL.md", "scripts/main.py", "scripts/sub/SKILL.md", "scripts/sub/run.py")]
        self.assertCountEqual(collect_skill_rel_files("demo", tree, include_all=True),
                              ["SKILL.md", "scripts/main.py"])

    def test_local_import_fetch_gate_and_safe_read_failure(self):
        manager = SkillLibraryManager(self.root, searcher=self.searcher)
        folder = manager.quarantine_dir / "demo"
        folder.mkdir()
        doc = self.root / "local.md"
        doc.write_bytes(b"# Demo")
        report = dict(quality_tier="A", identity=dict(document_sha256="a" * 64))
        row = dict(path="demo", abs_path=str(folder), assessment=report)
        with patch("skillguard.library_manager.ProgressiveEvaluationPipeline.ingest_catalog",
                   return_value={"packages": [row]}):
            def reasons():
                return manager.import_collection(str(self.root))["rejected"][0]["reasons"]

            self.assertEqual(reasons(), ["incomplete_fetch"])
            row.update(abs_path=str(doc), source_url="https://github.com/o/r")
            self.assertEqual(reasons(), ["incomplete_fetch"])
            del row["source_url"]
            row["provenance"] = dict(source_kind="online_github", partial_fetch=False, skipped_files=[])
            self.assertEqual(reasons(), ["incomplete_fetch"])
            row["provenance"] = {"inventory_complete": True}
            self.assertEqual(reasons(), ["incomplete_fetch"])
            del row["provenance"]
            with patch.object(Path, "read_bytes", side_effect=OSError("private details")):
                self.assertEqual(reasons(), ["standalone_read_failed"])

    def test_projection_local_block_and_promotion(self):
        fields = dict(quality_tier="D", audit_status="blocked", review_reasons=["unsafe"])
        result = project_prompt_safe_result(dict(source_type="local", assessment=dict(fields, body="hidden")))
        self.assertEqual(result, fields)
        local = dict(quality_tier="D", review_reasons=["unsafe"])
        self.assertEqual(project_prompt_safe_result(dict(source_type="local", assessment=local)), fields)
        result = project_prompt_safe_result(dict(fields, promoted_to_library=None))
        self.assertIsNone(result["promoted_to_library"])

    def test_live_alias_anchors(self):
        for task, name in (("k8s pivot", "kubernetes"), ("excel quickly", "xlsx")):
            tree = [{"path": name + "/SKILL.md", "type": "blob"}]
            with (
                patch.object(self.searcher, "_load_public_index", return_value={"skills": []}),
                patch.object(self.searcher, "_http_get_json", return_value={"items": [{"full_name": "o/skills"}]}),
                patch.object(self.searcher, "_scan_repo_skills_zero_quota", return_value=("main", tree)),
                patch.object(self.searcher, "_download_skill_folder", return_value=None) as download,
            ):
                self.searcher.search_and_vet_online(task)
                self.assertTrue(download.called, task)

    def test_negative_cache_auth_scope(self):
        def empty_search(*args):
            self.searcher._active_budget.search_requests = 1
            return {"candidates_downloaded": 0, "shortlist": []}

        with (
            patch("skillguard.online_discovery._probe_github_token", return_value=None) as token,
            patch.object(self.searcher, "_search_online", side_effect=empty_search) as search,
            patch.object(self.searcher, "_load_public_index", return_value={"skills": []}),
        ):
            self.searcher.search_and_vet_online("quasar")
            self.searcher.search_and_vet_online("quasar")
            self.assertEqual(search.call_count, 1)
            token.return_value = "synthetic-secret"
            self.searcher.search_and_vet_online("quasar")
            self.assertEqual(search.call_count, 2)

    def test_coverage(self):
        for p in (None, {}, {"tree_truncated": True}, {"inventory_complete": False}, {"partial_fetch": True}):
            self.assertEqual(evaluate_fetch_coverage(p)["status"], "unknown")
        self.assertEqual(evaluate_fetch_coverage(BOUND)["status"], "complete")
        for name in ("LICENSE", "LICENSE.txt", "assets/example.txt", "img/icon.png", "CHANGELOG.md"):
            p = dict(BOUND, skipped_files=[name])
            self.assertEqual(evaluate_fetch_coverage(p)["status"], "optional_missing")
            self.assertEqual(evaluate_fetch_coverage(p, doc_text=f"[link]({name})")["status"], "required_missing")
        for name in ("Makefile", "docs/adv.md", "assets/package.json", "assets/foo.py", "assets/settings.yml"):
            self.assertEqual(evaluate_fetch_coverage(dict(BOUND, skipped_files=[name]))["status"], "required_missing")

    def test_library_section_blocks_legacy_online_inventory(self):
        manager = SkillLibraryManager(self.root, searcher=self.searcher)
        folder = manager.library_dir / "demo"
        folder.mkdir(parents=True)
        (folder / "SKILL.md").write_bytes(b"# Demo")
        for legacy in ({"source_kind": "online_github"}, {"inventory_complete": True}):
            with patch.object(manager, "resolve_verified_provenance_binding",
                              return_value=("library", "demo", None, legacy)):
                result = manager.read_skill_section("demo", "Demo", root_id="library", rel_path="demo")
                self.assertEqual(result["diagnostic_code"], "fetch_coverage_unconfirmed")

    def test_online_admission_gates(self):
        manager = SkillLibraryManager(self.root, searcher=self.searcher)
        folder = manager.quarantine_dir / "demo"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "SKILL.md").write_bytes(b"# Demo")
        report = dict(quality_tier="A", review_reasons=[], identity={"file_manifest_sha256": "a" * 64})
        for evidence in ({}, {"inventory_complete": True}, dict(BOUND, commit_bound=False), {"inventory_complete": False}, {"tree_truncated": True}, {"skipped_files": ["Makefile"]}):
            row = dict(path="demo", abs_path=str(folder), assessment=report, quality_tier="A", **evidence)
            with (
                patch.object(manager, "_scan_local_roots", return_value={"packages": []}),
                patch.object(self.searcher, "search_and_vet_online", return_value={"shortlist": [row]}),
                patch.object(self.searcher, "fetch_github_repo_skills", return_value=[row]),
                patch.object(manager, "resolve_verified_provenance_binding", return_value=(None, None, None, evidence)),
                patch("skillguard.library_manager.assess_skill", return_value=report),
            ):
                self.assertFalse(manager.resolve_for_task("demo")["selected"])
                self.assertEqual(manager.import_collection("https://github.com/o/r")["rejected_count"], 1)
                self.assertFalse(manager.record_outcome("demo", verdict="PASS")["promoted"])

    def test_partial_admission(self):
        manager = SkillLibraryManager(self.root, searcher=self.searcher)
        doc = self.root / "SKILL.md"
        doc.write_bytes(b"# Demo")
        candidate = dict(path="demo", abs_path=str(doc), source_url="https://example.org",
                         quality_tier="A", score=10, substance_score=90, partial_fetch=True, **BOUND,
                         assessment={"identity": {"document_sha256": hashlib.sha256(doc.read_bytes()).hexdigest()}})
        with (
            patch.object(manager, "_scan_local_roots", return_value={"packages": []}),
            patch.object(self.searcher, "search_and_vet_online", return_value={"shortlist": [candidate]}),
            patch("skillguard.library_manager.build_token_efficient_brief", return_value={"allowed": True}),
        ):
            for filename, required, allowed in (
                ("run.ps1", [], False), ("ref.md", ["ref.md"], False), ("extra.md", [], False), ("LICENSE", [], True)
            ):
                candidate.update(skipped_files=[filename], skipped_required=required)
                self.assertEqual(bool(manager.resolve_for_task("demo")["selected"]), allowed)

    def test_warning_sections_survive(self):
        doc = self.root / "SKILL.md"
        filler = "".join(f"## Deploy {i}\n" + "deploy example " * 80 + "\n" for i in range(20))
        doc.write_text(filler + "## Gotcha\nKEEP_ONE\n## 红线\nKEEP_TWO", encoding="utf-8")
        report = {"quality_tier": "A", "identity": {"document_sha256": hashlib.sha256(doc.read_bytes()).hexdigest()}}
        with patch("skillguard.context_trimmer.get_bge_encoder", return_value=None):
            brief = build_token_efficient_brief(doc, report, task="deploy", token_budget=550)
        self.assertTrue(brief["sliced"])
        for token in ("KEEP_ONE", "KEEP_TWO"):
            self.assertIn(token, brief["brief_markdown"])

    def test_budget_and_negative_cache(self):
        hits = []
        s = OnlineSkillSearcher(self.root / "q", hubs=(), budget=RequestBudget(max_search_requests=1),
                                http_get_json=lambda url: hits.append(url) or {"items": []})
        with patch.object(s, "_load_public_index", return_value={"skills": []}):
            first = s.search_and_vet_online("quasar")
            self.assertTrue(first["budget_exhausted"])
            self.assertEqual(first["source_origin"], "offline_snapshot")
            s.search_and_vet_online("quasar")
            self.assertEqual(len(hits), 2)
            self.assertFalse(s._negative_cache)
            s.budget = RequestBudget(max_wall_seconds=0)
            self.assertTrue(s.search_and_vet_online("nebula")["budget_exhausted"])
            self.assertEqual(len(hits), 2)
            s.budget = RequestBudget(max_core_requests=1)
            s.hubs = ("o/r",)
            self.assertTrue(s.search_and_vet_online("nebula")["budget_exhausted"])
            self.assertTrue(any("/search/" in url for url in hits[3:]))

    def test_cache_headers_and_request_accounting(self):
        events = []
        budget = RequestBudget(max_core_requests=2)
        cache = DiskHTTPCache(self.root / "cache", before_request=budget.reserve,
                              on_response=lambda url, headers, status: events.append((url, headers)))
        urls = ["https://api.github.com/repos/o/a", "https://api.github.com/repos/o/b"]
        with patch("skillguard.http_client.urlopen_resilient", side_effect=[
            (b"{}", {"etag": "a"}, 200), (b"{}", {"etag": "b"}, 200)
        ]) as http:
            for url in (*urls, urls[0]):
                cache.get_json(url)
            self.assertEqual(events, [(urls[0], {"etag": "a"}), (urls[1], {"etag": "b"})])
            self.assertEqual(http.call_count, 2)
            self.assertEqual(budget.core_requests, 2)

    def test_index_prefers_commit_over_branch(self):
        row = dict(entry("quasar"), branch="main")
        hits = self.searcher._search_public_index({"skills": [row]}, {"quasar"}, set(),
                                                   primary_anchors=["quasar"])
        self.assertEqual(hits[0][3], row["commit_sha"])

    def test_long_rate_limit_and_recovery(self):
        for headers in ({"Retry-After": "900"}, {"X-RateLimit-Reset": "1900"}):
            hits = []

            def limited(url):
                hits.append(url)
                raise HTTPError(url, 429, "limit", headers, None)

            s = OnlineSkillSearcher(self.root / "q", hubs=(), http_get_json=limited)
            with patch("skillguard.online_discovery.time.time", return_value=1000) as now:
                self.assertTrue(s.search_and_vet_online("quasar")["rate_limited"])
                self.assertEqual(s._search_rate_limit_until, 1900)
                now.return_value = 1500
                self.assertTrue(s.search_and_vet_online("nebula")["rate_limited"])
                self.assertEqual(len(hits), 1)
                now.return_value = 1901
                s.search_and_vet_online("nebula")
                self.assertEqual(len(hits), 2)

    def test_isolated_limits(self):
        search = "https://api.github.com/search/repositories"
        core = "https://api.github.com/repos/o/search/issues"
        for budget, blocked, ok in ((RequestBudget(max_core_requests=0), core, search),
                                    (RequestBudget(max_search_requests=0), search, core)):
            with self.assertRaises(TimeoutError):
                budget.reserve(blocked, 1)
            self.assertEqual(budget.reserve(ok, 1), 1)
        s = self.searcher
        with patch("skillguard.online_discovery.time.time", return_value=100), patch("time.sleep") as sleep:
            for code in (403, 429):
                s._record_rate_limit_headers(core, {"Retry-After": "900"}, code)
                self.assertEqual(s.blocked_until["core"], 1000)
                for url in (search, "https://raw.githubusercontent.com/o/r", "https://codeload.github.com/o/r"):
                    self.assertEqual(s._before_request(url, 1), 1)
                with self.assertRaises(TimeoutError):
                    s._before_request(core, 1)
            sleep.assert_not_called()

    def test_transient_failures(self):
        for exc in (OSError("offline"), HTTPError("url", 429, "slow", {"Retry-After": "900"}, None)):
            def fail(url):
                raise exc
            s = OnlineSkillSearcher(self.root / "q", hubs=(), http_get_json=fail)
            with patch.object(s, "_load_public_index", return_value=None):
                s.search_and_vet_online("quasar")
                self.assertFalse(s._negative_cache)

    def test_tool_projection(self):
        manager = SkillLibraryManager(self.root, searcher=self.searcher)
        server = SkillGuardMCPServer(manager)
        bad = dict(path="x\r\n\x00" + "a" * 150, reason=str(ValueError("SECRET")), description="SECRET")
        denied = dict(quality_tier="A", brief={"allowed": False, "brief_markdown": "SECRET"})
        safe = dict(quality_tier="B", brief={"allowed": True, "brief_markdown": "ok", "extra": "SECRET"})
        payload = dict(selected=denied, alternatives=[safe, dict(quality_tier="A", brief={"brief_markdown": "SECRET"})],
                       quarantined_blocked=[bad], offline_snapshot_candidates=[bad])
        with patch.object(manager, "resolve_for_task", return_value=payload):
            out = server._call_tool("resolve_skill_for_task", {"task": "demo"})
        self.assertNotIn("SECRET", json.dumps(out))
        self.assertNotIn("brief", out["selected"])
        self.assertNotIn("brief", out["alternatives"][1])
        self.assertEqual(out["alternatives"][0]["brief"]["brief_markdown"], "ok")
        self.assertEqual(out["quarantined_blocked"][0]["path"], "x" + "a" * 79)
        self.assertTrue(out["offline_snapshot_candidates"][0]["requires_fetch"])
        report = dict(quality_tier="D", audit_status="blocked", review_reasons=["unsafe\nfile"])
        with patch.object(manager, "inspect_target", return_value=dict(source_type="github", skills=[
                dict(assessment=dict(report, raw_body="SECRET"))])):
            row, = server._call_tool("inspect_skill", {"path_or_url": "o/r"})["skills"]
        self.assertEqual(row, dict(report, review_reasons=["unsafefile"]))
        with patch.object(manager, "read_skill_section", return_value={"status": "ambiguous", "reason": "SECRET"}):
            out = server._call_tool("read_skill_section", {"skill_id": "demo", "section": "usage"})
            self.assertEqual(out["status"], "ambiguous")
            self.assertNotIn("SECRET", json.dumps(out))

    def test_warning_allowance(self):
        doc = self.root / "SKILL.md"
        doc.write_text("## Deploy\nMAIN_KEPT deploy example\n## Warning\n" + "deploy hazard " * 3000
                       + "\n## Gotcha\nGOTCHA_KEPT", encoding="utf-8")
        report = {"quality_tier": "A", "identity": {"document_sha256": hashlib.sha256(doc.read_bytes()).hexdigest()}}
        with patch("skillguard.context_trimmer.get_bge_encoder", return_value=None):
            brief = build_token_efficient_brief(doc, report, task="deploy", token_budget=650)
        self.assertTrue(brief["sliced"])
        self.assertIn("MAIN_KEPT", brief["brief_markdown"])
        self.assertIn("GOTCHA_KEPT", brief["brief_markdown"])
        self.assertLess(brief["brief_markdown"].count("hazard"), 120)

    def test_cache_scope_and_confirmed_miss(self):
        cache = DiskHTTPCache(self.root / "cache")
        url = "https://api.github.com/search/repositories"
        paths = {cache._entry_paths(url, h) for h in ({}, {"Accept": "a"}, {"Authorization": "secret"})}
        self.assertEqual(len(paths), 3)
        self.assertNotIn("secret", str(paths))
        hits = []
        s = OnlineSkillSearcher(self.root / "q", hubs=(), budget=RequestBudget(max_search_requests=30),
                                http_get_json=lambda url: hits.append(url) or {"items": []})
        with patch.object(s, "_load_public_index", return_value={"skills": []}):
            s.search_and_vet_online("quasar")
            count = len(hits)
            self.assertGreater(count, 0)
            s.search_and_vet_online("quasar")
            self.assertEqual(len(hits), count)
            with patch("skillguard.online_discovery.time.monotonic", return_value=10**12):
                s.search_and_vet_online("quasar")
            self.assertGreater(len(hits), count)

    def test_projection(self):
        bad = dict(path="bad", description="SECRET", body="SECRET", error="SECRET",
                   assessment={"context_profile": {"doc_chunks": ["SECRET"]}})
        good = dict(path="ok", quality_tier="A", brief={"allowed": True, "brief_markdown": "safe"})
        result = project_prompt_safe_result(dict(
            status="ambiguous", selected=good, alternatives=[good, dict(bad, quality_tier="D")],
            quarantined_blocked=[bad], skipped_low_tier_fluff=[bad], errors=["SECRET"],
            offline_snapshot_candidates=[dict(bad, source_origin="offline_snapshot")]))
        self.assertNotIn("SECRET", json.dumps(result))
        self.assertEqual(result["selected"], good)
        self.assertEqual(result["alternatives"][0], good)
        self.assertTrue(result["offline_snapshot_candidates"][0]["requires_fetch"])
        self.assertEqual(result["status"], "ambiguous")

    def test_incremental_expiry_and_cap(self):
        index = DiscoveryIndex(self.path, ttl=10, max_entries=2)
        with patch("skillguard.discovery_index.time.time", return_value=100) as clock:
            index.upsert(entry("first"), "B")
            clock.return_value = 101
            index.upsert(entry("other"), "A")
            clock.return_value = 102
            index.upsert(dict(entry("first"), description="updated"), "A")
            index.upsert(entry("third"), "B")
            rows = DiscoveryIndex(self.path).load()
            self.assertEqual([r["name"] for r in rows], ["third", "first"])
            self.assertEqual(rows[1]["discovered_at"], 100)
            self.assertEqual(rows[1]["description"], "updated")
            clock.return_value = 112
            self.assertEqual(index.load(), [])

    def test_corruption_schema_and_replace_failure(self):
        index = self.searcher.discovery_index
        self.path.parent.mkdir(exist_ok=True)
        for payload in (b"broken", gzip.compress(b"{")[:-3], gzip.compress(b"[]"),
                        gzip.compress(json.dumps({"version": 1, "skills": [None, {}]}).encode())):
            self.path.write_bytes(payload)
            self.assertEqual(index.load(), [])
        index.upsert(entry("ok"), "A")
        before = self.path.read_bytes()
        with patch("skillguard.discovery_index.os.replace", side_effect=OSError), self.assertRaises(OSError):
            index.upsert(entry("lost"), "B")
        self.assertEqual(self.path.read_bytes(), before)
        index.upsert(dict(entry("unsafe"), files=["SKILL.md", "../bad"]), "B")
        index.upsert(entry("low"), "C")
        self.assertEqual([r["name"] for r in index.load()], ["ok"])

    def test_dynamic_entries_never_affect_trust_or_digest(self):
        def fresh(fn):
            return getattr(fn, "__wrapped__", fn)()

        with patch("skillguard.paths.resolve_asset_path", return_value=self.root / "public_skill_index.json.gz"), \
             patch("skillguard.engine.resolve_asset_path", return_value=self.root / "public_skill_index.json.gz"):
            before = fresh(engine._vendor_rules_digest)
            trust = fresh(static_scanner._load_trusted_authority_map)
            DiscoveryIndex(self.root / self.path.name).upsert(entry("fixturebrand"), "A")
            self.searcher.discovery_index.upsert(entry("fixturebrand"), "A")
            self.assertEqual(fresh(engine._vendor_rules_digest), before)
            self.assertEqual(fresh(static_scanner._load_trusted_authority_map), trust)
            self.assertNotIn("fixturebrand", trust)

    def test_live_vetting_then_offline_reload(self):
        folder = self.root / "q" / "demo"
        folder.mkdir()
        (folder / "SKILL.md").write_text("# Quasar", encoding="utf-8")
        tree = [{"path": "quasar/SKILL.md", "type": "blob"}]
        report = {"name": "quasar", "quality_tier": "B", "review_reasons": []}
        with patch.object(self.searcher, "_get_repo_tree", return_value=("main", tree)), \
             patch.object(self.searcher, "_download_skill_folder", return_value=folder), \
             patch("skillguard.online_discovery.assess_skill", return_value=report):
            self.searcher.fetch_github_repo_skills("fixture/skills")
            self.assertFalse(DiscoveryIndex(self.path).load())
            missing = dict(BOUND, skipped_files=["scripts/run.py"])
            with patch("skillguard.online_discovery.get_verified_provenance", return_value=missing):
                result, = self.searcher.fetch_github_repo_skills("fixture/skills")
                self.assertEqual(evaluate_fetch_coverage(result)["status"], "required_missing")
                self.assertIn("/tree/" + "b" * 40 + "/quasar", result["source_url"])
                self.assertFalse(DiscoveryIndex(self.path).load())
            with patch("skillguard.online_discovery.get_verified_provenance", return_value=BOUND):
                result, = self.searcher.fetch_github_repo_skills("fixture/skills")
                self.assertIn("/tree/" + "b" * 40 + "/quasar", result["source_url"])
        row, = DiscoveryIndex(self.path).load()
        self.assertEqual((row["source_kind"], row["audit_status"]), ("discovered", "B"))
        self.assertEqual(row["commit_sha"], "b" * 40)
        self.assertTrue(row["scanner_ruleset_hash"])
        with patch("skillguard.online_discovery.scanner_ruleset_hash", return_value="changed"), \
             patch.object(self.searcher, "_load_public_index", return_value=None):
            self.assertIsNone(self.searcher._discovery_snapshot())
        public = {"skills": [entry("original")]}
        with patch.object(self.searcher, "_load_public_index", return_value=public):
            for name in ("original", "quasar"):
                result = self.searcher.search_offline_snapshot(name)
                self.assertEqual(result["candidates"][0]["name"], name)
        self.assertEqual(len(public["skills"]), 1)

    def test_online_hub_grades_and_cache_isolation(self):
        folder = self.root / "q" / "quasar"
        folder.mkdir()
        (folder / "SKILL.md").write_text("# Quasar", encoding="utf-8")
        self.searcher.hubs = ("fixture/skills",)
        tree = [{"path": "quasar/SKILL.md", "type": "blob"}]
        report = {"name": "quasar", "quality_tier": "C", "review_reasons": []}
        with (
            patch.object(self.searcher, "_scan_repo_skills_zero_quota", return_value=("main", tree)),
            patch.object(self.searcher, "_download_skill_folder", return_value=folder),
            patch("skillguard.online_discovery.assess_skill", return_value=report),
            patch("skillguard.retriever.get_bge_encoder", return_value=None),
        ):
            report.update(identity={}, decisions={"adoption": "ok"})
            for tier in ("C", "A"):
                report["quality_tier"] = tier
                report["quality_grade"] = dict(tier=tier, retrieval_weight=1, substance_score=90)
                self.searcher.search_and_vet_online("quasar", max_candidates=1)
                self.assertFalse(self.path.exists())

    def test_commit_rules_and_retry(self):
        index = DiscoveryIndex(self.path)
        for sha in ("", "main", "g" * 40, "a" * 39):
            for grade in ("A", "B"):
                index.upsert(dict(entry("bad"), commit_sha=sha), grade)
        self.assertFalse(self.path.exists())
        import os
        replace = os.replace
        attempts = []

        def busy(src, dst):
            attempts.append(dst)
            if len(attempts) < 3:
                raise PermissionError
            replace(src, dst)

        with patch("skillguard.discovery_index.os.replace", side_effect=busy), \
             patch("skillguard.discovery_index.time.sleep") as sleep:
            index.upsert(dict(entry("ok"), scanner_ruleset_hash="current"), "A")
        self.assertEqual(len(attempts), 3)
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(index.load(current_ruleset_hash="old"), [])
        self.assertEqual(index.load(current_ruleset_hash="current")[0]["name"], "ok")

    def test_snapshot_download_is_not_a_remote_inventory(self):
        searcher = OnlineSkillSearcher(self.root / "q", hubs=(), http_get_bytes=lambda _: b"# Quasar")
        hit, = searcher._search_public_index({"skills": [entry("quasar")]}, {"quasar"}, set())
        with patch("skillguard.online_discovery.atomic_replace_directory_with_provenance") as swap:
            searcher._download_skill_folder(*hit[1:])
        provenance = swap.call_args.kwargs["provenance_entry"]
        self.assertFalse(provenance["inventory_complete"])
        self.assertFalse(provenance["partial_fetch"])
        self.assertEqual(evaluate_fetch_coverage(provenance)["status"], "unknown")

    def test_snapshot_evidence(self):
        rows = [entry(f"manage-{i}") for i in range(10)]
        with patch.object(self.searcher, "_discovery_snapshot", return_value={"skills": rows}), \
             patch("skillguard.online_discovery.translate_zh_to_english_query",
                   return_value=("", [("管理", ["manage"])])):
            self.assertTrue(self.searcher.search_offline_snapshot("管理")["abstained"])
            rows.extend([dict(entry("a"), name="same", description="terraform"),
                         dict(entry("xlsx"), name="same"), entry("kubernetes"), entry("postgresql")])
            for query in ("excel quickly", "excel or postgres", "k8s pivot"):
                self.assertFalse(self.searcher.search_offline_snapshot(query)["abstained"], query)
            for query in ("excel tokio", "excel terraform"):
                self.assertTrue(self.searcher.search_offline_snapshot(query)["abstained"], query)

    def test_snapshot_gate_before_limit(self):
        rows = [entry("xlsx"), entry("tokio")]
        with patch.object(self.searcher, "_load_public_index", return_value={"skills": rows}):
            for term in ("tokio", "terraform", "k8s", "unknownxyz"):
                self.assertTrue(self.searcher.search_offline_snapshot("excel " + term)["abstained"])
            rows[0]["description"] = "react sql k8s\n" + "filler\n" * 25 + "tokio"
            self.assertTrue(self.searcher.search_offline_snapshot("excel tokio")["abstained"])
            rows[0]["description"] += " excel"
            self.assertFalse(self.searcher.search_offline_snapshot("excel tokio")["abstained"])


class PlannerTests(unittest.TestCase):
    def test_cli_and_alternatives(self):
        plan = build_query_plan("hf spaces logs --expand runtime --tail 200 -x hf://buckets/demo")
        self.assertEqual(plan.required_entities, ("hf",))
        self.assertTrue({"expand", "tail", "200", "x", "buckets", "demo"} <= set(plan.concepts))
        plan = build_query_plan("excel or postgres")
        self.assertTrue(plan.accepts("xlsx"))
        self.assertTrue(plan.accepts("postgresql"))
        self.assertFalse(plan.accepts("mysql"))
        plan = build_query_plan("excel tokio")
        self.assertFalse(plan.accepts("excel react terraform k8s tokio"))
        self.assertFalse(plan.accepts("- excel\n- react\n- terraform\n- k8s\n- tokio"))
        self.assertTrue(plan.accepts("Use Tokio to process Excel files.\nreact terraform k8s"))
        self.assertTrue(plan.accepts_assessment("", {"context_profile": {
            "headings": ["Excel"], "doc_chunks": ["Tokio"]}}))

    def test_categories_and_weak_evidence(self):
        plan = build_query_plan("管理 excel pivot k8s", ("quasar",),
                                translate=lambda _: ("", [("管理", ["manage"])]))
        self.assertEqual(plan.required_entities, ("excel", "k8s", "quasar"))
        self.assertEqual(plan.aliases, ("xlsx", "kubernetes"))
        self.assertIn("pivot", plan.concepts)
        self.assertIn("manage", plan.weak_expansions)
        self.assertEqual(list(map(plan.weight, ["excel", "xlsx", "pivot", "manage"])), [1, .95, .55, .25])
        self.assertFalse(plan.accepts("xlsx kubernetes manage"))
        self.assertFalse(plan.accepts("spreadsheet helm quasar"))
        self.assertTrue(plan.accepts("xlsx kubernetes quasar"))

    def test_twenty_line_boundary(self):
        plan = build_query_plan("excel tokio")
        for gap, accepted in ((19, True), (20, False)):
            self.assertEqual(plan.accepts("excel frontend database terraform" + "\n" * gap + "tokio"), accepted)

    def test_retriever_alias_and_dispersion(self):
        assessment = dict(name="xlsx", review_reasons=[], identity={}, decisions={"adoption": "ok"},
                          quality_grade=dict(tier="A", retrieval_weight=1, substance_score=90),
                          context_profile={"doc_chunks": ["xlsx"]})
        catalog = dict(packages=[dict(path="xlsx", assessment=assessment)], errors=[], skipped_directory_links=[])
        for query in ("excel", "excel quickly", "excel or postgres", "excel to csv", "处理 excel 表格"):
            with self.subTest(query=query):
                self.assertTrue(select_candidates(catalog, query, enable_neural_bge=False)["shortlist"])
        for close in (False, True):
            body = "xlsx react sql k8s" + ("\n" if close else "\n" * 25) + "tokio"
            assessment["context_profile"]["doc_chunks"] = [body]
            result = select_candidates(catalog, "excel tokio", enable_neural_bge=False)
            self.assertEqual(bool(result["shortlist"]), close)

    def test_tail_only_alias_and_raw_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "SKILL.md"
            ctx = {"doc_chunks": ["overview"] * 6}
            assessment = dict(name="demo", review_reasons=[], identity={}, decisions={"adoption": "ok"},
                              quality_grade=dict(tier="A", retrieval_weight=1, substance_score=90),
                              context_profile=ctx)
            pkg = dict(path="demo", abs_path=tmp, assessment=assessment)
            catalog = dict(packages=[pkg], errors=[], skipped_directory_links=[])
            md.write_text("## Intro\nOverview\n" * 8 + "## Deploy to Kubernetes", encoding="utf-8")
            self.assertTrue(select_candidates(catalog, "k8s pivot", enable_neural_bge=False)["shortlist"])
            ctx["doc_chunks"] = ["excel tokio"]
            md.write_text("| excel |\n| react |\n| terraform |\n| k8s |\n| tokio |", encoding="utf-8")
            self.assertTrue(select_candidates(catalog, "excel tokio", enable_neural_bge=False)["abstained"])

    def test_retriever_pool_independence(self):
        for count in (1, 30):
            packages = [{"path": f"xlsx-{i}", "assessment": {"context_profile": {"doc_chunks": ["excel " * 50]}}}
                        for i in range(count)]
            catalog = dict(packages=packages, errors=[], skipped_directory_links=[])
            for query in ("excel tokio", "excel terraform", "excel k8s"):
                result = select_candidates(catalog, query, enable_neural_bge=False)
                self.assertTrue(result["abstained"])
                self.assertFalse(result["shortlist"])

    def test_multilevel_nested_skill_inventory_consistency(self):
        from skillguard.online_discovery import collect_skill_rel_files

        tree = [
            {"type": "blob", "path": "skills/SKILL.md"},
            {"type": "blob", "path": "skills/parent/SKILL.md"},
            {"type": "blob", "path": "skills/parent/scripts/main.py"},
            {"type": "blob", "path": "skills/parent/scripts/sub/SKILL.md"},
            {"type": "blob", "path": "skills/parent/scripts/sub/helper.py"},
        ]
        all_files = set(collect_skill_rel_files("skills/parent", tree, include_all=True))
        dl_files = set(collect_skill_rel_files("skills/parent", tree, include_all=False))
        self.assertEqual(all_files, {"SKILL.md", "scripts/main.py"})
        self.assertEqual(dl_files, {"SKILL.md", "scripts/main.py"})

    def test_negative_cache_isolates_distinct_tokens(self):
        from unittest.mock import patch

        from skillguard.online_discovery import OnlineSkillSearcher

        with tempfile.TemporaryDirectory() as tmp:
            searcher = OnlineSkillSearcher(Path(tmp) / "q", hubs=(), http_get_json=lambda _u: {"items": []})
            calls = []

            def fake_search(_task, _kw, _llm, _mc):
                calls.append(1)
                if searcher._active_budget is not None:
                    searcher._active_budget.search_requests += 1
                return {"shortlist": [], "candidates_downloaded": 0, "abstained": True}

            with patch.object(searcher, "_search_online", side_effect=fake_search):
                with patch("skillguard.online_discovery._probe_github_token", return_value="tok_alpha_secret"):
                    searcher.search_and_vet_online("rare-missing-entity")
                    searcher.search_and_vet_online("rare-missing-entity")
                    self.assertEqual(len(calls), 1)
                    self.assertTrue(all("tok_alpha_secret" not in str(k) for k in searcher._negative_cache))
                with patch("skillguard.online_discovery._probe_github_token", return_value="tok_beta_secret"):
                    searcher.search_and_vet_online("rare-missing-entity")
                    self.assertEqual(len(calls), 2)
                with patch("skillguard.online_discovery._probe_github_token", return_value=None):
                    searcher.search_and_vet_online("rare-missing-entity")
                    self.assertEqual(len(calls), 3)
