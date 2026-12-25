"""Ordinary zero-network metadata routing for reporting documentation."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import gzip
import importlib.util
import io
import json
import unittest
import zipfile

from skillguard.library_manager import SkillLibraryManager
from skillguard.online_discovery import OnlineSkillSearcher
from skillguard.query_planner import build_query_plan, offline_reporting_metadata_plan
from skillguard.repository_metadata import is_repository_internal_prefix, repository_metadata_allowed


def row(prefix, name="xlsx", description="Excel pivot table workbook formatting"):
    return {"owner": "fixture", "repo": "reporting", "prefix": prefix, "name": name,
            "description": description, "headings": [name], "files": ["SKILL.md"], "branch": "main"}


class OfflineReportingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.index = self.root / "index.json.gz"
        def no_network(*args, **kwargs):
            self.fail("offline metadata must not invoke a transport")
        self.searcher = OnlineSkillSearcher(
            self.root / "quarantine", hubs=(), index_path=self.index,
            http_get_json=no_network, http_get_bytes=no_network,
        )
        self.addCleanup(lambda: self.searcher._fts_store.close()
                        if self.searcher._fts_store is not None else None)
        self.manager = SkillLibraryManager(self.root, extra_dirs=[], searcher=self.searcher)

    def install_rows(self, rows):
        with gzip.open(self.index, "wt", encoding="utf-8") as f:
            json.dump({"skills": rows, "hubs": []}, f)

    def test_reporting_modifiers_do_not_break_offline_preview(self):
        self.install_rows([row("skills/xlsx")])
        for suffix in ("", " pivot table monthly sales summary",
                       " weekly revenue inventory quarterly annual budget"):
            with self.subTest(suffix=suffix):
                result = self.manager.resolve_for_task("excel xlsx" + suffix, enable_online_search=False)
                self.assertTrue(result["offline_snapshot_hit"], result.get("status"))
                self.assertIsNone(result["selected"])
                self.assertFalse(result["online_searched"])
                candidate = result["offline_snapshot_candidates"][0]
                self.assertEqual(candidate["name"], "xlsx")
                self.assertTrue(candidate["requires_fetch"])
                self.assertFalse(candidate["audited_body_available"])

    def test_unrelated_technology_still_abstains(self):
        self.install_rows([row("skills/xlsx")])
        for query in ("excel monthly sales terraform", "excel inventory tokio", "excel pandas monthly sales"):
            with self.subTest(query=query):
                res = self.searcher.search_offline_snapshot(query)
                self.assertTrue(res["abstained"])
                self.assertEqual(res["candidates"], [])

    def test_metadata_change_does_not_mutate_original_plan(self):
        plan = build_query_plan("excel monthly sales")
        preview = offline_reporting_metadata_plan(plan)
        self.assertIn("monthly", plan.required_entities)
        self.assertFalse(plan.accepts("Excel workbook"))
        self.assertTrue(preview.accepts("Excel workbook"))
        self.assertIn("excel", preview.required_entities)
        self.assertEqual(offline_reporting_metadata_plan(build_query_plan("tokio monthly sales")).required_entities,
                         build_query_plan("tokio monthly sales").required_entities)

    def test_repository_internal_paths_are_not_ordinary_candidates(self):
        ordinary = row("skills/xlsx")
        paths = (".github/skills/release", ".github/agents/release", ".gitlab/releases",
                 ".circleci/release", ".buildkite/release")
        self.install_rows([*(row(p) for p in paths), ordinary])
        result = self.manager.resolve_for_task("excel", enable_online_search=False)
        self.assertEqual([c["prefix"] for c in result["offline_snapshot_candidates"]], ["skills/xlsx"])
        self.assertIsNone(result["selected"])

    def test_explicit_maintenance_still_requires_metadata_match(self):
        self.install_rows([row(".github/skills/xlsx-release", description="Excel release workflow workbook")])
        res = self.searcher.search_offline_snapshot("excel release workflow")
        self.assertEqual([c["prefix"] for c in res["candidates"]], [".github/skills/xlsx-release"])
        self.assertTrue(self.searcher.search_offline_snapshot("excel release workflow pandas")["abstained"])

    def test_path_classifier_and_explicit_repository_reference(self):
        self.assertTrue(is_repository_internal_prefix(".Github/Skills/release"))
        self.assertFalse(is_repository_internal_prefix("skills/.github/skills-guide"))
        self.assertFalse(is_repository_internal_prefix("skills/github-actions"))
        self.assertTrue(repository_metadata_allowed(".github/skills/release", "fixture/reporting Excel", owner="fixture", repo="reporting"))
        self.assertFalse(repository_metadata_allowed(".github/skills/release", "fixture/reporting-other Excel", owner="fixture", repo="reporting"))

    def test_index_builder_excludes_internal_document_rows(self):
        path = Path(__file__).resolve().parents[1] / "scripts" / "build_public_index.py"
        spec = importlib.util.spec_from_file_location("p5_snapshot_builder", path)
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        content = b"---\nname: xlsx\ndescription: Excel reporting workbook\n---\n# Excel workbook\n"
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as zf:
            zf.writestr("fixture/.github/skills/xlsx-release/SKILL.md", content)
            zf.writestr("fixture/skills/xlsx/SKILL.md", content)
        def get(req, **kwargs):
            if "/commits/" in req.full_url:
                return b"{}", {}, 200
            return stream.getvalue(), {}, 200
        with patch.object(builder, "urlopen_resilient", side_effect=get):
            selected, _ = builder._index_hub_from_zip("fixture", "reporting", "main", 10)
        self.assertEqual([r["prefix"] for r in selected], ["skills/xlsx"])
        self.assertFalse(selected[0]["inventory_complete"])


if __name__ == "__main__":
    unittest.main()
