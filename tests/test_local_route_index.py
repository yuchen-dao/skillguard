"""Benign local-index equivalence and freshness checks (offline)."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from skillguard.bilingual_dict import translate_zh_terms
from skillguard.library_manager import SkillLibraryManager
from skillguard.local_route_index import LocalRouteIndex
from skillguard.mcp_server import SkillGuardMCPServer
from skillguard.retriever import select_candidates


def write_skill(folder, name, subject, notes=""):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: Compare {subject} results in a small sample.\n---\n"
        f"# {subject}\n## Usage\nKeep a before-and-after list for {subject}. "
        "Check the expected labels and compare both small records locally.\n"
        "## Example\n~~~python\nexpected = ['rose', 'lime']\nassert expected[0] == 'rose'\n"
        "assert len(expected) == 2\n~~~\n## Verification\nThe labels identify the expected rows.\n" + notes,
        encoding="utf-8")


class LocalRouteTests(unittest.TestCase):
    def setUp(self):
        t = TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        for mocker in (patch.dict("os.environ", {"SKILLGUARD_EXTRA_DIRS": ""}),
                       patch("skillguard.retriever.get_bge_encoder", return_value=None)):
            mocker.start()
            self.addCleanup(mocker.stop)
        self.mgr = SkillLibraryManager(self.root / "home")
        self.addCleanup(self.mgr.invalidate_cache)
        self.lib = self.mgr.library_dir

    def fixtures(self):
        for name, subject in (("browser-guide", "Playwright browser testing"),
                              ("spreadsheet", "Excel workbook formatting"),
                              ("pandas-guide", "Pandas dataframe filtering"),
                              ("polars-guide", "Polars dataframe filtering")):
            write_skill(self.lib / name, name, subject)
        notes = "\n".join("## Entry %d\n%s" % (i, "Review the small table of sample records. " * 40)
                          for i in range(12))
        write_skill(self.lib / "tail", "tail", "Catalog examples", notes +
                    "\n## Final Appendix\nCompare cedarwood birchwood labels.\n")

    def public(self, task, manager=None):
        return SkillGuardMCPServer(manager or self.mgr)._call_tool(
            "resolve_skill_for_task", {"task": task, "enable_online_search": False,
                                      "token_budget": 400})

    def test_oracle_equivalence_both_backends(self):
        self.fixtures()
        catalog = self.mgr._scan_local_roots()
        queries = ("playwright browser testing", "Excel workbook", "spreadsheet",
                   "pandas or polars", "pandas dataframe filtering", "测试 Playwright",
                   "电子表格", "Playwright tokio", "2024", "cedarwood birchwood",
                   "unknownlabel", "excel formatting")
        expected = {q: select_candidates(catalog, q, enable_neural_bge=False) for q in queries}
        for force in (False, True):
            index = LocalRouteIndex(catalog["packages"], self.root / "route.sqlite",
                                    force_python_fallback=force)
            try:
                if force:
                    self.assertEqual(index.backend, "python_fallback")
                for query in queries:
                    with self.subTest(force=force, query=query):
                        self.assertEqual(expected[query], select_candidates(
                            {**catalog, "_local_route_index": index}, query, enable_neural_bge=False))
            finally:
                index.close()

    def test_public_resolve_root_and_restart_reuse(self):
        mount = self.root / "mount"
        write_skill(mount, "playwright-note", "Playwright browser testing")
        m = SkillLibraryManager(self.root / "other", extra_dirs=[mount])
        self.addCleanup(m.invalidate_cache)
        res = self.public("Playwright browser testing", m)
        row = res["selected"]
        self.assertEqual((res["status"], row["logical_name"], row["rel_path"]),
                         ("resolved_local", "mount", "."))
        self.assertEqual(row["quality_tier"], "B")
        self.assertEqual(m._hot_catalog["_local_route_index"].cache_misses, 1)
        m.invalidate_cache()
        fresh = SkillLibraryManager(self.root / "other", extra_dirs=[mount])
        self.addCleanup(fresh.invalidate_cache)
        self.assertEqual(res, self.public("Playwright browser testing", fresh))
        self.assertEqual(fresh._hot_catalog["_local_route_index"].cache_hits, 1)

    def test_root_name_matches_when_declared_and_physical_agree(self):
        mount = self.root / "playwright-note"
        write_skill(mount, "playwright-note", "Playwright browser testing")
        m = SkillLibraryManager(self.root / "other", extra_dirs=[mount])
        self.addCleanup(m.invalidate_cache)
        row = self.public("Playwright browser testing", m)["selected"]
        self.assertEqual((row["logical_name"], row["rel_path"]), ("playwright-note", "."))

    def test_benign_edit_add_rename_and_remove(self):
        first = self.lib / "old-guide"
        write_skill(first, "old-guide", "Playwright browser testing")
        self.assertEqual(self.public("Playwright browser testing")["selected"]["rel_path"], "old-guide")
        write_skill(first, "old-guide", "Pandas dataframe filtering")
        self.assertNotEqual(self.public("Playwright browser testing")["status"], "resolved_local")
        second = self.lib / "new-guide"
        write_skill(second, "new-guide", "Playwright browser testing")
        self.assertEqual(self.public("Playwright browser testing")["selected"]["rel_path"], "new-guide")
        idx = self.mgr._hot_catalog["_local_route_index"]
        self.assertEqual((idx.cache_hits, idx.cache_misses), (1, 1))
        third = self.lib / "renamed-guide"
        second.rename(third)
        self.assertEqual(self.public("Playwright browser testing")["selected"]["rel_path"], "renamed-guide")
        (third / "SKILL.md").unlink()
        third.rmdir()
        self.assertNotEqual(self.public("Playwright browser testing")["status"], "resolved_local")

    def test_cache_unavailable_uses_exact_python(self):
        self.fixtures()
        catalog = self.mgr._scan_local_roots()
        expected = select_candidates(catalog, "Playwright browser testing", enable_neural_bge=False)
        path = self.root / "not-a-db"
        path.mkdir()
        index = LocalRouteIndex(catalog["packages"], path)
        self.addCleanup(index.close)
        self.assertEqual(index.backend, "python_fallback")
        self.assertEqual(select_candidates({**catalog, "_local_route_index": index},
                         "Playwright browser testing", enable_neural_bge=False), expected)

    def test_scoped_catalog_keeps_its_own_stats(self):
        self.fixtures()
        catalog = self.mgr._scan_local_roots()
        index = LocalRouteIndex(catalog["packages"], self.root / "scope.sqlite")
        self.addCleanup(index.close)
        scoped = {**catalog, "packages": catalog["packages"][:2]}
        expected = select_candidates(scoped, "excel or playwright", enable_neural_bge=False)
        self.assertEqual(expected, select_candidates({**scoped, "_local_route_index": index},
                         "excel or playwright", enable_neural_bge=False))

    def test_cache_optional_public_equivalence(self):
        self.fixtures()
        expected = self.public("Playwright browser testing")
        self.mgr.invalidate_cache()
        with patch("skillguard.library_manager.LocalRouteIndex", side_effect=ValueError("optional cache")):
            self.assertEqual(expected, self.public("Playwright browser testing"))

    def test_dictionary_lazy_ascii_and_exact_phrase(self):
        with patch("skillguard.bilingual_dict.load_cedict", side_effect=AssertionError("unneeded")):
            self.assertEqual(translate_zh_terms("Playwright browser"), [])
            self.assertEqual(translate_zh_terms("浏览器测试"), [("浏览器", ["browser"]), ("测试", ["test", "testing"])])
        with patch("skillguard.bilingual_dict.load_cedict", return_value={"颜色": ["color"]}) as load:
            self.assertEqual(translate_zh_terms("测试颜色"), [("测试", ["test", "testing"]), ("颜色", ["color"])])
            load.assert_called_once()
