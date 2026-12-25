"""Benign portable routing checks: conservative scans and audited display names."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest
from unittest.mock import patch

from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer
from test_local_route_index import write_skill


class ConservativeManager(SkillLibraryManager):
    """Force the existing conservative full-scan policy without emulating an OS."""
    scans = 0

    @staticmethod
    def _is_uncacheable_sig(sig):
        return True

    def _scan_local_roots(self, **kwargs):
        self.scans += 1
        return super()._scan_local_roots(**kwargs)


class PortableRoutingTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for mocker in (patch.dict("os.environ", {"SKILLGUARD_EXTRA_DIRS": ""}),
                       patch("skillguard.retriever.get_bge_encoder", return_value=None),
                       patch("skillguard.online_discovery._probe_github_token", return_value=None)):
            mocker.start()
            self.addCleanup(mocker.stop)

    def manager(self, cls=ConservativeManager, extra=()):
        mgr = cls(self.root / "home", extra_dirs=list(extra))
        self.addCleanup(mgr.invalidate_cache)
        return mgr

    @staticmethod
    def resolve(mgr, task):
        reply = SkillGuardMCPServer(mgr).handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "resolve_skill_for_task", "arguments": {"task": task, "enable_online_search": False}}})
        return json.loads(reply["result"]["content"][0]["text"])

    def test_conservative_scan_reuses_only_route_hints(self):
        mgr = self.manager()
        folder = mgr.library_dir / "playwright-note"
        write_skill(folder, "playwright-note", "Playwright browser testing")
        task = "Playwright browser testing"
        first = self.resolve(mgr, task)
        self.assertEqual(first["status"], "resolved_local")
        self.assertIsNone(mgr._hot_catalog)
        idx = mgr._fresh_route_index
        self.assertIsNotNone(idx)
        old_packages = idx.packages
        self.assertEqual(first, self.resolve(mgr, task))
        self.assertEqual(mgr.scans, 2)
        self.assertIsNone(mgr._hot_catalog)
        self.assertIs(mgr._fresh_route_index, idx)
        self.assertIsNot(idx.packages, old_packages)
        mgr.invalidate_cache()
        self.assertIsNone(mgr._fresh_route_index)
        self.assertEqual(first, self.resolve(mgr, task))
        self.assertEqual(mgr._fresh_route_index.cache_hits, 1)

    def test_normal_edits_and_removal_rebuild_hints(self):
        mgr = self.manager()
        first = mgr.library_dir / "first"
        write_skill(first, "first", "Playwright browser testing")
        self.assertEqual(self.resolve(mgr, "Playwright browser testing")["selected"]["rel_path"], "first")
        idx = mgr._fresh_route_index
        write_skill(first, "first", "Pandas dataframe filtering")
        self.assertEqual(self.resolve(mgr, "Pandas dataframe filtering")["selected"]["rel_path"], "first")
        self.assertIsNot(mgr._fresh_route_index, idx)
        self.assertIsNone(mgr._hot_catalog)
        self.assertIsNone(self.resolve(mgr, "Playwright browser testing")["selected"])
        second = mgr.library_dir / "other"
        write_skill(second, "other", "Playwright browser testing")
        self.assertEqual(self.resolve(mgr, "Playwright browser testing")["selected"]["rel_path"], "other")
        other = mgr.library_dir / "renamed"
        second.rename(other)
        self.assertEqual(self.resolve(mgr, "Playwright browser testing")["selected"]["rel_path"], "renamed")
        (other / "SKILL.md").unlink()
        other.rmdir()
        self.assertIsNone(self.resolve(mgr, "Playwright browser testing")["selected"])
        (first / "SKILL.md").unlink()
        first.rmdir()
        self.assertIsNone(self.resolve(mgr, "Pandas dataframe filtering")["selected"])
        self.assertIsNone(mgr._fresh_route_index)

    def test_reference_ranker_available_when_index_construction_fails(self):
        mgr = self.manager()
        write_skill(mgr.library_dir / "one", "one", "Playwright browser testing")
        expect = self.resolve(mgr, "Playwright browser testing")
        mgr.invalidate_cache()
        with patch("skillguard.library_manager.LocalRouteIndex", side_effect=ValueError("unavailable")):
            actual = self.resolve(mgr, "Playwright browser testing")
        self.assertEqual(expect, actual)
        self.assertIsNone(mgr._hot_catalog)
        self.assertIsNone(mgr._fresh_route_index)

    def test_flat_mount_displays_assessed_name_not_path(self):
        mount = self.root / "csv-flat-root"
        write_skill(mount, "my-custom-csv-cleaner", "CSV tables deduplication")
        mgr = self.manager(extra=(mount,))
        row = self.resolve(mgr, "CSV tables deduplication")["selected"]
        self.assertEqual(row["name"], "my-custom-csv-cleaner")
        self.assertEqual(row["logical_name"], "csv-flat-root")
        self.assertEqual(row["rel_path"], ".")
        self.assertEqual(row["root_id"], "extra:0")
        self.assertTrue(row["skill_id"].startswith("sgroot1:"))
        self.assertEqual(row["quality_tier"], "B")
        self.assertTrue(row["brief"]["allowed"])
