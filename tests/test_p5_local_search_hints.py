"""Ordinary local documentation near-tie preferences at the MCP entry point."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import os
import unittest

from skillguard.library_manager import SkillLibraryManager
from skillguard.local_search_hints import (normalize_local_search_hints, reorder_local_document_ties,
                                           local_document_hint_preference)
from skillguard.mcp_server import SkillGuardMCPServer, TOOLS_SPEC


TASK = "Excel workbook formatting"


def write_doc(folder, name, lines, values):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "SKILL.md").write_bytes((
        f"---\nname: {name}\ndescription: Excel workbook formatting for simple office records.\n---\n"
        f"# Excel workbook formatting\n## Usage\n{lines}\n"
        f"## Example\n~~~python\nexpected = {values!r}\nassert len(expected) == 2\n~~~\n"
        "## Verification\nCompare the rows with the expected workbook.\n"
    ).encode("utf-8"))


class LocalSearchHintTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for mocker in (
            patch.dict(os.environ, {"SKILLGUARD_EXTRA_DIRS": ""}),
            patch("skillguard.retriever.get_bge_encoder", return_value=None),
            patch("skillguard.online_discovery._probe_github_token", return_value=None),
        ):
            mocker.start()
            self.addCleanup(mocker.stop)

    def manager(self, *, extra=True):
        flowers = self.root / "alpha" if extra else self.root / "home" / "library" / "alpha"
        garden = self.root / "zeta" if extra else self.root / "home" / "library" / "zeta"
        write_doc(flowers, "excel-flowers",
                  "Sort the sample by color. Keep the header bold and copy only the two sample labels.",
                  ["rose", "lime"])
        write_doc(garden, "excel-garden",
                  "Group the sample by date. Shade the cells lightly and compare all the input labels.",
                  ["seed", "lily"])
        mgr = SkillLibraryManager(self.root / "home", extra_dirs=[flowers, garden] if extra else [])
        self.addCleanup(mgr.invalidate_cache)
        return mgr

    @staticmethod
    def call(mgr, **overrides):
        args = {"task": TASK, "enable_online_search": False, **overrides}
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "resolve_skill_for_task", "arguments": args}}
        reply = SkillGuardMCPServer(mgr).handle_message(msg)
        return reply, json.loads(reply["result"]["content"][0]["text"])

    def test_schema_declares_bounded_array(self):
        tool = next(spec for spec in TOOLS_SPEC if spec["name"] == "resolve_skill_for_task")
        hints = tool["inputSchema"]["properties"]["search_hints"]
        self.assertEqual(hints["type"], "array")
        self.assertEqual(hints["maxItems"], 5)
        self.assertIs(hints["uniqueItems"], True)
        self.assertEqual(hints["items"], {"type": "string", "minLength": 1, "maxLength": 64})
        self.assertNotIn("search_hints", tool["inputSchema"]["required"])

    def test_normalization_is_bounded_and_case_insensitive(self):
        self.assertEqual(normalize_local_search_hints([" Excel Pivot ", "excel pivot", "Node.js", "C++", "C#"]),
                         ("excel pivot", "node.js", "c++", "c#"))
        for value in (None, "", {"phrase": "Excel"}, ["word"] * 6, ["x" * 65],
                      [""] , [23], ["two ordinary words", "x" * 65],
                      ["a" * 64] * 5):
            with self.subTest(kind=type(value).__name__):
                self.assertEqual(normalize_local_search_hints(value), ())
        self.assertEqual(normalize_local_search_hints(["电子表格", "one two three four five"]), ())

    def test_mainline_local_preference_keeps_candidate_set_and_scores(self):
        mgr = self.manager()
        with patch.object(mgr.searcher, "search_and_vet_online", side_effect=AssertionError("unexpected network")) as net:
            _, baseline = self.call(mgr)
            _, hinted = self.call(mgr, search_hints=["flowers"])
            _, repeated = self.call(mgr, search_hints=["FLOWERS", "flowers"])
        net.assert_not_called()
        self.assertEqual(baseline["status"], "resolved_local")
        self.assertEqual(baseline["selected"]["name"], "excel-garden")
        self.assertEqual(hinted["selected"]["name"], "excel-flowers")
        self.assertEqual(repeated, hinted)
        before = {x["name"]: x for x in [baseline["selected"], *baseline["alternatives"]]}
        after = {x["name"]: x for x in [hinted["selected"], *hinted["alternatives"]]}
        self.assertEqual(before, after)
        self.assertEqual(hinted["decision"], baseline["decision"])
        self.assertFalse(hinted["online_searched"])
        self.assertNotIn("search_hints", json.dumps(hinted))

    def test_missing_hint_and_unmatched_hint_are_noops(self):
        mgr = self.manager()
        _, baseline = self.call(mgr)
        for hints in ([], ["orchard calendar"], ["电子表格"], ["some words here are extra"]):
            with self.subTest(hints=hints):
                _, result = self.call(mgr, search_hints=hints)
                self.assertEqual(baseline, result)
        self.assertNotIn("orchard calendar", json.dumps(self.call(mgr, search_hints=["orchard calendar"])[1]))

    def test_hints_reach_snapshot_separately_without_supplying_required_entity(self):
        mgr = self.manager()
        with patch.object(mgr.searcher, "search_and_vet_online", side_effect=AssertionError("unexpected network")) as net, \
             patch.object(mgr.searcher, "search_offline_snapshot", return_value={"candidates": []}) as snapshot:
            _, result = self.call(mgr, task="Pandas dataframe filtering", keywords=["Pandas"],
                                  search_hints=["excel flowers"])
        net.assert_not_called()
        snapshot.assert_called_once_with("Pandas dataframe filtering", keywords=("Pandas",),
                                         search_hints=("excel flowers",))
        self.assertIsNone(result["selected"])
        self.assertEqual(result["status"], "no_local_match")
        self.assertNotIn("excel flowers", json.dumps(result))

    def test_online_option_still_prefers_local_hits(self):
        mgr = self.manager()
        with patch.object(mgr.searcher, "search_and_vet_online") as net:
            _, result = self.call(mgr, enable_online_search=True, search_hints=["flowers"])
        net.assert_not_called()
        self.assertEqual(result["status"], "resolved_local")
        self.assertEqual(result["selected"]["name"], "excel-flowers")
        self.assertNotIn("search_hints", json.dumps(result))

    def test_managed_library_near_tie_reorders_without_changing_scores(self):
        mgr = self.manager(extra=False)
        _, baseline = self.call(mgr)
        _, hinted = self.call(mgr, search_hints=["flowers"])
        self.assertEqual(baseline["selected"]["name"], "excel-garden")
        self.assertEqual(hinted["selected"]["name"], "excel-flowers")
        before = {x["name"]: x for x in [baseline["selected"], *baseline["alternatives"]]}
        after = {x["name"]: x for x in [hinted["selected"], *hinted["alternatives"]]}
        self.assertEqual(before, after)

    def test_ordinary_lower_tier_not_promoted(self):
        mgr = self.manager()
        fluff = self.root / "notes"
        fluff.mkdir()
        (fluff / "SKILL.md").write_bytes(b"---\nname: colorful-excel\ndescription: Excel workbook formatting.\n---\n# Excel workbook formatting\nEnjoy excellent, fantastic results.\n")
        mgr.extra_dirs.append(fluff)
        _, baseline = self.call(mgr)
        _, hinted = self.call(mgr, search_hints=["colorful excel"])
        self.assertEqual(baseline, hinted)
        self.assertNotIn("colorful-excel", [x["name"] for x in [hinted["selected"], *hinted["alternatives"]]])

    def test_scope_excludes_non_document_metadata_and_unconfirmed_inventory(self):
        report = {"name": "excel-notes", "quality_tier": "B", "identity": {"manifest_complete": True},
                  "file_hashes": {"SKILL.md": "example"}}
        package = {"root_id": "extra:0", "logical_name": "excel-notes", "assessment": report}
        self.assertEqual(local_document_hint_preference(package, ("notes",)), 1)
        self.assertIsNone(local_document_hint_preference({**package, "repo_slug": "example/notes"}, ("notes",)))
        incomplete = {**report, "identity": {"manifest_complete": False}}
        self.assertIsNone(local_document_hint_preference({**package, "assessment": incomplete}, ("notes",)))
        mixed = {**report, "file_hashes": {"SKILL.md": "example", "table.csv": "example"}}
        self.assertIsNone(local_document_hint_preference({**package, "assessment": mixed}, ("notes",)))

    def test_tie_break_does_not_cross_tier_or_score_gap(self):
        rows = [{"name": "first", "quality_tier": "B", "score": 1.0},
                {"name": "second", "quality_tier": "B", "score": .995},
                {"name": "third", "quality_tier": "B", "score": .70}]
        self.assertEqual(reorder_local_document_ties(rows, [0, 1, 3]),
                         [rows[1], rows[0], rows[2]])
        self.assertEqual(reorder_local_document_ties(rows, [None, 1, 3]), rows)
        different_tier = [rows[0], {**rows[1], "quality_tier": "A"}, rows[2]]
        self.assertEqual(reorder_local_document_ties(different_tier, [0, 1, 3]), different_tier)


if __name__ == "__main__":
    unittest.main()
