"""Benign public-entry-point contracts; all fixtures are local documentation, never executable."""
import json
import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from skillguard.engine import assess_skill
from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer, project_prompt_safe_result

QUERY = "Playwright browser testing"
MARK = "Rose reference example"
DOC = """---
name: playwright-guide
description: Compare Playwright browser testing results for a small example workflow.
---
# Playwright browser testing
## Usage
Keep a before-and-after list for this Playwright browser testing exercise.
Check the expected names and compare the two small test records locally.
## Example
FENCEpython
expected = ["rose", "lime"]
assert expected[0] == "rose"
assert len(expected) == 2
FENCE
## Reference Notes
MARKER. The two labels identify the expected rows in the sample.
"""


class ContractTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for mocker in (patch.dict(os.environ, SKILLGUARD_EXTRA_DIRS=""),
                       patch("skillguard.retriever.get_bge_encoder", return_value=None)):
            mocker.start()
            self.addCleanup(mocker.stop)

    def package(self, path, *, fence="~~~", marker=MARK, extra=""):
        path.mkdir(parents=True, exist_ok=True)
        (path / "SKILL.md").write_text(DOC.replace("FENCE", fence).replace("MARKER", marker) + extra,
                                       encoding="utf-8")
        return path

    def server(self, *roots):
        return SkillGuardMCPServer(SkillLibraryManager(self.root / "home", extra_dirs=list(roots)))

    def resolve(self, server, **options):
        return server._call_tool("resolve_skill_for_task", {"task": QUERY, "enable_online_search": False, **options})

    def section(self, server, row, **overrides):
        args = {k: row[k] for k in ("skill_id", "root_id", "rel_path") if k in row}
        return server._call_tool("read_skill_section", {**args, "section": "Reference Notes", **overrides})

    def test_root_public_hint_round_trip_and_grade(self):
        extra = "".join("## Sample %d\n%s\n" % (n, "A reference entry describes one possible display label. " * 7)
                        for n in range(9))
        mount = self.package(self.root / "mount", extra=extra)
        srv = self.server(mount)
        result = self.resolve(srv, token_budget=340)
        row = result["selected"]
        self.assertEqual((result["status"], row["quality_tier"], row["rel_path"]),
                         ("resolved_local", "B", "."))
        self.assertRegex(row["skill_id"], "^sgroot1:[0-9a-f]{64}$")
        self.assertNotIn(str(mount), row["skill_id"])
        self.assertEqual(row["skill_id"], self.resolve(self.server(mount), token_budget=340)["selected"]["skill_id"])
        call = re.search(r'read_skill_section\(skill_id="([^"]+)", root_id="([^"]+)", rel_path="([^"]+)"',
                         row["brief"]["brief_markdown"])
        self.assertIsNotNone(call, "expected an actionable omitted-section hint")
        roundtrip = self.section(srv, dict(zip(("skill_id", "root_id", "rel_path"), call.groups())), max_tokens=221)
        self.assertEqual(roundtrip["status"], "ok")
        self.assertIn(MARK, roundtrip["content"])
        self.assertEqual(roundtrip["effective_max_tokens"], 221)
        self.assertEqual(result["decision"]["content"], "audited_brief")
        self.assertEqual(result["decision"]["execution"], "not_performed")
        self.assertEqual(result["decision"]["publisher_attestation"], "not_asserted")
        self.assertEqual(result["decision"]["task_outcome"], "not_measured")

    def test_identical_document_in_two_mounts_has_distinct_ids(self):
        a, b = (self.package(self.root / x / "playwright-guide") for x in ("a", "b"))
        row_a = self.resolve(self.server(a))["selected"]
        row_b = self.resolve(self.server(b))["selected"]
        self.assertNotEqual(row_a["skill_id"], row_b["skill_id"])
        both = self.server(b, a)
        self.assertEqual(self.section(both, row_a)["status"], "not_found_skill")
        self.assertEqual(self.section(both, row_a, root_id="extra:1")["status"], "ok")
        self.assertEqual(self.section(both, {"skill_id": row_a["skill_id"]})["status"], "ok")
        self.assertEqual(self.section(both, {"skill_id": "playwright-guide"})["status"], "ambiguous")

    def test_bare_dot_and_half_reference_still_denied(self):
        srv = self.server(self.package(self.root / "mount"))
        row = self.resolve(srv)["selected"]
        for fields in ({"skill_id": "."}, {**row, "skill_id": "."},
                       {"skill_id": row["skill_id"], "root_id": "extra:0"},
                       {**row, "rel_path": "different"}, {"skill_id": "sgroot1:bad"}):
            with self.subTest():
                result = self.section(srv, fields)
                self.assertEqual(result["status"], "invalid_id")
                self.assertNotIn("content", result)

    def test_changed_document_invalidates_existing_ref(self):
        path = self.package(self.root / "mount")
        srv = self.server(path)
        first = self.resolve(srv)["selected"]
        self.package(path, marker="Lime reference example")
        result = self.section(srv, first)
        self.assertEqual(result["status"], "not_found_skill")
        self.assertNotIn("content", result)
        current = self.resolve(srv)["selected"]
        self.assertNotEqual(current["skill_id"], first["skill_id"])
        self.assertIn("Lime reference example", self.section(srv, current)["content"])

    def test_subdirectory_legacy_pair_still_works(self):
        root = self.root / "collection"
        self.package(root / "playwright-guide")
        srv = self.server(root)
        row = self.resolve(srv)["selected"]
        self.assertEqual(row["skill_id"], "playwright-guide")
        self.assertEqual(self.section(srv, row)["status"], "ok")
        self.assertEqual(self.section(srv, {"skill_id": "playwright-guide"})["status"], "ok")

    def test_fence_syntax_parity_without_counting_unclosed_or_empty(self):
        for fence in ("~~~", chr(96)*3):
            with self.subTest(fence=fence):
                folder = self.package(self.root / ("tilde" if fence == "~~~" else "grave"), fence=fence)
                doc = folder / "SKILL.md"
                orig = doc.read_text()
                rep = assess_skill(folder, enable_semantic_views=False)
                self.assertEqual((rep["quality_tier"], rep["context_profile"]["code_block_count"]), ("B", 1))
                for contrast in (orig.replace("\n"+fence+"\n##", "\n##"), orig.replace(fence+"python\nexpected = [\"rose\", \"lime\"]\nassert expected[0] == \"rose\"\nassert len(expected) == 2\n",fence+"python\n")):
                    doc.write_text(contrast)
                    self.assertEqual(assess_skill(folder, enable_semantic_views=False)["context_profile"]["code_block_count"], 0)

    def test_metadata_only_is_not_low_quality(self):
        srv = self.server()
        with patch.object(srv.manager.searcher, "search_offline_snapshot",
                          return_value={"candidates": [{"path": "rose", "requires_fetch": True}]}):
            result = self.resolve(srv)
        self.assertIsNone(result["selected"])
        self.assertEqual((result["decision"]["review"], result["decision"]["resolution"]),
                         ("review_pending", "candidate_only"))
        self.assertEqual(result["offline_snapshot_candidates"][0]["quality_status"], "not_determined")

    def test_network_degradation_is_not_a_negative_verdict(self):
        srv = self.server()
        for diag, label in (("online_fetch_incomplete", "fetch_incomplete"),
                            ("github_rate_limited", "rate_limited"),
                            ("online_budget_exhausted", "budget_exhausted")):
            with self.subTest(diag=diag), patch.object(srv.manager.searcher, "search_and_vet_online",
                    return_value={"shortlist": [], "abstained": True, "degraded_reason": diag}):
                out = self.resolve(srv, enable_online_search=True)
                self.assertIsNone(out["selected"])
                self.assertEqual(out["decision"]["availability"], label)
                self.assertEqual(out["decision"]["review"], "review_pending")
                self.assertEqual(out["quarantined_blocked"], [])

    def test_complete_search_without_results_remains_abstention(self):
        srv = self.server()
        with patch.object(srv.manager.searcher, "search_and_vet_online",
                          return_value={"shortlist": [], "abstained": True}):
            out = self.resolve(srv, enable_online_search=True)
        self.assertEqual((out["decision"]["resolution"], out["decision"]["review"]),
                         ("abstained", "no_eligible_match"))

    def test_plain_note_can_have_operational_signals_while_pending(self):
        srv = self.server()
        folder = self.package(self.root / "unstructured")
        doc = folder / "SKILL.md"
        doc.write_text(doc.read_text().split("---\n", 2)[-1])
        result = srv._call_tool("inspect_skill", {"path_or_url": str(folder), "enable_semantic_views": False})
        self.assertEqual(result["candidate_state"], "review_pending")
        self.assertEqual(result["utility_evidence"], "operational_signals")
        self.assertEqual(result["quality_status"], "not_determined")
        self.assertEqual(result["quality_tier"], "D")
        self.assertNotIn(MARK, json.dumps(result))

    def test_unconfirmed_quarantine_inventory_withholds_section_and_feedback(self):
        srv = self.server()
        self.package(srv.manager.quarantine_dir / "demo")
        r = self.section(srv, {"skill_id": "demo", "root_id": "quarantine", "rel_path": "demo"})
        self.assertEqual((r["status"], r["diagnostic_code"]), ("blocked", "fetch_coverage_unconfirmed"))
        self.assertNotIn("content", r)
        out = srv._call_tool("record_skill_outcome", {"skill_name": "demo", "verdict":"PASS"})
        self.assertIsNone(out["promoted_to_library"])
        self.assertEqual((out["candidate_state"], out["task_outcome_evidence"]),
                         ("review_pending", "not_recorded"))

    def test_user_feedback_is_not_sandbox_evidence(self):
        srv = self.server()
        self.package(srv.manager.library_dir / "demo")
        out = srv._call_tool("record_skill_outcome", {"skill_name": "demo", "verdict": "PASS"})
        self.assertEqual((out["verdict"], out["execution_evidence"], out["task_outcome_evidence"]),
                         ("PASS", "not_observed", "reported_pass"))

    def test_fixed_vocabulary_does_not_project_free_form_values(self):
        res = project_prompt_safe_result({"decision": {"review": "free text", "content": "not_returned",
                        "body": "not for projection"}, "quarantined_blocked":
                        [{"candidate_state": {"note":"not public"}, "quality_status":"free text",
                          "quality_tier": "D"}]})
        self.assertEqual(res["decision"], {"content":"not_returned"})
        self.assertEqual(res["quarantined_blocked"], [{"quality_tier":"D"}])
