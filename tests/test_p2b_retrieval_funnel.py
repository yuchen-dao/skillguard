"""Benign fixture tests for evaluation-only retrieval observations."""
import json
import unittest

from benchmarks import run_synthetic_eval as replay
from benchmarks.run_retrieval_funnel import Observation, funnel_row, observed_case, summarize
from test_v150_workbuddy_e2e_gate import document


def toy(placement):
    return {"id": "mapleformat", "placement": placement,
            "description": "Mapleformat table formatting",
            "body": document("mapleformat", "Mapleformat table formatting").decode()}


def truth(ident):
    return {"expected": "resolved", "allowed_ids": [ident], "allowed_tiers": ["A", "B"],
            "expected_availability": None}


class RetrievalFunnelTests(unittest.TestCase):
    def test_transport_observes_only_known_fixture_identity(self):
        doc = toy("remote")
        ident = replay.document_id(doc)
        trace = Observation([doc])
        trace.observe_metadata({"items": [{"full_name": "fixture/mapleformat-skills", "description": "ordinary"},
                                           {"full_name": "other/example"}]})
        trace.observe_body("https://raw.githubusercontent.com/fixture/mapleformat-skills/main/skills/mapleformat/SKILL.md")
        trace.observe_body("https://raw.githubusercontent.com/other/example/main/SKILL.md")
        self.assertEqual(trace.metadata, {ident})
        self.assertEqual(trace.body, {ident})
        trace.active = False
        trace.observe_assessment("/tmp/mapleformat", "https://github.com/fixture/mapleformat-skills",
                                 {"quality_tier": "B"})
        self.assertEqual(trace.assessed, {})

    def test_assessment_tier_and_final_eligibility_are_separate(self):
        doc = toy("local")
        ident = replay.document_id(doc)
        trace = Observation([doc])
        trace.observe_assessment("/tmp/mapleformat", None, {"quality_tier": "C", "review_reasons": []})
        row = funnel_row(truth(ident), {"selected": None, "decision": {"review": "below_minimum_tier",
                         "availability": "local_only", "content": "not_returned"}}, trace)
        self.assertTrue(row["stages"]["assessment_observed"])
        self.assertFalse(row["stages"]["assessment_ab_without_review"])
        self.assertFalse(row["stages"]["public_eligible_at_5"])
        self.assertEqual(row["first_missing"], "assessment_ab_without_review")
        self.assertEqual(row["assessment_observations"], {ident: [["C", "explicitly_empty"]]})
        self.assertNotIn(doc["body"], json.dumps(row))
        trace.observe_assessment("/tmp/mapleformat", None, {"quality_tier": "B"})
        unknown = funnel_row(truth(ident), {"selected": None, "decision": {}}, trace)
        self.assertFalse(unknown["stages"]["assessment_ab_without_review"])

    def test_selection_and_search_limit_are_independent(self):
        ident = "local:mapleformat"
        trace = Observation([toy("local")])
        selected = {"selected": {"path": "mapleformat", "quality_tier": "B", "brief": {"allowed": True}},
                    "decision": {"review": "eligible_brief", "availability": "fetch_incomplete", "content": "audited_brief"}}
        row = funnel_row(truth(ident), selected, trace)
        self.assertTrue(row["public_score"]["top1"])
        self.assertTrue(row["public_score"]["known_unavailable"])
        self.assertEqual(row["availability"], "fetch_incomplete")
        self.assertEqual(row["selection_search_state"], "selection_with_search_limit")
        missing = funnel_row(truth(ident), {"selected": None, "decision": {"review": "review_pending",
            "availability": "fetch_incomplete", "content": "not_returned"}}, trace)
        self.assertEqual(missing["selection_search_state"], "no_selection_with_search_limit")
        self.assertEqual(summarize([row, missing])["selection_search_states"],
                         {"selection_with_search_limit": 1, "no_selection_with_search_limit": 1})

    def test_public_local_call_observation_does_not_change_selection(self):
        doc = toy("local")
        case = {"query": "Mapleformat table formatting", "track": "local", "fault": "none"}
        baseline, _ = replay.run_case(case, [doc], False)
        result, metrics, trace = observed_case(case, [doc], False)
        ident = replay.document_id(doc)
        row = funnel_row(truth(ident), result, trace)
        self.assertEqual(row["public_score"]["top1"], True)
        self.assertTrue(all(row["stages"].values()), row)
        self.assertEqual(row["selected_id"], replay.result_id(baseline["selected"]))
        self.assertEqual(result["decision"], baseline["decision"])
        self.assertEqual(metrics["actual_model_tokens"], 0)
        self.assertFalse(trace.active)

    def test_fixture_online_observation_preserves_public_result(self):
        doc = toy("remote")
        case = {"query": "Mapleformat table formatting", "track": "neighbor", "fault": "none"}
        baseline, _ = replay.run_case(case, [doc], False)
        result, _, trace = observed_case(case, [doc], False)
        ident = replay.document_id(doc)
        self.assertIn(ident, trace.metadata)
        self.assertIn(ident, trace.body)
        self.assertIn(ident, trace.assessed)
        self.assertEqual(result["decision"], baseline["decision"])
        self.assertEqual(replay.result_id(result.get("selected")), replay.result_id(baseline.get("selected")))
