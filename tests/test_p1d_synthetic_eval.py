"""Benign regression tests for the synthetic benchmark, not product security tests."""
import unittest

from benchmarks.run_synthetic_eval import (
    ReplayTransport, MockPlanner, hashes, load_dataset, p95, score_result,
)
from skillguard.semantic_provider import SemanticQueryRequest


class SyntheticEvalTests(unittest.TestCase):
    def test_frozen_corpus_and_partitions(self):
        corpus, tasks, gold = load_dataset()
        self.assertEqual(len(corpus), 50)
        self.assertEqual(len(tasks), 300)
        self.assertEqual(len(gold), 300)
        self.assertEqual(hashes(), {
            "corpus.json": "eadd4e4d59c4de909c8a24cd547bfc4746b683fb1b7ce60af2ccecc0d67ef4c6",
            "gold.json": "054b38a1c08cfb97ca61fc1a03a674d0491f54f142823d3eafe0a719191ac314",
            "tasks.json": "2517c00b5599e6f308096117edf3b3240756155bc1b235980b103f26df295d6a",
        })

    def test_mismatch_and_bad_grade_not_hits(self):
        gold = {"expected": "resolved", "allowed_ids": ["local:example"], "allowed_tiers": ["B"],
                "expected_availability": None}
        r = {"selected": {"path": "example-other", "quality_tier": "B",
                          "brief": {"allowed": True}}, "decision": {"review": "eligible_brief"}}
        self.assertFalse(score_result(gold, r)["success"])
        r["selected"]["path"] = "example"
        self.assertTrue(score_result(gold, r)["success"])
        r["selected"]["quality_tier"] = "C"
        self.assertFalse(score_result(gold, r)["hit_at_5"])
        r["selected"]["quality_tier"] = "B"
        r["selected"]["brief"]["allowed"] = False
        self.assertFalse(score_result(gold, r)["top1"])

    def test_abstention_not_infrastructure_failure(self):
        gold = {"expected": "abstain", "allowed_ids": [], "allowed_tiers": [],
                "expected_availability": None}
        response = {"selected": None, "decision": {"review": "no_eligible_match",
                    "availability": "online_search", "content": "not_returned"}}
        self.assertTrue(score_result(gold, response)["success"])
        response["decision"]["availability"] = "rate_limited"
        self.assertFalse(score_result(gold, response)["success"])
        gold.update(expected="unavailable", expected_availability="rate_limited")
        self.assertTrue(score_result(gold, response)["success"])

    def test_transport_only_known_catalogue(self):
        corpus, _, _ = load_dataset()
        transport = ReplayTransport([d for d in corpus if d["id"] == "flask"])
        result = transport.get_json("https://api.github.com/search/repositories?q=flask%20skills")
        self.assertEqual([d["full_name"] for d in result["items"]], ["fixture/flask-skills"])
        self.assertEqual(transport.get_json(
            "https://api.github.com/search/repositories?q=unrelated%20skills")["items"], [])
        self.assertIn(b"Flask", transport.get_bytes(
            "https://raw.githubusercontent.com/fixture/flask-skills/main/skills/flask/SKILL.md"))
        with self.assertRaises(ValueError):
            transport.get_json("https://example.invalid/")
        with self.assertRaises(FileNotFoundError):
            transport.get_bytes("https://raw.githubusercontent.com/fixture/flask-skills/main/skills/other/SKILL.md")

    def test_mock_is_generic_and_measured_as_bytes(self):
        provider = MockPlanner()
        req = SemanticQueryRequest("整理日期数据", (), (), (), "", 80, 100)
        self.assertEqual(provider.suggest_query(req), "data analysis")
        self.assertEqual(provider.calls, 1)
        self.assertGreater(provider.input_bytes, 0)
        self.assertEqual(provider.output_bytes, len("data analysis"))
        self.assertEqual(p95(list(range(1,21))), 19)
        self.assertIsNone(p95([]))
