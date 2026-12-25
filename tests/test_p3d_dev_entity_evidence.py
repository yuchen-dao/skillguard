"""Ordinary isolated tests of the aggregate, evaluation-only Dev analyzer."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.analyze_dev_entity_evidence import read_dev_replay, summarize_dev_evidence


def doc(id="mapleformat"):
    return {"split": "dev", "id": id, "placement": "local", "description": "Mapleformat table formatting",
            "body": "# Mapleformat\nFormat a table with uniform spacing.\n"}


def task(id, query):
    return {"split": "dev", "case_id": id, "track": "local", "query": query}


def row(id, mode="mode0", *, top1=False, shortlist=False, eligible=True, expected="resolved"):
    return {"type": "case", "split": "dev", "case_id": id, "mode": mode, "track": "local", "expected": expected,
            "stages": {"assessment_ab_without_review": eligible, "ranker_shortlist": shortlist},
            "public_score": {"top1": top1, "hit_at_5": top1},
            "assessment_observations": {"local:mapleformat": [["B" if eligible else "C", "explicitly_empty"]]}}


class DevEntityEvidenceTests(unittest.TestCase):
    def test_separates_explicit_evidence_from_shortlist_and_selection(self):
        tasks = [task("miss", "Mapleformat rectangle"), task("match", "Mapleformat table"),
                 task("hit", "Mapleformat spacing"), task("below", "Mapleformat spacing")]
        rows = [row("miss"), row("match"), row("hit", top1=True, shortlist=True), row("below", eligible=False)]
        result = summarize_dev_evidence([doc()], tasks, rows)
        counts = result["by_mode"]["mode0"]
        self.assertEqual(counts["positive_rows"], 4)
        self.assertEqual(counts["ab_observed"], 3)
        self.assertEqual(counts["ab_observed_top1"], 1)
        self.assertEqual(counts["ab_missed_top1"], 2)
        self.assertEqual(counts["missed_explicit_fixture_no_match"], 1)
        self.assertEqual(counts["missed_explicit_fixture_match_not_shortlisted"], 1)
        self.assertEqual(counts["missed_target_shortlisted"], 0)
        payload = json.dumps(result)
        for private in ("Mapleformat", "rectangle", doc()["body"], '"miss"', '"below"'):
            self.assertNotIn(private, payload)

    def test_nonpositive_and_nonexplicit_plans_are_separate(self):
        tasks = [task("no-entity", "table chart"), task("negative", "Mapleformat"), task("fault", "Mapleformat")]
        rows = [row("no-entity"), row("negative", expected="abstain"), row("fault", expected="unavailable")]
        counts = summarize_dev_evidence([doc()], tasks, rows)["by_mode"]["mode0"]
        self.assertEqual(counts["positive_rows"], 1)
        self.assertEqual(counts["ab_without_explicit_plan"], 1)
        self.assertEqual(counts["missed_without_explicit_plan"], 1)
        self.assertEqual(counts["missed_explicit_fixture_match"], 0)
        self.assertEqual(counts["missed_explicit_fixture_no_match"], 0)

    def test_rejects_incomplete_or_mixed_replay(self):
        tasks = [task("one", "Mapleformat table")]
        hashes = {"corpus.json": "fixture", "tasks.json": "fixture", "gold.json": "fixture"}
        meta = {"type": "metadata", "version": 1, "split": "dev", "mode": "both", "data_sha256": hashes,
                "expected_rows": 2, "observation": "cold_synthetic_fixture_only", "real_network_tested": False,
                "real_model_tested": False, "skill_execution_tested": False}
        summary = {"type": "summary", "completed_rows": 2}
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "replay.jsonl"
            def save(records):
                path.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")
            valid = [meta, row("one"), row("one", mode="mock"), summary]
            save(valid)
            self.assertEqual(len(read_dev_replay(path, tasks, hashes)), 2)
            for invalid in ([meta, row("one"), summary], [meta, row("one"), row("one"), summary],
                            [meta, row("one"), {**row("one", mode="mock"), "split": "holdout"}, summary]):
                save(invalid)
                with self.assertRaises(ValueError):
                    read_dev_replay(path, tasks, hashes)
            save(valid)
            with self.assertRaises(ValueError):
                read_dev_replay(path, tasks, {**hashes, "corpus.json": "different"})

    def test_rejects_unrecognized_or_inconsistent_assessment(self):
        tasks = [task("one", "Mapleformat table")]
        missing = {**row("one"), "assessment_observations": {"local:other": [["B", "explicitly_empty"]]}}
        with self.assertRaises(ValueError):
            summarize_dev_evidence([doc()], tasks, [missing])
        wrong_stage = {**row("one"), "stages": {"assessment_ab_without_review": False, "ranker_shortlist": False}}
        with self.assertRaises(ValueError):
            summarize_dev_evidence([doc()], tasks, [wrong_stage])
