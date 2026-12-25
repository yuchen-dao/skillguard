"""Ordinary local spreadsheet documentation slicing, after the existing audit."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from skillguard.context_trimmer import build_token_efficient_brief
from skillguard.engine import assess_skill
from skillguard.library_manager import SkillLibraryManager


OVERVIEW = " ".join(
    f"The monthly sales overview for branch {branch} describes how the workbook can be read alongside the branch opening calendar. "
    "The monthly sales report design includes a clearly described reporting period."
    for branch in ("Oak", "Alder", "Birch", "Ash", "Willow", "Lime", "Cedar", "Maple")
)
WORKFLOW = " ".join(
    f"For {month}, select the original records sheet and retain the headers when recording the monthly sales totals. "
    "Sort the transaction rows by date and record returned purchases separately, then sum the completed transactions for each shop."
    for month in ("January", "February", "March", "April", "May", "June", "July", "August")
)
CHECKLIST = """- Keep a reconciliation worksheet.
- Compare the row count against the source records.
- Keep refunded and completed rows separate."""
GOTCHA = "A blank month cell means that the date has not been recorded."


class DocumentationSlicingTests(unittest.TestCase):
    def setUp(self):
        tm = TemporaryDirectory()
        self.addCleanup(tm.cleanup)
        self.temp = Path(tm.name)
        for _p in (
            patch("skillguard.context_trimmer.get_bge_encoder", return_value=None),
            patch("skillguard.retriever.get_bge_encoder", return_value=None),
            patch("skillguard.online_discovery._probe_github_token", return_value=None),
        ):
            _p.start()
            self.addCleanup(_p.stop)

    def package(self, root=None, *, overview_only=False, chinese_check=False, small=False):
        p = (root or self.temp) / "spreadsheet-notes"
        p.mkdir(parents=True)
        (p / "references").mkdir()
        (p / "references" / "reconciliation.md").write_bytes(
            b"# Reconciliation notes\nUse a separate worksheet to record excluded rows and currency.\n"
        )
        preamble = """---
name: spreadsheet-notes
description: Spreadsheet monthly sales report notes and example
---
# Guide
Read [reconciliation notes](references/reconciliation.md) for a companion reference.
"""
        ov = ("Northfield collection overview. " + OVERVIEW) if overview_only else OVERVIEW
        check_heading = "清单" if chinese_check else "Checklist"
        body = f"""
## Overview
{ov}

## Monthly sales workflow
{WORKFLOW}

## {check_heading}
{CHECKLIST}

## Limitations
Do not mix currencies in the same total.

## Examples
| Shop | Month | Total |
| --- | --- | --- |
| Birch | March | 410 |
| Oak | March | 350 |

## Gotchas
{GOTCHA}

## Background
{OVERVIEW}
"""
        if small:
            body = f"\n## {check_heading}\n{CHECKLIST}\n"
        (p / "SKILL.md").write_bytes((preamble + body).encode("utf-8"))
        return p

    def brief(self, p, task):
        assessment = assess_skill(p)
        self.assertEqual(assessment["quality_tier"], "B")
        self.assertFalse(assessment["review_reasons"])
        with patch("skillguard.context_trimmer.get_bge_encoder", return_value=None):
            result = build_token_efficient_brief(p, assessment, task=task, token_budget=500)
        self.assertTrue(result["allowed"])
        self.assertTrue(result["sliced"])
        self.assertLessEqual(result["injected_tokens"], 500)
        self.assertEqual(result["quality_tier"], assessment["quality_tier"])
        self.assertIn(CHECKLIST, result["brief_markdown"])
        self.assertIn(GOTCHA, result["brief_markdown"])
        return result

    def test_query_workflow_preserves_complete_check_and_tail(self):
        result = self.brief(self.package(), "monthly sales spreadsheet workflow")
        self.assertIn("## Monthly sales workflow\n", result["brief_markdown"])
        self.assertIn("For January,", result["brief_markdown"])
        self.assertIn("Background", result["omitted_sections"])
        self.assertNotIn("## Background\n", result["brief_markdown"])

    def test_only_background_hits_keeps_query_content_and_check(self):
        result = self.brief(self.package(overview_only=True), "Northfield")
        self.assertIn("Northfield collection overview.", result["brief_markdown"])
        self.assertIn("## Overview\n", result["brief_markdown"])

    def test_chinese_check_heading(self):
        result = self.brief(self.package(chinese_check=True), "monthly sales spreadsheet workflow")
        self.assertIn("## 清单\n", result["brief_markdown"])

    def test_small_doc_passthrough_and_audit_hash_still_required(self):
        p = self.package(small=True)
        assessment = assess_skill(p)
        self.assertFalse(assessment["review_reasons"])
        result = build_token_efficient_brief(p, assessment, task="spreadsheet report", token_budget=500)
        self.assertTrue(result["allowed"])
        self.assertFalse(result["sliced"])
        self.assertEqual(result["brief_markdown"], (p / "SKILL.md").read_text(encoding="utf-8"))
        (p / "SKILL.md").write_bytes(b"# Revised ordinary document\n")
        with self.assertRaises(ValueError):
            build_token_efficient_brief(p, assessment, task="spreadsheet report")

    def test_public_local_resolve_preserves_existing_grade(self):
        manager = SkillLibraryManager(self.temp / "state", extra_dirs=())
        self.addCleanup(manager.invalidate_cache)
        p = self.package(manager.library_dir)
        report = assess_skill(p)
        self.assertEqual(report["quality_tier"], "B")
        result = manager.resolve_for_task(
            "spreadsheet monthly sales report", enable_online_search=False, token_budget=500
        )
        self.assertEqual(result["status"], "resolved_local", result.get("status"))
        selected = result["selected"]
        self.assertEqual(selected["quality_tier"], report["quality_tier"])
        self.assertIn(CHECKLIST, selected["brief"]["brief_markdown"])
        self.assertIn(GOTCHA, selected["brief"]["brief_markdown"])
        self.assertLessEqual(selected["brief"]["injected_tokens"], 500)


if __name__ == "__main__":
    unittest.main()
