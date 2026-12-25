"""Ordinary local documentation feedback must not be mistaken for execution."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from skillguard.engine import assess_skill
from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer
from skillguard.integrity import build_package_manifest, record_verified_provenance


DOC = """---
name: spreadsheet-example
description: Organize and compare monthly spreadsheet totals for a small sales report.
license: MIT
---
# Spreadsheet reporting
## Usage
Check the example labels and compare the totals for each month.
Use the expected row order when preparing the sample monthly spreadsheet.
## Example
```python
expected = ["January", "February"]
assert expected[0] == "January"
assert len(expected) == 2
```
## Reference Notes
The two month labels identify the expected rows in the local sample.
"""


class DocumentFeedbackTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / "home"
        no_bge = patch("skillguard.retriever.get_bge_encoder", return_value=None)
        no_bge.start()
        self.addCleanup(no_bge.stop)
        no_extra = patch.dict(os.environ, SKILLGUARD_EXTRA_DIRS="")
        no_extra.start()
        self.addCleanup(no_extra.stop)
        self.manager = SkillLibraryManager(self.home, extra_dirs=[])
        self.server = SkillGuardMCPServer(manager=self.manager)
        self.package = self.manager.library_dir / "spreadsheet-example"
        self.package.mkdir(parents=True)
        (self.package / "SKILL.md").write_bytes(DOC.encode("utf-8"))
        self.assertEqual(assess_skill(self.package)["quality_tier"], "B")

    def grade(self, manager=None):
        catalog = (manager or self.manager)._scan_local_roots()
        report = next(p["assessment"] for p in catalog["packages"] if p["path"] == "spreadsheet-example")
        return report["quality_grade"]

    def feedback(self, verdict, **kwargs):
        return self.server._call_tool("record_skill_outcome", {"skill_name": "spreadsheet-example", "verdict": verdict, **kwargs})

    def test_repeated_reported_pass_does_not_upgrade_document(self):
        (self.package / "notes.md").write_bytes(b"Comparing two ordinary month labels.\n")
        self.manager.invalidate_cache()
        initial = self.grade()
        self.assertEqual(initial["tier"], "B")
        for _ in range(10):
            out = self.feedback("PASS")
            self.assertEqual(out["new_quality_tier"], "B")
            self.assertEqual(out["task_outcome_evidence"], "reported_pass")
            self.assertEqual(out["execution_evidence"], "not_observed")
            self.assertEqual(out["evaluation_basis"], "static_intrinsic_only")
        out = self.feedback("PASS", task_gain_delta=8.5)
        self.assertEqual(out["new_quality_tier"], "B")
        self.assertEqual(self.grade(), initial)
        restarted = SkillLibraryManager(self.home, extra_dirs=[])
        self.assertEqual(self.grade(restarted), initial)

    def test_legacy_ledger_pass_does_not_upgrade_current_document(self):
        initial = self.grade()
        manifest_sha = build_package_manifest(self.package, strict=False)["manifest_sha256"]
        self.manager._save_ledger({"library/spreadsheet-example": {
            "verdict": "PASS", "task_gain_delta": 5.0,
            "verified_manifest_sha256": manifest_sha,
        }})
        restarted = SkillLibraryManager(self.home, extra_dirs=[])
        self.assertEqual(self.grade(restarted), initial)

    def test_negative_reported_outcomes_preserve_demotions(self):
        self.assertEqual(self.feedback("FAIL")["new_quality_tier"], "C")
        self.assertEqual(self.grade()["tier"], "C")
        self.assertEqual(self.feedback("FAIL", task_gain_delta=-3.0)["new_quality_tier"], "D")
        self.assertEqual(self.grade()["tier"], "D")

    def test_document_quarantine_does_not_promote_from_reported_pass(self):
        target = self.manager.quarantine_dir / "quarantine-doc"
        target.mkdir()
        (target / "SKILL.md").write_bytes(DOC.replace("spreadsheet-example", "quarantine-doc").encode("utf-8"))
        # A complete, ordinary fixture inventory; the existing integrity and
        # coverage checks remain active and no download is involved.
        manifest = build_package_manifest(target, strict=True)
        record_verified_provenance(self.manager.state_dir, "quarantine", "quarantine-doc", {
            "verified_manifest_sha256": manifest["manifest_sha256"],
            "inventory_complete": True,
            "enumeration_complete": True,
            "commit_bound": True,
            "commit_sha": "b" * 40,
            "remote_file_count": 1,
            "downloaded_file_count": 1,
            "skipped_files": [],
        })
        result = self.manager.record_outcome("quarantine-doc", verdict="PASS", root_id="quarantine")
        self.assertEqual(result["quality_tier"], "B")
        self.assertFalse(result["promoted"])
        self.assertIsNone(result["promoted_to_library"])
        self.assertEqual(result["task_outcome_evidence"], "not_recorded")
        self.assertTrue(target.is_dir())
        self.assertFalse((self.manager.library_dir / "quarantine-doc").exists())

    def test_low_substance_document_stays_below_b(self):
        (self.package / "SKILL.md").write_bytes(b"---\nname: spreadsheet-example\ndescription: General spreadsheet notes.\n---\n# General notes\nUse the spreadsheet for your records and check the data when ready.\n")
        self.manager.invalidate_cache()
        self.assertEqual(self.grade()["tier"], "C")
        self.assertEqual(self.feedback("PASS")["new_quality_tier"], "C")
        self.assertEqual(self.grade()["tier"], "C")

    def test_standalone_positive_feedback_keeps_static_basis(self):
        source = self.root / "spreadsheet-example.md"
        source.write_bytes(DOC.encode("utf-8"))
        base = assess_skill(source)
        result = assess_skill(source, empirical_eval={"verdict": "PASS", "task_gain_delta": 5.0})
        self.assertEqual(result["quality_grade"], base["quality_grade"])
        self.assertEqual(result["decisions"]["adoption"], "insufficient_evidence")


if __name__ == "__main__":
    unittest.main()
