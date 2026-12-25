"""Public form labels for already-assessed ordinary local documentation."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from skillguard.engine import assess_skill
from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer, project_prompt_safe_result

DOC = """---
name: {name}
description: {topic} for a monthly spreadsheet report
---
# Spreadsheet report
Read [reconciliation notes](references/reconciliation.md) for further detail.
## Checklist
- Retain the original source workbook.
- Compare monthly totals and check the expected month labels.
- Record adjustments in a separate reconciliation worksheet.
## Limitations
Do not mix currencies in a total.
"""
EXAMPLE = """
## Example
~~~python
months = ["January", "February"]
assert len(months) == 2
~~~
"""


class DocumentTypeTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for _p in (
            patch("skillguard.retriever.get_bge_encoder", return_value=None),
            patch("skillguard.context_trimmer.get_bge_encoder", return_value=None),
            patch("skillguard.online_discovery._probe_github_token", return_value=None),
        ):
            _p.start()
            self.addCleanup(_p.stop)
        self.manager = SkillLibraryManager(self.root / "home", extra_dirs=[])
        self.addCleanup(self.manager.invalidate_cache)
        self.server = SkillGuardMCPServer(self.manager)

    def package(self, name, topic, *, example=False, bundled=False):
        path = self.manager.library_dir / name
        path.mkdir(parents=True)
        body = DOC.format(name=name, topic=topic)
        if example:
            body = body.replace("Read [reconciliation notes](references/reconciliation.md) for further detail.\n", "") + EXAMPLE
        else:
            (path / "references").mkdir()
            (path / "references" / "reconciliation.md").write_bytes(b"Compare the monthly row totals.\n")
        if bundled:
            (path / "scripts").mkdir()
            (path / "scripts" / "labels.py").write_bytes(b'print("January February")\n')
            body += "\nUse the local [labels example](scripts/labels.py).\n"
        (path / "SKILL.md").write_bytes(body.encode("utf-8"))
        return path

    def resolve(self, query):
        return self.server._call_tool("resolve_skill_for_task", {
            "task": query, "enable_online_search": False, "token_budget": 500,
        })

    def test_knowledge_reference_selected(self):
        path = self.package("excel-checklist", "Excel monthly reconciliation checklist")
        assessment = assess_skill(path, enable_semantic_views=False)
        result = self.resolve("Excel monthly reconciliation checklist")
        self.assertEqual(result["status"], "resolved_local")
        row = result["selected"]
        self.assertEqual(row["documentation_form"], "knowledge_reference")
        self.assertEqual(row["quality_tier"], assessment["quality_tier"])
        self.assertEqual(row["quality_tier"], "B")
        self.assertEqual(row["substance_score"], assessment["quality_grade"]["substance_score"])
        self.assertTrue(row["brief"]["allowed"])
        self.assertEqual(result["decision"]["execution"], "not_performed")

    def test_example_reference_is_not_execution(self):
        path = self.package("excel-example", "Excel example monthly workbook", example=True)
        result = self.resolve("Excel example monthly workbook")
        self.assertEqual(result["selected"]["documentation_form"], "example_reference")
        inspected = self.server._call_tool("inspect_skill", {"path_or_url": str(path), "enable_semantic_views": False})
        self.assertEqual(inspected["documentation_form"], "example_reference")
        self.assertEqual(inspected["execution_evidence"], "not_observed")
        self.assertEqual(result["selected"]["quality_tier"], "B")
        self.assertEqual(result["decision"]["execution"], "not_performed")

    def test_bundled_implementation_only_describes_static_artifact(self):
        path = self.package("excel-labels", "Excel month labels worksheet", bundled=True)
        inspected = self.server._call_tool("inspect_skill", {"path_or_url": str(path), "enable_semantic_views": False})
        self.assertEqual(inspected["documentation_form"], "bundled_implementation")
        self.assertEqual(inspected["execution_evidence"], "not_observed")
        self.assertEqual(self.resolve("Excel month labels worksheet")["selected"]["documentation_form"], "bundled_implementation")

    def test_alternative_forms_are_projected(self):
        roots = []
        for name, instruction, labels in (
            ("excel-flowers", "Sort the sample by color. Keep the header bold and copy only the two sample labels.", ["rose", "lime"]),
            ("excel-garden", "Group the sample by date. Shade the cells lightly and compare all the input labels.", ["seed", "lily"]),
        ):
            path = self.root / name
            path.mkdir()
            roots.append(path)
            (path / "SKILL.md").write_bytes((
                f"---\nname: {name}\ndescription: Excel workbook formatting for simple office records.\n---\n"
                f"# Excel workbook formatting\n## Usage\n{instruction}\n"
                f"## Example\n~~~python\nexpected = {labels!r}\nassert len(expected) == 2\n~~~\n"
                "## Verification\nCompare the rows with the expected workbook.\n"
            ).encode("utf-8"))
        manager = SkillLibraryManager(self.root / "alternate-home", extra_dirs=roots)
        self.addCleanup(manager.invalidate_cache)
        result = SkillGuardMCPServer(manager)._call_tool("resolve_skill_for_task", {
            "task": "Excel workbook formatting", "enable_online_search": False,
        })
        self.assertEqual(result["status"], "resolved_local")
        rows = [result["selected"], *result["alternatives"]]
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["documentation_form"] == "example_reference" for row in rows))
        self.assertTrue(all(row["quality_tier"] == "B" for row in rows))

    def test_feedback_does_not_change_form_or_authorize(self):
        self.package("excel-example", "Excel example monthly workbook", example=True)
        first = self.resolve("Excel example monthly workbook")["selected"]
        for _ in range(2):
            feedback = self.server._call_tool("record_skill_outcome", {"skill_name": "excel-example", "verdict": "PASS"})
            self.assertEqual(feedback["new_quality_tier"], "B")
            self.assertEqual(feedback["execution_evidence"], "not_observed")
        again = self.resolve("Excel example monthly workbook")["selected"]
        self.assertEqual(again, first)
        self.server._call_tool("record_skill_outcome", {"skill_name": "excel-example", "verdict": "FAIL"})
        self.assertIsNone(self.resolve("Excel example monthly workbook")["selected"])

    def test_pending_and_low_substance_have_no_form_claim(self):
        path = self.manager.library_dir / "excel-note"
        path.mkdir()
        (path / "SKILL.md").write_bytes(b"---\nname: excel-note\ndescription: Excel monthly notes.\n---\n# General note\nUse the workbook for records.\n")
        inspected = self.server._call_tool("inspect_skill", {"path_or_url": str(path), "enable_semantic_views": False})
        self.assertEqual(inspected["documentation_form"], "not_determined")
        self.assertIsNone(self.resolve("Excel monthly notes")["selected"])
        with patch.object(self.manager.searcher, "search_offline_snapshot", return_value={"candidates": [
            {"path": "monthly-example", "requires_fetch": True},
        ]}):
            snapshot = self.resolve("Excel monthly notes")["offline_snapshot_candidates"][0]
        self.assertNotIn("documentation_form", snapshot)

    def test_closed_label_projection_for_ordinary_unknown_value(self):
        projected = project_prompt_safe_result({"selected": {"quality_tier": "B", "documentation_form": "other form"}})
        self.assertNotIn("documentation_form", projected["selected"])


if __name__ == "__main__":
    unittest.main()
