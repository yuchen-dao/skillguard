"""Benign local editorial examples. No remote fixtures or executable documents."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from skillguard.cli import main
from skillguard.document_review import MAX_DOCUMENT_BYTES, review_document, review_document_text
from skillguard.quality_grader import grade_intrinsic_quality
from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer

ENGLISH = """# Monthly book club notes

## Scope
A short reference for a volunteer summarizing a monthly book club meeting.
It applies to meetings with a shared reading list and a named volunteer recorder.

## Workflow
- Collect book titles and author names from the reading list.
- Group discussion notes by book rather than by speaker.
- Write a separate paragraph for each proposed next meeting topic.

## Example
For example, two comments on the same novel can share one paragraph without changing their meaning.

## Verification
Check whether the summary includes every book discussed and the agreed next meeting date.
Confirm that each paragraph is accurate against the original notes.

## Limitations
This format is not suitable for formal minutes requiring a different approval process.
"""

CHINESE = """# 社区读书会记录规范

## 适用范围
本文适用于每月一次的普通成员读书会记录，不涉及正式会议纪要。

## 流程
- 根据阅读清单整理书名和作者。
- 将同一本书的讨论整理为一个独立段落。
- 把成员推荐的下一期主题单独列出。

## 示例
例如，两位成员讨论同一本小说时，可将相关内容整理到同一段。

## 复核
核对总结是否包含每本讨论过的书和约定的下一次活动日期。

## 局限
不适用于需要单独批准流程的正式会议文件。
"""

NARRATIVE = """A weekend garden diary applies to small household gardens with seasonal plants.
Because plants grow at different rates, compare changes for the same species over time rather than comparing different species.
For example, record the first blossom on the pear tree and do not merge this observation with the apple tree record.
Check whether every recorded observation has a corresponding date and location in the diary.
This method is not suitable for estimating the yield of a commercial orchard.
"""

FLUFF = """# The ultimate meeting experience
Our wonderful approach helps everyone create outstanding work.
Enjoy better outcomes with this remarkable and fantastic experience.
Your team can achieve excellent results and great success.
"""


class DocumentReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def file(self, body: str, name: str = "reference.md") -> Path:
        path = self.root / name
        path.write_bytes(body.encode("utf-8"))
        return path

    @staticmethod
    def cli(path: Path, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["review-document", str(path), *args])
        return rc, buf.getvalue()

    def test_workflow_examples_and_checklist_in_both_languages(self):
        for source in (ENGLISH, CHINESE):
            with self.subTest(source=source[:8]):
                ret = review_document(self.file(source))
                self.assertEqual(ret["status"], "reviewed")
                self.assertEqual(ret["classification"], "potentially_substantive")
                self.assertTrue({"scope", "procedure", "examples", "verification", "limitations"}
                                <= set(ret["observed_dimensions"]))
                self.assertIs(ret["advisory_only"], True)
                self.assertEqual(ret["authorization"], "not_evaluated")

    def test_unstructured_knowledge_document(self):
        ret = review_document_text(NARRATIVE)
        self.assertEqual(ret["classification"], "potentially_substantive")
        self.assertIn("explanation", ret["observed_dimensions"])
        self.assertIn("manually_verify_facts_and_applicability", ret["review_next"])

    def test_generic_prose_without_evidence(self):
        ret = review_document_text(FLUFF)
        self.assertEqual(ret["classification"], "insufficient_evidence")
        self.assertNotIn("procedure", ret["observed_dimensions"])
        self.assertIn("procedure", ret["review_next"])
        self.assertIn("verification", ret["review_next"])

    def test_repetition_and_empty_sections_are_not_substance(self):
        duplicate = "Every member can have a wonderful garden.\n" * 15
        ret = review_document_text("## Scope\n## Workflow\n## Examples\n## Verification\n" + duplicate)
        self.assertEqual(ret["classification"], "insufficient_evidence")
        self.assertIn("reduce_repetition", ret["review_next"])
        self.assertNotIn("procedure", ret["observed_dimensions"])

    def test_metadata_does_not_supply_body(self):
        ret = review_document_text("---\nname: example\ndescription: " + NARRATIVE.replace("\n", " ") + "\n---\n")
        self.assertEqual(ret["status"], "empty")
        self.assertEqual(review_document_text("---\nname: example")["status"], "not_applicable")

    def test_empty_missing_or_other_file_type(self):
        for path, status, reason in (
            (self.file("  \n"), "empty", "no_prose"),
            (self.root / "absent.md", "unavailable", "file_unavailable"),
            (self.file("Sample local text content.", "sample.csv"), "not_applicable", "unsupported_file_type"),
        ):
            with self.subTest(reason=reason):
                rc, body = self.cli(path, "--json")
                self.assertEqual(rc, 2)
                out = json.loads(body)
                self.assertEqual((out["status"], out["reason"]), (status, reason))
                self.assertEqual(out["classification"], "not_evaluated")
                self.assertIs(out["advisory_only"], True)

    def test_oversized_invalid_utf8_and_nonregular_are_unavailable(self):
        path = self.root / "large.md"
        path.write_bytes(b"x" * (MAX_DOCUMENT_BYTES + 1))
        self.assertEqual(review_document(path)["reason"], "document_too_large")
        path.write_bytes(b"\xff")
        self.assertEqual(review_document(path)["reason"], "invalid_text")
        path.unlink()
        path.mkdir()
        self.assertEqual(review_document(path)["reason"], "not_regular_file")

    def test_cli_has_fixed_summary_no_raw_text_or_side_effect(self):
        doc = self.file(ENGLISH)
        before = doc.read_bytes()
        # This explicit local CLI feature must not instantiate the library or
        # invoke the grading/inspection pipeline.
        with patch("skillguard.cli.SkillLibraryManager", side_effect=AssertionError("library called")), \
             patch("skillguard.cli.ProgressiveEvaluationPipeline", side_effect=AssertionError("pipeline called")):
            rc, body = self.cli(doc, "--json")
            self.assertEqual(rc, 0)
            review = json.loads(body)
            self.assertEqual(review["classification"], "potentially_substantive")
            self.assertNotIn(str(doc), body)
            self.assertNotIn("novel", body)
            self.assertNotIn("tier", review)
            self.assertEqual(review["authorization"], "not_evaluated")
            rc, text = self.cli(doc)
            self.assertEqual(rc, 0)
            self.assertIn("Advisory only", text)
        self.assertEqual(doc.read_bytes(), before)
        self.assertEqual(list(self.root.iterdir()), [doc])

    def test_text_review_has_no_effect_on_existing_grade(self):
        # Inert precomputed assessment summaries, not executable skill fixtures.
        report = {"context_profile": {"estimated_prompt_tokens": 140}, "evidence_capabilities": []}
        blocked = {**report, "review_reasons": ["review_required"]}
        before = (grade_intrinsic_quality(report), grade_intrinsic_quality(blocked))
        self.assertEqual((before[0]["tier"], before[1]["tier"]), ("C", "D"))
        self.assertEqual(review_document_text(ENGLISH)["classification"], "potentially_substantive")
        self.assertEqual((grade_intrinsic_quality(report), grade_intrinsic_quality(blocked)), before)

    def test_crlf_and_bom_input_same_structural_observations(self):
        ref = self.file(ENGLISH)
        expected = review_document(ref)
        ref.write_bytes(b"\xef\xbb\xbf" + ENGLISH.replace("\n", "\r\n").encode("utf-8"))
        self.assertEqual(review_document(ref), expected)


    def test_short_note_is_reviewed_but_not_certified(self):
        ret = review_document_text("Record local dates.")
        self.assertEqual((ret["status"], ret["classification"]), ("reviewed", "insufficient_evidence"))

    def test_operator_review_has_no_effect_on_public_admission(self):
        folder = self.root / "garden"
        folder.mkdir()
        doc = folder / "SKILL.md"
        doc.write_bytes(("---\nname: garden-diary\ndescription: Garden diary for seasonal plants.\n---\n" +
                         NARRATIVE).encode("utf-8"))
        with patch.dict("os.environ", {"SKILLGUARD_EXTRA_DIRS": ""}), \
             patch("skillguard.retriever.get_bge_encoder", return_value=None), \
             patch("skillguard.online_discovery._probe_github_token", return_value=None):
            manager = SkillLibraryManager(self.root / "home", extra_dirs=[folder])
            self.addCleanup(manager.invalidate_cache)
            server = SkillGuardMCPServer(manager)
            args = {"task": "Garden diary for seasonal plants", "enable_online_search": False}
            before = server._call_tool("resolve_skill_for_task", args)
            self.assertIsNone(before["selected"])
            self.assertEqual(before["status"], "no_local_match")
            self.assertEqual(json.loads(self.cli(doc, "--json")[1])["classification"], "potentially_substantive")
            self.assertEqual(server._call_tool("resolve_skill_for_task", args), before)
