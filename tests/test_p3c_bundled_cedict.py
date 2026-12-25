"""Checks for the pinned, user-supplied data snapshot; no network or skill execution."""
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
import io
import json
import unittest
from unittest.mock import patch

from skillguard.bilingual_dict import cedict_status, resolve_cedict_path, translate_zh_terms, translate_zh_to_english_query
from skillguard.cedict_asset import CEDICT_FILENAME, import_dictionary, manifest_path
from skillguard.cli import main
from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer
from skillguard.query_planner import build_query_plan
from test_local_route_index import write_skill


class BundledDictionaryTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for mocker in (patch.dict("os.environ", {"HOME": str(self.root), "USERPROFILE": str(self.root),
                                                "SKILLGUARD_HOME": str(self.root / "sg-home"),
                                                "SKILLGUARD_MODEL_DIR": str(self.root / "absent"),
                                                "SKILLGUARD_EXTRA_DIRS": ""}),
                       patch("skillguard.online_discovery._probe_github_token", return_value=None),
                       patch("skillguard.retriever.get_bge_encoder", return_value=None)):
            mocker.start()
            self.addCleanup(mocker.stop)

    def test_bundled_asset_and_cli_doctor(self):
        path = resolve_cedict_path()
        expected = Path(__file__).resolve().parent.parent / "skillguard" / "_assets" / "data" / CEDICT_FILENAME
        self.assertEqual(path, expected)
        self.assertTrue(manifest_path(path).is_file())
        status = cedict_status()
        self.assertEqual(status["status"], "ready_imported")
        self.assertTrue(status["ready"])
        self.assertEqual(status["entry_count"], 125640)
        self.assertEqual(status["upstream_headers"]["entries"], "125640")
        self.assertEqual(status["upstream_headers"]["date"], "2026-12-24T09:06:28Z")
        self.assertEqual(status["license"], "CC-BY-SA-4.0")
        self.assertEqual(status["provenance"], "user_supplied_not_authenticated")
        self.assertEqual(status["source_file_sha256"], "a4e43e836ea5a04da40323a47e4efa67e2f0003d3302bb11f0905b54d80869fc")
        self.assertEqual(status["file_sha256"], "05e57f410734c0e1f149c9af65cea86e25d69e5e9e5699a621bc06a595703aad")
        self.assertEqual(status["content_sha256"], "73abb1a85a39eebd0ea05bc1fdd3eac48aeeb4db4fd1a12b74242cb885807bb0")
        self.assertEqual(status["usable_headword_count"], 187807)
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["doctor"]), 0)
        self.assertEqual(json.loads(out.getvalue())["cedict"], status)

    def test_explicit_local_dictionary_override_precedes_bundle(self):
        bundled = resolve_cedict_path()
        self.assertNotEqual(bundled.parent, self.root / "absent")
        fixture = self.root / "fixture-only.txt"
        fixture.write_text("古典 古典 [gu3 dian3] /classical/\n", encoding="utf-8", newline="\n")
        local = import_dictionary(fixture, self.root / "absent", data_version="test-only")
        self.assertEqual(resolve_cedict_path().resolve(), Path(local["path"]).resolve())
        self.assertEqual(cedict_status()["entry_count"], 1)
        self.assertEqual(translate_zh_terms("古典"), [("古典", ["classical"])])

    def test_ordinary_gloss_and_explicit_entity_contract(self):
        self.assertEqual(translate_zh_terms("水彩画"), [("水彩画", ["watercolor", "aquarelle"])])
        self.assertIn("pottery", dict(translate_zh_terms("陶瓷"))["陶瓷"])
        self.assertEqual(translate_zh_terms("浏览器测试"), [("浏览器", ["browser"]), ("测试", ["test", "testing"])])
        plan = build_query_plan("使用 Mapleformat 水彩画", ("Meridian",), translate=translate_zh_to_english_query)
        self.assertIn("mapleformat", plan.required_entities)
        self.assertIn("meridian", plan.required_entities)
        self.assertFalse(plan.accepts("Mapleformat watercolor"))

    def test_public_retrieval_preserves_weak_only_limitation(self):
        mgr = SkillLibraryManager(self.root / "sg-home")
        self.addCleanup(mgr.invalidate_cache)
        write_skill(mgr.library_dir / "watercolor-note", "watercolor-note", "Watercolor painting composition")
        server = SkillGuardMCPServer(mgr)
        def resolve(text):
            msg = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "resolve_skill_for_task", "arguments": {"task": text, "enable_online_search": False}}})
            return json.loads(msg["result"]["content"][0]["text"])
        explicit = resolve("watercolor painting composition")
        self.assertEqual(explicit["status"], "resolved_local")
        self.assertEqual(explicit["selected"]["logical_name"], "watercolor-note")
        translated = resolve("水彩画")
        self.assertIsNone(translated["selected"])
