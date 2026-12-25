"""Benign regression coverage for documentation request framing and result labels."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from skillguard.http_client import RequestBudget
from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer
from skillguard.online_discovery import OnlineSkillSearcher
from skillguard.query_planner import build_query_plan
from test_v150_workbuddy_e2e_gate import document

TOPIC = "Mapleformat table formatting"
REQUEST = "Could you please show me how to use Mapleformat table formatting"
NAME = "mapleformat"
PREFIX = "skills/mapleformat"
REPO = "fixture/mapleformat-skills"


class DocRoutingTests(unittest.TestCase):
    def test_conversational_frames_preserve_topic_and_keywords(self):
        bare = build_query_plan("use Mapleformat table formatting")
        for request in (REQUEST, "I would like to use Mapleformat table formatting",
                        "Would you please help me with use Mapleformat table formatting",
                        "Can you tell me how to use Mapleformat table formatting"):
            with self.subTest(request=request):
                self.assertEqual(build_query_plan(request), bare)
                self.assertIn("mapleformat", build_query_plan(request).required_entities)
                self.assertIn("meridian", build_query_plan(request, ("meridian",)).required_entities)

    def test_standalone_words_and_quoted_terms_remain_explicit(self):
        self.assertIn("would", build_query_plan("would Mapleformat").required_entities)
        self.assertIn("would", build_query_plan('"would" Mapleformat').required_entities)
        self.assertIn("would", build_query_plan(REQUEST, ("would",)).required_entities)
        self.assertIn("could", build_query_plan("Could you show me how to create a file").required_entities)
        plan = build_query_plan(REQUEST + " Meridian")
        self.assertIn("meridian", plan.required_entities)
        self.assertFalse(plan.accepts("Mapleformat table formatting"))

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for _p in (
            patch("skillguard.online_discovery._probe_github_token", return_value=None),
            patch("skillguard.retriever.get_bge_encoder", return_value=None),
        ):
            _p.start()
            self.addCleanup(_p.stop)
        self.calls = []

    def manager(self, *, online=False):
        def github(url):
            self.calls.append(url)
            u = urlsplit(url)
            if u.netloc != "api.github.com":
                raise ValueError("Unexpected fixture endpoint")
            if u.path == "/search/repositories":
                query = parse_qs(u.query)["q"][0]
                return {"items": [{"full_name": REPO, "description": TOPIC, "default_branch": "main"}]
                        if online and NAME in query else []}
            if f"/{REPO}/" not in url:
                raise FileNotFoundError(url)
            if "/git/trees/" not in url:
                return {"default_branch": "main", "sha": "a" * 40}
            scoped = ":" in url.split("/git/trees/")[1]
            return {"tree": [{"type": "blob", "path": "SKILL.md" if scoped else PREFIX + "/SKILL.md"}],
                    "commit_sha": "a" * 40, "truncated": False}

        def raw(url):
            self.calls.append(url)
            if online and f"/{REPO}/" in url and url.endswith(PREFIX + "/SKILL.md"):
                return document(NAME, TOPIC)
            raise FileNotFoundError(url)

        searcher = OnlineSkillSearcher(self.root / "quarantine", hubs=(), http_get_json=github,
                                       http_get_bytes=raw, budget=RequestBudget(max_core_requests=5))
        manager = SkillLibraryManager(self.root, searcher=searcher, extra_dirs=())
        self.addCleanup(manager.invalidate_cache)
        if not online:
            folder = manager.library_dir / NAME
            folder.mkdir()
            (folder / "SKILL.md").write_bytes(document(NAME, TOPIC))
        return manager

    @staticmethod
    def resolve(server, task, **flags):
        reply = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "resolve_skill_for_task", "arguments": {"task": task, **flags}}})
        return json.loads(reply["result"]["content"][0]["text"])

    def test_local_conversational_request_matches_bare_topic(self):
        server = SkillGuardMCPServer(self.manager())
        bare = self.resolve(server, TOPIC, enable_online_search=False)
        self.assertEqual(bare["status"], "resolved_local")
        for task in (REQUEST, "I would like to use Mapleformat table formatting"):
            result = self.resolve(server, task, enable_online_search=False)
            self.assertEqual(result["status"], "resolved_local", result)
            self.assertEqual(result["selected"]["logical_name"], NAME)
            self.assertEqual(result["selected"]["quality_tier"], bare["selected"]["quality_tier"])
        missing = self.resolve(server, REQUEST + " Meridian", enable_online_search=False)
        self.assertIsNone(missing["selected"])
        self.assertEqual(self.calls, [])

    def test_online_vetted_result_reports_logical_name(self):
        server = SkillGuardMCPServer(self.manager(online=True))
        result = self.resolve(server, TOPIC)
        self.assertEqual(result["status"], "resolved_online_vetted", result)
        self.assertEqual(result["selected"]["logical_name"], NAME)
        self.assertTrue(result["selected"]["brief"]["allowed"])
        self.assertTrue(result["selected"]["source_url"].endswith("/" + PREFIX))
