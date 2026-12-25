"""Benign local/fixture regressions for built-in Chinese engineering phrases."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from skillguard.bilingual_dict import extract_zh_tech_expansions, translate_zh_to_english_query
from skillguard.http_client import RequestBudget
from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer
from skillguard.online_discovery import OnlineSkillSearcher, build_github_queries
from skillguard.query_planner import build_query_plan
from test_v150_workbuddy_e2e_gate import document

NAME = "mapleheat"
TOPIC = "Heatmap data visualization"
REQUEST = "想画一个热力图"
PREFIX = "skills/mapleheat"
REPO = "fixture/mapleheat-skills"


class ChineseDocumentationTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for _p in (
            patch("skillguard.bilingual_dict.load_cedict", return_value={}),
            patch("skillguard.online_discovery._probe_github_token", return_value=None),
            patch("skillguard.retriever.get_bge_encoder", return_value=None),
        ):
            _p.start()
            self.addCleanup(_p.stop)
        self.calls = []
        self.queries = []

    def test_builtin_exact_tech_phrases_without_optional_dictionary(self):
        examples = {"想画热力图": "heatmap", "绘制等高线图": "contour-plot",
                    "计算移动平均": "moving-average", "创建邻接矩阵": "adjacency-matrix",
                    "编辑文档导航": "documentation-navigation", "整理代码单元格": "code-cell"}
        for task, term in examples.items():
            with self.subTest(task=task):
                _, pairs = translate_zh_to_english_query(task)
                glossary = set(t for _, words in pairs for t in words)
                self.assertIn(term, glossary)
                self.assertTrue(any(term in q.split() for q in build_github_queries(task)))
                self.assertIn(term, build_query_plan(task).concepts)
        self.assertEqual(extract_zh_tech_expansions("单纯的图和颜色"), [])

    def test_untranslated_unknown_ascii_and_explicit_keywords_remain_required(self):
        english, pairs = translate_zh_to_english_query("MeridianAPI 热力图")
        self.assertIn("MeridianAPI", english.split())
        self.assertEqual(pairs, [("热力图", ["heatmap"])])
        plan = build_query_plan("MeridianAPI 热力图", ("FolioKit",))
        self.assertIn("meridianapi", plan.required_entities)
        self.assertIn("foliokit", plan.required_entities)
        self.assertFalse(plan.accepts("Heatmap data visualization"))
        self.assertTrue(any("meridianapi" in q.split() for q in build_github_queries("MeridianAPI 热力图")))
        self.assertEqual(translate_zh_to_english_query("星砂记事"), ("星砂记事", []))

    def manager(self, *, online=False):
        def github(url):
            self.calls.append(url)
            u = urlsplit(url)
            if u.netloc != "api.github.com":
                raise ValueError("Unexpected fixture endpoint")
            if u.path == "/search/repositories":
                query = parse_qs(u.query)["q"][0]
                self.queries.append(query)
                return {"items": [{"full_name": REPO, "description": TOPIC, "default_branch": "main"}]
                        if online and "heatmap" in query.split() else []}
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

    def test_local_chinese_request_and_out_of_corpus_abstention(self):
        server = SkillGuardMCPServer(self.manager())
        result = self.resolve(server, REQUEST, enable_online_search=False)
        self.assertEqual(result["status"], "resolved_local", result)
        self.assertEqual(result["selected"]["logical_name"], NAME)
        self.assertIn(result["selected"]["quality_tier"], ("A", "B"))
        for outside in ("MeridianAPI 热力图", "想画一个热力图", "星砂记事"):
            with self.subTest(outside=outside):
                flags = {"keywords": ["FolioKit"]} if outside == REQUEST else {}
                other = self.resolve(server, outside, enable_online_search=False, **flags)
                self.assertIsNone(other["selected"])
                self.assertEqual(other["decision"]["content"], "not_returned")
        self.assertEqual(self.calls, [])

    def test_fixture_online_chinese_request_and_explicit_entity_abstention(self):
        server = SkillGuardMCPServer(self.manager(online=True))
        result = self.resolve(server, REQUEST)
        self.assertEqual(result["status"], "resolved_online_vetted", result)
        self.assertEqual(result["selected"]["logical_name"], NAME)
        self.assertTrue(result["selected"]["brief"]["allowed"])
        self.assertTrue(any("heatmap" in q.split() for q in self.queries))
        other = self.resolve(server, "MeridianAPI 热力图")
        self.assertIsNone(other["selected"])
        self.assertEqual(other["decision"]["content"], "not_returned")
