"""P1-C benign local planner and simulated GitHub interface assertions."""
from dataclasses import fields
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from skillguard.http_client import RequestBudget
from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer, project_prompt_safe_result
from skillguard.online_discovery import OnlineSkillSearcher
from skillguard.semantic_provider import SemanticPlanner, SemanticQueryRequest
from test_v150_workbuddy_e2e_gate import document

SHA = "a" * 40
TASK = "Playwright browser testing automation"
HINT = "visual regression"


class MockPlanner:
    def __init__(self, value=HINT):
        self.value = value
        self.calls = []

    def suggest_query(self, request):
        self.calls.append(request)
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


class SemanticPlannerTests(unittest.TestCase):
    @staticmethod
    def propose(planner, **kwargs):
        opts = dict(task=TASK, keywords=(), required_entities=("playwright",),
                    alternatives=(), primary_anchor="playwright", remaining_ms=700)
        opts.update(kwargs)
        return planner.propose(**opts)

    def test_cache_scoped_to_task_constraints_and_provider_instance(self):
        mock = MockPlanner()
        planner = SemanticPlanner(mock)
        hint, status = self.propose(planner)
        self.assertEqual((hint, status["state"], status["attempts"]), (HINT, "accepted", 1))
        self.assertEqual(status["content_review"], "not_performed")
        self.assertIsNone(status["input_tokens"])
        hint, status = self.propose(planner)
        self.assertEqual((hint, status["state"], status["attempts"]), (HINT, "cache_hit", 0))
        self.assertEqual(len(mock.calls), 1)
        self.propose(planner, keywords=("tokio",), required_entities=("playwright", "tokio"))
        self.assertEqual(len(mock.calls), 2)
        self.assertEqual(mock.calls[-1].required_entities, ("playwright", "tokio"))
        self.propose(SemanticPlanner(mock))
        self.assertEqual(len(mock.calls), 3)

    def test_cache_expiration(self):
        mock = MockPlanner()
        planner = SemanticPlanner(mock)
        with patch("skillguard.semantic_provider.time.monotonic", return_value=100.0):
            self.propose(planner)
        with patch("skillguard.semantic_provider.time.monotonic", return_value=701.0):
            _, state = self.propose(planner)
        self.assertEqual(state["state"], "accepted")
        self.assertEqual(len(mock.calls), 2)

    def test_bounded_input_response_and_time(self):
        mock = MockPlanner()
        planner = SemanticPlanner(mock)
        for options, state in (({"task": "比较表格" * 200}, "input_too_large"),
                               ({"remaining_ms": 0}, "budget_exhausted")):
            hint, status = self.propose(planner, **options)
            self.assertEqual((hint, status["state"], status["attempts"]), (None, state, 0))
        self.assertEqual(mock.calls, [])
        for response, expected in ((None, "empty"), ("", "empty"),
                                   (["visual regression"], "invalid_response"),
                                   ("visual " * 30, "invalid_response"),
                                   (ValueError("ordinary provider error"), "provider_error")):
            probe, status = self.propose(SemanticPlanner(MockPlanner(response)))
            self.assertEqual((probe, status["state"], status["attempts"]), (None, expected, 1))
        with patch("skillguard.semantic_provider.time.monotonic", side_effect=[5.0, 5.8]):
            hint, status = self.propose(planner)
        self.assertEqual((hint, status["state"], status["attempts"]),
                         (None, "deadline_exceeded", 1))
        # A discarded reply is never cached.
        self.assertEqual(self.propose(planner)[1]["state"], "accepted")

    def test_projection_is_closed_and_does_not_expose_probe_or_error(self):
        raw = {"semantic": {"requested": True, "state": "accepted", "attempts": 1,
                            "probe": HINT, "notes": "ordinary commentary",
                            "input_tokens": 7, "content_review": "completed"}}
        out = project_prompt_safe_result(raw)["semantic"]
        self.assertEqual(out["attempts"], 1)
        self.assertIsNone(out["input_tokens"])
        self.assertEqual(out["content_review"], "not_performed")
        self.assertNotIn("probe", out)
        self.assertNotIn("notes", out)


class SemanticIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for _p in (
            patch("skillguard.online_discovery._probe_github_token", return_value=None),
            patch("skillguard.retriever.get_bge_encoder", return_value=None),
            patch("skillguard.llm_refiner.refine_search_queries",
                  side_effect=AssertionError("Old adapter must remain unused")),
        ):
            _p.start()
            self.addCleanup(_p.stop)
        self.calls = []
        self.queries = []
        self.mock = MockPlanner()

    def server(self, *, mock=True, present=False, incomplete=False, budget=None):
        repo = "fixture/playwright-skills"
        prefix = "skills/playwright"
        files = ["SKILL.md"] + (["references/sample.md"] if incomplete else [])
        topic = TASK

        def github(url):
            self.calls.append(url)
            parsed = urlsplit(url)
            if parsed.path == "/search/repositories":
                queries = parse_qs(parsed.query)["q"]
                self.queries.extend(queries)
                if present and HINT in queries[0]:
                    return {"items": [{"full_name": repo, "description": topic, "default_branch": "main"}]}
                return {"items": []}
            if "/git/trees/" not in url:
                return {"default_branch": "main", "sha": SHA}
            if f"/{repo}/" not in url:
                return {"tree": [], "truncated": False}
            scoped = ":" in url.split("/git/trees/")[1]
            paths = files if scoped else [prefix + "/" + f for f in files]
            return dict(tree=[dict(type="blob", path=p) for p in paths],
                        commit_sha=SHA, truncated=False)

        def raw(url):
            self.calls.append(url)
            if f"/{repo}/" not in url or not url.endswith(prefix + "/SKILL.md"):
                raise FileNotFoundError(url)
            text = document("playwright", topic)
            return text + (b"See [sample](references/sample.md).\n" if incomplete else b"")

        searcher = OnlineSkillSearcher(self.root / "quarantine", hubs=(),
                                       http_get_json=github, http_get_bytes=raw,
                                       budget=budget or RequestBudget(max_core_requests=5),
                                       semantic_provider=self.mock if mock else None)
        manager = SkillLibraryManager(self.root, searcher=searcher, extra_dirs=())
        self.addCleanup(manager.invalidate_cache)
        return SkillGuardMCPServer(manager)

    @staticmethod
    def resolve(server, task=TASK, **flags):
        return server._call_tool("resolve_skill_for_task", {"task": task, **flags})

    def test_local_and_offline_never_call_provider_or_http(self):
        server = self.server()
        local = server.manager.library_dir / "playwright"
        local.mkdir()
        (local / "SKILL.md").write_bytes(document("playwright", TASK))
        local_result = self.resolve(server, use_llm=True)
        self.assertEqual(local_result["status"], "resolved_local")
        self.assertEqual(local_result["selected"]["logical_name"], "playwright")
        self.assertEqual(local_result["semantic"]["state"], "local_hit")
        other_result = self.resolve(server, task="terraform tokio", use_llm=True,
                                    enable_online_search=False)
        self.assertIsNone(other_result["selected"])
        self.assertEqual(other_result["semantic"]["state"], "offline")
        self.assertEqual((self.calls, self.mock.calls), ([], []))

    def test_mode_zero_and_missing_provider_use_baseline_only(self):
        server = self.server()
        disabled = self.resolve(server)
        self.assertEqual(disabled["semantic"]["state"], "disabled")
        baseline = self.queries[:]
        self.assertGreaterEqual(len(baseline), 1)
        self.assertLessEqual(len(baseline), 2)
        self.assertEqual(disabled["queries_used"], baseline)
        self.assertFalse(disabled["used_llm_refiner"])
        self.assertEqual(self.mock.calls, [])
        self.queries.clear()
        fallback = self.resolve(self.server(mock=False), use_llm=True)
        self.assertEqual(fallback["semantic"]["state"], "unavailable")
        self.assertEqual(fallback["queries_used"], baseline)
        self.assertEqual(self.queries, baseline)
        self.assertIsNone(fallback["selected"])

    def test_unavailable_provider_shares_mode_zero_negative_cache(self):
        for first_flag in (False, True):
            with self.subTest(first_flag=first_flag):
                self.queries.clear()
                server = self.server(mock=False, budget=RequestBudget(max_search_requests=3))
                first = self.resolve(server, use_llm=first_flag)
                self.assertIsNone(first["selected"])
                self.assertFalse(first["budget_exhausted"])
                self.assertEqual(first["github_search_requests"], 2)
                self.assertEqual(len(self.queries), 2)
                self.assertEqual(first["semantic"]["attempts"], 0)
                for requested in (not first_flag, first_flag, True):
                    repeat = self.resolve(server, use_llm=requested)
                    self.assertIsNone(repeat["selected"])
                    self.assertFalse(repeat["budget_exhausted"])
                    self.assertEqual(repeat["github_search_requests"], 0)
                    self.assertEqual(len(self.queries), 2)
                    self.assertEqual(repeat["semantic"]["requested"], requested)
                    self.assertEqual(repeat["semantic"]["state"], "unavailable" if requested else "disabled")
                    self.assertEqual(repeat["semantic"]["attempts"], 0)
        self.assertEqual(self.mock.calls, [])

    def test_configured_provider_does_not_inherit_deterministic_negative_cache(self):
        server = self.server(budget=RequestBudget(max_search_requests=3))
        first = self.resolve(server, use_llm=False)
        self.assertEqual(first["github_search_requests"], 2)
        self.assertFalse(first["budget_exhausted"])
        self.assertEqual(self.mock.calls, [])
        repeat = self.resolve(server, use_llm=False)
        self.assertEqual(repeat["github_search_requests"], 0)
        self.assertEqual(len(self.queries), 2)
        semantic = self.resolve(server, use_llm=True)
        self.assertEqual(semantic["github_search_requests"], 2)
        self.assertEqual(len(self.queries), 4)
        self.assertEqual(semantic["semantic"]["attempts"], 1)
        self.assertEqual(semantic["semantic"]["issued_probes"], 1)
        self.assertEqual(len(self.mock.calls), 1)

    def test_outgoing_query_trace_and_cache_are_real(self):
        server = self.server()
        out = self.resolve(server, use_llm=True)
        self.assertEqual(len(self.queries), 2)
        self.assertEqual(self.queries[0], "playwright skills size:<=60000")
        self.assertEqual(self.queries[1], "playwright visual regression skill size:<=60000")
        self.assertEqual(out["queries_used"], [self.queries[0], "[semantic probe]"])
        self.assertEqual(out["github_search_requests"], 2)
        self.assertTrue(out["used_llm_refiner"])
        self.assertEqual(out["semantic"]["state"], "accepted")
        self.assertEqual(out["semantic"]["issued_probes"], 1)
        self.assertNotIn(HINT, json.dumps(out))
        self.assertEqual(len(self.mock.calls), 1)
        self.assertEqual(set(f.name for f in fields(SemanticQueryRequest)),
                         {"task", "keywords", "required_entities", "alternatives",
                          "primary_anchor", "max_probe_bytes", "deadline_ms"})
        self.assertIsNone(out["selected"])
        self.queries.clear()
        second = self.resolve(server, use_llm=True)
        self.assertEqual(len(self.queries), 2)
        self.assertEqual(second["semantic"]["state"], "cache_hit")
        self.assertEqual(second["semantic"]["attempts"], 0)
        self.assertEqual(len(self.mock.calls), 1)

    def test_provider_error_fallback_and_budget_gate(self):
        self.mock.value = ValueError("ordinary provider error")
        out = self.resolve(self.server(), use_llm=True)
        self.assertEqual(out["semantic"]["state"], "provider_error")
        self.assertEqual(out["semantic"]["attempts"], 1)
        self.assertFalse(out["used_llm_refiner"])
        self.assertNotIn("ordinary provider error", json.dumps(out))
        self.assertEqual(out["queries_used"], self.queries)
        self.calls.clear()
        self.queries.clear()
        self.mock.calls.clear()
        single = self.resolve(self.server(budget=RequestBudget(max_search_requests=1)), use_llm=True)
        self.assertEqual(len(self.queries), 1)
        self.assertEqual(single["github_search_requests"], 1)
        self.assertEqual(self.mock.calls, [])

    def test_positive_online_selection_and_entity_veto(self):
        server = self.server(present=True)
        out = self.resolve(server, use_llm=True)
        self.assertEqual(out["semantic"]["issued_probes"], 1)
        self.assertEqual(out["status"], "resolved_online_vetted", out)
        self.assertIn("playwright", out["selected"]["path"])
        self.assertIn(out["selected"]["quality_tier"], ("A", "B"))
        for task in ("Playwright tokio", "Playwright terraform"):
            with self.subTest(task=task):
                other = self.resolve(server, task=task, use_llm=True)
                self.assertIsNone(other["selected"])
                self.assertEqual(other["decision"]["content"], "not_returned")

    def test_incomplete_online_candidate_stays_withheld(self):
        server = self.server(present=True, incomplete=True)
        out = self.resolve(server, use_llm=True)
        self.assertEqual(out["semantic"]["issued_probes"], 1)
        self.assertIsNone(out["selected"])
        self.assertEqual(out["decision"]["content"], "not_returned")
        self.assertNotIn("brief_markdown", json.dumps(out))

    def test_rpc_strict_boolean_flags(self):
        server = self.server()
        for flag in ("use_llm", "enable_online_search"):
            for value in ("false", 0, 1, None):
                with self.subTest(flag=flag, value=value):
                    out = server.handle_message({"jsonrpc": "2.0", "id": 9,
                            "method": "tools/call", "params": {"name": "resolve_skill_for_task",
                            "arguments": {"task": TASK, flag: value}}})
                    self.assertEqual(out["error"]["code"], -32602)
        self.assertEqual(self.mock.calls, [])
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
