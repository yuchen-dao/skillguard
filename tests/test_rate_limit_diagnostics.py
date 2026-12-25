import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from skillguard.http_client import RequestBudget
from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer
from skillguard.online_discovery import OnlineSkillSearcher


class RateLimitDiagnosticsTests(unittest.TestCase):
    def resolve(self, *, resource="core", status=403, headers=None,
                message="Forbidden", custom=False, budget=None):
        with TemporaryDirectory() as tmp, patch.dict(os.environ, SKILLGUARD_EXTRA_DIRS=""), \
                patch("skillguard.online_discovery._probe_github_token", return_value=None), \
                patch("skillguard.retriever.get_bge_encoder", return_value=None):
            root = Path(tmp)
            calls = []

            def fail(req, *args, **kwargs):
                url = req.full_url if hasattr(req, "full_url") else req
                calls.append(url)
                raise HTTPError(url, status, "HTTP error", headers or {},
                                io.BytesIO(json.dumps({"message": message}).encode()))

            options = {"hubs": (), "budget": budget or RequestBudget()}
            if custom:
                options["http_get_json"] = fail
            searcher = OnlineSkillSearcher(root / "quarantine", **options)
            manager = SkillLibraryManager(root, searcher=searcher, extra_dirs=())

            def probe(*args):
                if resource == "core":
                    self.assertIsNone(searcher._resolve_skill_subtree_inventory(
                        "fixture", "skills", "a" * 40, "demo"))
                else:
                    with self.assertRaises(HTTPError):
                        searcher._http_get_json("https://api.github.com/search/repositories?q=demo")
                return {"shortlist": [], "abstained": True}

            with patch("skillguard.http_client.urlopen_resilient", side_effect=fail), \
                    patch.object(searcher, "_search_online", side_effect=probe), \
                    patch.object(searcher, "search_offline_snapshot", return_value={"candidates": []}):
                result = SkillGuardMCPServer(manager)._call_tool(
                    "resolve_skill_for_task", {"task": "fixture data validation"})
            self.assertIsNone(result["selected"])
            return result, calls

    def test_core_rate_limit_after_scoped_inventory_error(self):
        for custom in (False, True):
            for status, headers, message in (
                (403, {"X-RateLimit-Remaining": "0"}, "Forbidden"),
                (429, {}, "Too Many Requests"),
                (403, {"Retry-After": "60"}, "Forbidden"),
                (403, {}, "You have exceeded a secondary rate limit."),
            ):
                with self.subTest(custom=custom, status=status, headers=headers):
                    result, calls = self.resolve(custom=custom, status=status,
                                                 headers=headers, message=message)
                    self.assertTrue(result["rate_limited"])
                    self.assertEqual(result["rate_limit_resource"], "core")
                    self.assertEqual(result["rate_limit_resources"], ["core"])
                    self.assertEqual(result["degraded_reason"], "github_rate_limited")
                    self.assertFalse(result["budget_exhausted"])
                    self.assertEqual(len(calls), 1)
                    self.assertIn("/git/trees/", calls[0])

    def test_search_rate_limit(self):
        result, calls = self.resolve(resource="search", status=429)
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["rate_limit_resource"], "search")
        self.assertEqual(result["degraded_reason"], "github_rate_limited")
        self.assertEqual(len(calls), 1)

    def test_permission_denied_is_not_rate_limited(self):
        result, calls = self.resolve(status=403, headers={"X-RateLimit-Remaining": "52"},
                                     message="Resource not accessible")
        self.assertFalse(result["rate_limited"])
        self.assertNotIn("rate_limit_resource", result)
        self.assertEqual(result["degraded_reason"], "online_fetch_incomplete")
        self.assertFalse(result["budget_exhausted"])
        self.assertEqual(len(calls), 1)

    def test_local_core_budget_is_not_rate_limited(self):
        result, calls = self.resolve(budget=RequestBudget(max_core_requests=0))
        self.assertFalse(result["rate_limited"])
        self.assertTrue(result["budget_exhausted"])
        self.assertEqual(result["degraded_reason"], "online_budget_exhausted")
        self.assertNotIn("rate_limit_resource", result)
        self.assertEqual(calls, [])
