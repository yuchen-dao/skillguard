"""Ordinary document query adapter with fully injected transport."""
from dataclasses import replace
import json
import threading
import unittest
from unittest.mock import patch

from skillguard.openai_provider import OpenAIProviderConfig, OpenAIQueryProvider
from skillguard.semantic_provider import SemanticPlanner, SemanticQueryRequest

CONFIG = OpenAIProviderConfig("https://provider.example.invalid/v1/chat/completions",
                              "small-model", "fixture-key")
REQUEST = SemanticQueryRequest("Summarize monthly sales in a table", ("monthly",),
                               ("pandas",), (("table", "report"),), "pandas", 80, 700)


def reply(body, query="monthly pivot table", *, extras=None, usage=True):
    envelope = json.loads(body)
    data = json.loads(envelope["messages"][1]["content"])
    object_content = {"request_id": data["request_id"], "query": query}
    if extras:
        object_content.update(extras)
    response = {"choices": [{"finish_reason": "stop", "message": {
        "role": "assistant", "content": json.dumps(object_content)}}]}
    if usage:
        response["usage"] = {"prompt_tokens": 120, "completion_tokens": 22}
    return json.dumps(response).encode("utf-8")


class TestOpenAIQueryProvider(unittest.TestCase):
    def test_explicit_environment_opt_in_and_default(self):
        values = {"SKILLGUARD_OPENAI_ENDPOINT": CONFIG.endpoint,
                  "SKILLGUARD_OPENAI_MODEL": CONFIG.model,
                  "SKILLGUARD_OPENAI_API_KEY": CONFIG.api_key}
        with patch("skillguard.openai_provider._https_post") as transport:
            self.assertIsNone(OpenAIQueryProvider.from_env(values))
            values["SKILLGUARD_OPENAI_ENABLED"] = "1"
            provider = OpenAIQueryProvider.from_env(values)
            self.assertIsInstance(provider, OpenAIQueryProvider)
            transport.assert_not_called()
        self.assertNotIn(CONFIG.api_key, repr(CONFIG))
        values.pop("SKILLGUARD_OPENAI_MODEL")
        with self.assertRaisesRegex(ValueError, "Invalid explicit"):
            OpenAIQueryProvider.from_env(values)

    def test_https_explicit_endpoint_shape(self):
        for endpoint in ("http://provider.example.invalid/v1/chat/completions",
                         "https://provider.example.invalid/other",
                         ""):
            with self.subTest(endpoint=endpoint), self.assertRaisesRegex(ValueError, "Invalid explicit"):
                replace(CONFIG, endpoint=endpoint)

    def test_single_request_with_usage_and_no_context(self):
        calls = []
        def fake(config, body, deadline):
            calls.append((config, body, deadline))
            return reply(body)
        out = OpenAIQueryProvider(CONFIG, transport=fake).plan_query(REQUEST)
        self.assertEqual(out.state, "accepted")
        self.assertEqual(out.query, "monthly pivot table")
        self.assertEqual((out.usage_kind, out.input_tokens, out.output_tokens),
                         ("provider_reported", 120, 22))
        self.assertEqual(len(calls), 1)
        envelope = json.loads(calls[0][1])
        self.assertEqual(envelope["model"], CONFIG.model)
        self.assertEqual(envelope["n"], 1)
        self.assertEqual(envelope["stream"], False)
        self.assertLessEqual(envelope["max_tokens"], 96)
        self.assertEqual([msg["role"] for msg in envelope["messages"]], ["system", "user"])
        data = json.loads(envelope["messages"][1]["content"])
        self.assertEqual(set(data), {"task", "keywords", "required_entities", "alternatives",
                                      "primary_anchor", "request_id"})
        self.assertEqual(data["task"], REQUEST.task)
        self.assertEqual(data["required_entities"], ["pandas"])
        self.assertNotIn(CONFIG.api_key.encode(), calls[0][1])
        self.assertNotIn("monthly pivot table", repr(out))

    def test_unknown_usage_and_empty_reply(self):
        provider = OpenAIQueryProvider(CONFIG, transport=lambda c,b,d: reply(b, None, usage=False))
        out = provider.plan_query(REQUEST)
        self.assertEqual((out.state, out.query, out.usage_kind), ("empty", None, "not_measured"))

    def test_strict_shape_and_size(self):
        fixtures = (
            lambda c,b,d: reply(b, extras={"comment": "ordinary note"}),
            lambda c,b,d: reply(b, extras={"request_id": "other"}),
            lambda c,b,d: reply(b, query=["monthly", "pivot"]),
            lambda c,b,d: reply(b, query="one two three four five"),
            lambda c,b,d: b"not json",
            lambda c,b,d: b" " * 16_385,
        )
        for transport in fixtures:
            with self.subTest(transport=transport):
                out = OpenAIQueryProvider(CONFIG, transport=transport).plan_query(REQUEST)
                self.assertEqual((out.state, out.query), ("invalid_response", None))

    def test_input_budget_no_request(self):
        transport = unittest.mock.Mock()
        provider = OpenAIQueryProvider(CONFIG, transport=transport)
        self.assertEqual(provider.plan_query(replace(REQUEST, task="表格" * 500)).state, "input_too_large")
        self.assertEqual(provider.plan_query(replace(REQUEST, deadline_ms=0)).state, "invalid_request")
        self.assertEqual(provider.plan_query(replace(REQUEST, task="")).state, "invalid_request")
        transport.assert_not_called()

    def test_error_is_closed(self):
        def unavailable(c,b,d):
            raise OSError("ordinary private error detail")
        out = OpenAIQueryProvider(CONFIG, transport=unavailable).plan_query(REQUEST)
        self.assertEqual(out.state, "provider_error")
        self.assertNotIn("detail", repr(out))
        self.assertIsNone(out.query)

    def test_timeout_and_single_outstanding_worker(self):
        started = threading.Event()
        release = threading.Event()
        done = threading.Event()
        def delayed(c,b,d):
            try:
                started.set()
                release.wait(1)
                return reply(b)
            finally:
                done.set()
        provider = OpenAIQueryProvider(CONFIG, transport=delayed)
        try:
            first = provider.plan_query(replace(REQUEST, deadline_ms=100))
            self.assertTrue(started.is_set())
            self.assertEqual(first.state, "deadline_exceeded")
            self.assertEqual(provider.plan_query(REQUEST).state, "busy")
        finally:
            release.set()
            done.wait(1)

    def test_existing_planner_protocol_and_cache(self):
        calls = []
        def fake(c,b,d):
            calls.append(b)
            return reply(b)
        planner = SemanticPlanner(OpenAIQueryProvider(CONFIG, transport=fake))
        kwargs = dict(task=REQUEST.task, keywords=REQUEST.keywords,
                      required_entities=REQUEST.required_entities,
                      alternatives=REQUEST.alternatives, primary_anchor=REQUEST.primary_anchor,
                      remaining_ms=REQUEST.deadline_ms)
        query, status = planner.propose(**kwargs)
        self.assertEqual((query, status["state"]), ("monthly pivot table", "accepted"))
        self.assertEqual(status["content_review"], "not_performed")
        query, status = planner.propose(**kwargs)
        self.assertEqual(status["state"], "cache_hit")
        self.assertEqual(len(calls), 1)

    def test_transport_rejects_redirect_without_following(self):
        # No actual sockets; test ordinary non-success transport state.
        from skillguard.openai_provider import _https_post
        import time
        with patch("skillguard.openai_provider.http.client.HTTPSConnection") as make:
            conn = make.return_value
            conn.getresponse.return_value.status = 302
            with self.assertRaises(ValueError):
                _https_post(CONFIG, b"{}", time.monotonic()+1)
            make.assert_called_once()
            conn.request.assert_called_once()
            conn.close.assert_called_once()

    def test_transport_tls_and_bounded_read(self):
        from skillguard.openai_provider import _https_post
        import time
        with patch("skillguard.openai_provider.http.client.HTTPSConnection") as make:
            conn = make.return_value
            response = conn.getresponse.return_value
            response.status = 200
            response.getheader.return_value = "identity"
            response.read.return_value = b"{}"
            self.assertEqual(_https_post(CONFIG, b"{}", time.monotonic()+1), b"{}")
            ctx = make.call_args.kwargs["context"]
            self.assertTrue(ctx.check_hostname)
            self.assertEqual(ctx.verify_mode, 2)
            response.read.assert_called_once_with(16_385)
            conn.close.assert_called_once()

    def test_cli_resolve_llm_mounts_provider_only_when_enabled(self):
        from skillguard import cli
        from skillguard.openai_provider import OpenAIQueryProvider
        from skillguard.semantic_provider import SemanticPlanner
        import io
        from contextlib import redirect_stdout
        env = {
            "SKILLGUARD_OPENAI_ENABLED": "1",
            "SKILLGUARD_OPENAI_ENDPOINT": CONFIG.endpoint,
            "SKILLGUARD_OPENAI_MODEL": CONFIG.model,
            "SKILLGUARD_OPENAI_API_KEY": CONFIG.api_key,
        }
        seen = {}
        class FakeMgr:
            def __init__(self):
                self.searcher = type("S", (), {"semantic_planner": None})()
            def resolve_for_task(self, *args, **kwargs):
                seen["planner"] = self.searcher.semantic_planner
                return {"status": "no_local_match", "source": "local", "online_searched": False, "message": "none"}
        with patch.dict("os.environ", env, clear=True), \
             patch.object(cli, "SkillLibraryManager", FakeMgr), \
             patch("skillguard.openai_provider._https_post", side_effect=AssertionError("no HTTP expected")), \
             redirect_stdout(io.StringIO()):
            rc = cli.main(["resolve", "excel cells", "--llm", "--json"])
        self.assertEqual(rc, 0)
        self.assertIsInstance(seen["planner"], SemanticPlanner)
        self.assertTrue(seen["planner"].configured)
        self.assertIsInstance(seen["planner"]._provider, OpenAIQueryProvider)

    def test_cli_resolve_llm_stays_unmounted_when_disabled(self):
        from skillguard import cli
        import io
        from contextlib import redirect_stdout
        seen = {}
        class FakeMgr:
            def __init__(self):
                self.searcher = type("S", (), {"semantic_planner": None})()
            def resolve_for_task(self, *args, **kwargs):
                seen["planner"] = self.searcher.semantic_planner
                return {"status": "no_local_match", "source": "local", "online_searched": False, "message": "none"}
        with patch.dict("os.environ", {}, clear=True), \
             patch.object(cli, "SkillLibraryManager", FakeMgr), \
             patch("skillguard.openai_provider._https_post", side_effect=AssertionError("no HTTP expected")), \
             redirect_stdout(io.StringIO()):
            rc = cli.main(["resolve", "excel cells", "--llm", "--json"])
        self.assertEqual(rc, 0)
        self.assertIsNone(seen["planner"])


if __name__ == "__main__":
    unittest.main()
