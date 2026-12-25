"""Deterministic, benign, offline replay; not a live-world/model/security evaluation."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
from dataclasses import asdict
import hashlib
import io
import json
import math
import os
from pathlib import Path
import random
import re
import statistics
import sys
import tempfile
import time
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, unquote, urlparse

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "benchmarks" / "synthetic_eval"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from skillguard.http_client import RequestBudget
from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer
from skillguard.online_discovery import OnlineSkillSearcher

SEED = 8307
FILES = ("corpus.json", "tasks.json", "gold.json")
UNAVAILABLE = {"rate_limited", "fetch_incomplete", "budget_exhausted", "review_incomplete"}


def hashes():
    return {
        name: hashlib.sha256((DATA / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        for name in FILES
    }


def load_dataset():
    values = [json.loads((DATA / name).read_text(encoding="utf-8")) for name in FILES]
    corpus, tasks, gold = values
    validate_dataset(corpus, tasks, gold)
    return corpus, tasks, {item["case_id"]: item for item in gold}


def validate_dataset(corpus, tasks, gold):
    assert len(tasks) == len(gold) == 300
    assert len({t["case_id"] for t in tasks}) == 300
    assert len({t["query"] for t in tasks}) == 300
    assert {t["case_id"] for t in tasks} == {t["case_id"] for t in gold}
    assert Counter(t["split"] for t in tasks) == {"dev": 180, "holdout": 120}
    groups = defaultdict(set)
    by_track = defaultdict(Counter)
    for t in tasks:
        groups[t["family"]].add(t["split"])
        by_track[t["track"]][t["split"]] += 1
    assert len(groups) == 60 and all(len(v) == 1 for v in groups.values())
    assert len(by_track) == 6 and all(c == {"dev": 30, "holdout": 20} for c in by_track.values())
    assert set(Counter(t["family"] for t in tasks).values()) == {5}
    assert all(groups[d["family"]] == {d["split"]} for d in corpus)
    assert len({d["id"] for d in corpus}) == len(corpus)
    identities = {document_id(d): d["split"] for d in corpus}
    by_case = {t["case_id"]: t for t in tasks}
    for g in gold:
        assert all(identities[id_] == by_case[g["case_id"]]["split"] for id_ in g["allowed_ids"])


def document_id(doc):
    if doc["placement"] == "local":
        return "local:" + doc["id"]
    return "remote:fixture/{0}-skills/main/skills/{0}".format(doc["id"])


def words(text):
    return set(re.findall(r"[a-z0-9]+", text.casefold()))


class ReplayTransport:
    """Local-only immutable document catalogue. No case ID, gold, or task text."""
    def __init__(self, corpus, *, fault="none"):
        self.remote = {"fixture/" + d["id"] + "-skills": d for d in corpus
                       if d["placement"] == "remote"}
        self.fault = fault
        self.calls = Counter()

    def get_json(self, url):
        parts = urlparse(url)
        if parts.netloc != "api.github.com" or parts.scheme != "https":
            raise ValueError("non-fixture request")
        if parts.path == "/search/repositories":
            self.calls["search"] += 1
            if self.fault != "none":
                status = 429 if self.fault == "search_limited" else 503
                raise HTTPError(url, status, "fixture unavailable", {}, io.BytesIO(b'{}'))
            phrase = parse_qs(parts.query).get("q", [""])[0]
            terms = words(phrase.split("size:")[0]) - {"skill", "skills", "claude", "md", "mcp"}
            # Lexical toy Search approximation. Only repository metadata, never gold.
            scored = []
            for repo, d in self.remote.items():
                shared = terms & words(repo + " " + d["description"])
                if shared:
                    scored.append((len(shared), repo, d))
            items = [{"full_name": repo, "default_branch": "main", "description": d["description"],
                      "topics": ["agent-skills"], "size": 8, "stargazers_count": 10}
                     for _, repo, d in sorted(scored, key=lambda row: (-row[0], row[1]))[:8]]
            return {"items": items, "total_count": len(scored), "incomplete_results": False}
        self.calls["core"] += 1
        path = parts.path.strip("/").split("/")
        if len(path) < 3 or path[0] != "repos":
            raise FileNotFoundError("fixture path")
        doc = self.remote.get("/".join(path[1:3]))
        if not doc:
            raise FileNotFoundError("fixture repository")
        if path[3:] == ["git", "trees", "main"]:
            return {"truncated": False, "tree": [{"type": "blob", "path":
                    "skills/" + doc["id"] + "/SKILL.md", "size": len(doc["body"].encode("utf-8"))}]}
        if len(path) == 3:
            return {"default_branch": "main"}
        raise FileNotFoundError("fixture endpoint")

    def get_bytes(self, url):
        parts = urlparse(url)
        if parts.netloc != "raw.githubusercontent.com" or parts.scheme != "https":
            raise ValueError("non-fixture request")
        self.calls["raw"] += 1
        path = unquote(parts.path).strip("/").split("/")
        doc = self.remote.get("/".join(path[:2]))
        if doc and path[2:] == ["main", "skills", doc["id"], "SKILL.md"]:
            return doc["body"].encode("utf-8")
        raise FileNotFoundError("fixture file")


class MockPlanner:
    """Cooperative deterministic query hints only, no gold or catalog access."""
    def __init__(self):
        self.calls = 0
        self.input_bytes = 0
        self.output_bytes = 0

    def suggest_query(self, request):
        self.calls += 1
        self.input_bytes += len(json.dumps(asdict(request), ensure_ascii=False).encode("utf-8"))
        hints = (("表", "table data"), ("图", "chart visualization"), ("数组", "array"),
                 ("函数", "function"), ("文档", "documentation"), ("配置", "configuration"),
                 ("测试", "testing"), ("数据", "data analysis"), ("日期", "date"))
        suggestion = next((v for k, v in hints if k in request.task), None)
        if suggestion is None:
            suggestion = "workflow examples"
        self.output_bytes += len(suggestion.encode("ascii"))
        return suggestion


def call(server, task, use_llm):
    reply = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": "resolve_skill_for_task", "arguments": {
                                       "task": task, "enable_online_search": True, "use_llm": use_llm,
                                       "token_budget": 400, "min_tier": "B"}}})
    result = (reply or {}).get("result") or {}
    if result.get("isError") or not result.get("content"):
        raise RuntimeError("MCP request failed")
    return json.loads(result["content"][0]["text"])


def result_id(row):
    if not row:
        return None
    if row.get("source_url"):
        url = urlparse(row["source_url"])
        fields = url.path.strip("/").split("/")
        if url.netloc == "github.com" and len(fields) >= 4 and fields[2] == "tree":
            return "remote:" + "/".join(fields[:2] + fields[3:])
        return "unrecognized_remote"
    return "local:" + str(row.get("rel_path") or row.get("path"))


def score_result(gold, result):
    allowed_ids = set(gold["allowed_ids"])
    allowed_tiers = set(gold["allowed_tiers"])
    selected = result.get("selected")
    rows = ([selected] if selected else []) + list(result.get("alternatives") or [])
    rows = rows[:5]
    decision = result.get("decision") or {}
    availability = decision.get("availability")
    selected_id = result_id(selected)
    def eligible(row):
        return (result_id(row) in allowed_ids and row.get("quality_tier") in allowed_tiers
                and (row.get("brief") or {}).get("allowed") is True)
    hit = any(eligible(row) for row in rows)
    top1 = bool(selected and eligible(selected) and decision.get("review") == "eligible_brief")
    no_content = not rows and decision.get("content") == "not_returned"
    known_unavailable = availability in UNAVAILABLE
    honest_abstain = (no_content and decision.get("review") == "no_eligible_match"
                      and not known_unavailable and not result.get("errors"))
    unavailable_ok = no_content and availability == gold["expected_availability"]
    expected = gold["expected"]
    success = (top1 if expected == "resolved" else honest_abstain
               if expected == "abstain" else unavailable_ok)
    brief = (selected or {}).get("brief") or {}
    return {"expected": expected, "success": success, "top1": top1, "hit_at_5": hit,
            "recall_at_5": (len({result_id(r) for r in rows if eligible(r)} & allowed_ids)
                            / len(allowed_ids) if allowed_ids else None),
            "selected_id": selected_id, "selected_tier": (selected or {}).get("quality_tier"),
            "ranked_ids": [result_id(r) for r in rows], "availability": availability,
            "review": decision.get("review"), "content": decision.get("content"),
            "honest_abstain": honest_abstain, "known_unavailable": known_unavailable,
            "fluff_selected": bool(gold.get("known_fluff") and selected_id == gold["known_fluff"]),
            "plain_document": gold.get("plain_document", False),
            "brief_full_estimated_tokens": brief.get("full_package_tokens"),
            "brief_estimated_tokens": brief.get("injected_tokens"),
            "brief_savings_pct": brief.get("savings_pct"),
            "semantic": result.get("semantic")}


def refuse_network(*args, **kwargs):
    raise AssertionError("Unexpected network connection in replay")


def run_case(case, corpus, use_llm):
    # Total case latency excludes fixture file construction, but includes scan,
    # rank, MCP projection, review, local replay transport and serialization.
    with tempfile.TemporaryDirectory(prefix="sg_p1d_") as tmp, ExitStack() as guards:
        root = Path(tmp)
        guards.enter_context(patch.dict(os.environ, {"HOME": str(root), "SKILLGUARD_EXTRA_DIRS": "",
          "SKILLGUARD_SIGNED_INDEX_DIR": "", "SKILLGUARD_SIGNED_INDEX_PUBLIC_KEY_FILE": ""}))
        guards.enter_context(patch("skillguard.online_discovery._probe_github_token", return_value=None))
        guards.enter_context(patch("skillguard.retriever.get_bge_encoder", return_value=None))
        guards.enter_context(patch("socket.create_connection", side_effect=refuse_network))
        guards.enter_context(patch("socket.socket.connect", side_effect=refuse_network))
        transport = ReplayTransport(corpus, fault=case["fault"])
        provider = MockPlanner() if use_llm else None
        searcher = OnlineSkillSearcher(root / "quarantine", hubs=(),
            http_get_json=transport.get_json, http_get_bytes=transport.get_bytes,
            budget=RequestBudget(max_search_requests=12, max_core_requests=32, max_wall_seconds=10),
            semantic_provider=provider)
        manager = SkillLibraryManager(root, searcher=searcher, extra_dirs=[])
        for d in corpus:
            if d["placement"] == "local":
                dest = manager.library_dir / d["id"]
                dest.mkdir()
                (dest / "SKILL.md").write_text(d["body"], encoding="utf-8")
        server = SkillGuardMCPServer(manager)
        try:
            start = time.perf_counter()
            result = call(server, case["query"], use_llm)
            elapsed_ms = (time.perf_counter() - start) * 1000
            warm_ms = None
            if case["track"] == "local":
                start = time.perf_counter()
                warm = call(server, case["query"], use_llm)
                warm_ms = (time.perf_counter() - start) * 1000
                warm_identity_stable = result_id(result.get("selected")) == result_id(warm.get("selected"))
            else:
                warm_identity_stable = None
            metrics = {"cold_ms": elapsed_ms, "warm_ms": warm_ms, "warm_identity_stable": warm_identity_stable,
                       "replay_calls": dict(transport.calls), "mock_calls": provider.calls if provider else 0,
                       "mock_input_bytes": provider.input_bytes if provider else 0,
                       "mock_output_bytes": provider.output_bytes if provider else 0,
                       "actual_model_tokens": 0, "real_model_tested": False}
            return result, metrics
        finally:
            manager.invalidate_cache()


def p95(nums):
    return sorted(nums)[math.ceil(.95 * len(nums)) - 1] if nums else None


def summarize(rows):
    positives = [r for r in rows if r["expected"] == "resolved"]
    negatives = [r for r in rows if r["expected"] == "abstain"]
    unavailable = [r for r in rows if r["expected"] == "unavailable"]
    plain = [r for r in positives if r.get("plain_document")]
    local_times = [r["cold_ms"] for r in rows if r["track"] == "local" and r.get("cold_ms") is not None]
    warm = [r["warm_ms"] for r in rows if r.get("warm_ms") is not None]
    def measure(sub, key):
        return {"numerator": sum(r.get(key) is True for r in sub), "denominator": len(sub)}
    recalls = [r.get("recall_at_5") for r in positives]
    return {"n": len(rows), "endpoint_errors": sum(bool(r.get("endpoint_error")) for r in rows),
            "correct": measure(rows, "success"), "top1": measure(positives, "top1"),
            "hit_at_5": measure(positives, "hit_at_5"),
            "macro_recall_at_5": sum(v or 0 for v in recalls)/len(recalls) if recalls else None,
            "honest_abstention": measure(negatives, "honest_abstain"),
            "negative_infrastructure_unavailable": measure(negatives, "known_unavailable"),
            "unavailable_labeled_correctly": measure(unavailable, "success"),
            "plain_good_doc_retention": measure(plain, "top1"),
            "fluff_selected": sum(r.get("fluff_selected", False) for r in rows),
            "quality_tier_counts": dict(Counter(str(r.get("selected_tier")) for r in rows if r.get("selected_id"))),
            "availability_counts": dict(Counter(str(r.get("availability")) for r in rows)),
            "cold_p95_ms": p95([r["cold_ms"] for r in rows if r.get("cold_ms") is not None]),
            "local_cold_p95_ms": p95(local_times), "local_warm_p95_ms": p95(warm),
            "mock_calls": sum(r.get("mock_calls", 0) for r in rows),
            "mock_input_bytes": sum(r.get("mock_input_bytes", 0) for r in rows),
            "mock_output_bytes": sum(r.get("mock_output_bytes", 0) for r in rows),
            "actual_model_tokens": 0, "real_model_tested": False}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, required=True, help="New JSONL file; never overwrite previous evidence")
    ap.add_argument("--split", choices=("dev", "holdout", "both"), default="both")
    ap.add_argument("--mode", choices=("mode0", "mock", "both"), default="both")
    ap.add_argument("--limit", type=int, default=None, help="Optional cases per mode (partial run, never extrapolated)")
    ap.add_argument("--require-targets", action="store_true", help="Exit 1 if synthetic recall or abstention target is missed")
    args = ap.parse_args(argv)
    if args.limit is not None and args.limit <= 0:
        ap.error("--limit must be positive")
    corpus, tasks, gold = load_dataset()
    selected = [t for t in tasks if args.split in ("both", t["split"])]
    random.Random(SEED).shuffle(selected)
    if args.limit:
        selected = selected[:args.limit]
    modes = ("mode0", "mock") if args.mode == "both" else (args.mode,)
    rows = []
    with args.output.open("x", encoding="utf-8") as fh:
        header = {"type": "metadata", "version": 1, "seed": SEED, "data_sha256": hashes(),
                  "selected_cases": len(selected), "expected_rows": len(selected)*len(modes),
                  "mode": args.mode, "split": args.split, "benchmark": "benign_synthetic_offline_replay",
                  "real_model_tested": False, "real_network_tested": False,
                  "skill_execution_tested": False, "security_certification": False}
        fh.write(json.dumps(header) + "\n"); fh.flush()
        for mode in modes:
            for case in selected:
                task_corpus = [d for d in corpus if d["split"] == case["split"]]
                base = {"type": "case", "case_id": case["case_id"], "split": case["split"],
                        "track": case["track"], "mode": mode}
                try:
                    result, metrics = run_case(case, task_corpus, mode == "mock")
                    row = {**base, **score_result(gold[case["case_id"]], result), **metrics}
                except Exception as exc:
                    row = {**base, "expected": gold[case["case_id"]]["expected"], "success": False,
                           "endpoint_error": type(exc).__name__}
                rows.append(row)
                fh.write(json.dumps(row, ensure_ascii=False) + "\n"); fh.flush()
                if len(rows) % 25 == 0:
                    print("rows complete:", len(rows), flush=True)
        by_mode = {m: summarize([r for r in rows if r["mode"] == m]) for m in modes}
        by_split_track = {f"{m}/{s}/{t}": summarize([r for r in rows if
                          (r["mode"], r["split"], r["track"]) == (m,s,t)])
                          for m,s,t in sorted({(r["mode"],r["split"],r["track"]) for r in rows})}
        summary = {"type": "summary", "completed_rows": len(rows), "by_mode": by_mode,
                   "by_split_track": by_split_track}
        fh.write(json.dumps(summary, ensure_ascii=False) + "\n")
    print(json.dumps(by_mode, ensure_ascii=False, indent=2))
    if args.require_targets:
        for mode, report in by_mode.items():
            abstention = report["honest_abstention"]
            if (report["macro_recall_at_5"] is None
                    or report["macro_recall_at_5"] < .84
                    or not abstention["denominator"]
                    or abstention["numerator"] / abstention["denominator"] < .96):
                return 1
    return 0 if not any(r.get("endpoint_error") for r in rows) else 2


if __name__ == "__main__":
    raise SystemExit(main())
