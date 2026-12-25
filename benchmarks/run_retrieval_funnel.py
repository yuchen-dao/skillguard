"""Read-only measurements of a synthetic documentation search funnel.

This observes the existing fixture replay. It never changes ranking, assessment,
fetch coverage, policy, or the public response. Gold labels are used afterwards
only; no unreviewed document body or raw error is included in the funnel output.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import sys
from unittest.mock import patch
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from benchmarks import run_synthetic_eval as replay
from skillguard import engine, library_manager, online_discovery

STAGES = (
    "registered_or_search_metadata", "body_returned_or_registered",
    "assessment_observed", "assessment_ab_without_review",
    "ranker_shortlist", "discovery_shortlist_or_local_ranker",
    "public_eligible_at_5", "public_correct_top1",
)


class Observation:
    """Only catalogue identities and finite state; no text, no candidate changes."""
    def __init__(self, corpus):
        self.local = {d["id"]: replay.document_id(d) for d in corpus if d["placement"] == "local"}
        self.remote = {"fixture/" + d["id"] + "-skills": replay.document_id(d)
                       for d in corpus if d["placement"] == "remote"}
        self.raw_paths = {f"/{repo}/main/skills/{repo.removeprefix('fixture/').removesuffix('-skills')}/SKILL.md": ident
                          for repo, ident in self.remote.items()}
        self.metadata = set(self.local.values())
        self.body = set(self.local.values())
        self.assessed = defaultdict(set)
        self.ranked = set()
        self.discovery = set()
        self.active = True

    def remote_identity(self, url):
        if not isinstance(url, str):
            return None
        u = urlsplit(url)
        if u.netloc != "github.com":
            return None
        return self.remote.get("/".join(u.path.strip("/").split("/")[:2]))

    def observe_metadata(self, data):
        if self.active and isinstance(data, dict):
            for item in data.get("items", []):
                if isinstance(item, dict):
                    identity = self.remote.get(item.get("full_name"))
                    if identity:
                        self.metadata.add(identity)

    def observe_body(self, url):
        u = urlsplit(url)
        identity = self.raw_paths.get(unquote(u.path)) if u.netloc == "raw.githubusercontent.com" else None
        if self.active and identity:
            self.body.add(identity)

    def observe_assessment(self, target, source_url, report):
        if not self.active:
            return
        identity = self.remote_identity(source_url) if source_url else self.local.get(Path(target).name)
        if not identity:
            return
        tier = report.get("quality_tier")
        if tier not in {"A", "B", "C", "D"}:
            tier = "unknown"
        # Observed review flags are not a security finding or permission to use.
        flags = report.get("review_reasons")
        flag_state = ("reported_flags" if flags else "explicitly_empty") if isinstance(flags, (list, tuple)) else "not_observed"
        self.assessed[identity].add((tier, flag_state))

    def observe_rank(self, catalogue, result, *, local):
        if not self.active or result.get("abstained"):
            return
        ids = {}
        for row in catalogue.get("packages", []):
            identity = self.local.get(row.get("path")) if local else self.remote.get(row.get("repo_slug"))
            if identity:
                ids[row.get("path")] = identity
        for row in result.get("shortlist", []):
            identity = ids.get(row.get("path"))
            if identity:
                self.ranked.add(identity)
                if local:
                    self.discovery.add(identity)

    def observe_discovery(self, result):
        if not self.active or result.get("abstained"):
            return
        for row in result.get("shortlist", []):
            identity = self.remote_identity(row.get("source_url"))
            if identity:
                self.discovery.add(identity)


def observed_case(case, corpus, use_llm):
    """Run the exact original fixture entry point; collect only the first call."""
    trace = Observation(corpus)
    physical_transport = replay.ReplayTransport
    original_call = replay.call
    original_discovery = online_discovery.OnlineSkillSearcher.search_and_vet_online

    class ObservedTransport(physical_transport):
        def get_json(self, url):
            result = super().get_json(url)
            if urlsplit(url).path == "/search/repositories":
                trace.observe_metadata(result)
            return result

        def get_bytes(self, url):
            result = super().get_bytes(url)
            trace.observe_body(url)
            return result

    def wrap_assess(original):
        def observe(target, *args, **kwargs):
            result = original(target, *args, **kwargs)
            trace.observe_assessment(target, kwargs.get("source_url"), result)
            return result
        return observe

    def wrap_rank(original, *, local):
        def observe(catalogue, *args, **kwargs):
            result = original(catalogue, *args, **kwargs)
            trace.observe_rank(catalogue, result, local=local)
            return result
        return observe

    def observe_discovery(searcher, *args, **kwargs):
        result = original_discovery(searcher, *args, **kwargs)
        trace.observe_discovery(result)
        return result

    def observe_call(*args, **kwargs):
        try:
            return original_call(*args, **kwargs)
        finally:
            trace.active = False  # the warm timing repeat must not affect cold observations

    with ExitStack() as stack:
        stack.enter_context(patch.object(replay, "ReplayTransport", ObservedTransport))
        stack.enter_context(patch.object(replay, "call", observe_call))
        for module in (engine, library_manager, online_discovery):
            stack.enter_context(patch.object(module, "assess_skill", wrap_assess(module.assess_skill)))
        stack.enter_context(patch.object(engine, "select_candidates", wrap_rank(engine.select_candidates, local=True)))
        stack.enter_context(patch.object(online_discovery, "select_candidates",
                                         wrap_rank(online_discovery.select_candidates, local=False)))
        stack.enter_context(patch.object(online_discovery.OnlineSkillSearcher, "search_and_vet_online", observe_discovery))
        result, metrics = replay.run_case(case, corpus, use_llm)
    return result, metrics, trace


def funnel_row(gold, result, trace):
    """Compare observed fixture identities to gold only after the actual search."""
    score = replay.score_result(gold, result)
    allowed = set(gold["allowed_ids"])
    ab = {ident for ident, reports in trace.assessed.items()
          if any(t in {"A", "B"} and review == "explicitly_empty" for t, review in reports)}
    assessed = {ident: [[tier, review] for tier, review in sorted(trace.assessed[ident])]
                for ident in sorted(allowed.intersection(trace.assessed))}
    # Stage values are independent observations, not claims about policy or fetch completeness.
    stages = dict(zip(STAGES, (
        bool(allowed & trace.metadata), bool(allowed & trace.body),
        bool(allowed & trace.assessed.keys()), bool(allowed & ab),
        bool(allowed & trace.ranked), bool(allowed & trace.discovery),
        score["hit_at_5"], score["top1"],
    )))
    first_missing = next((stage for stage in STAGES if not stages[stage]), None)
    selected = bool(result.get("selected"))
    limited = score["known_unavailable"]
    state = ("selection_with_search_limit" if selected and limited else "no_selection_with_search_limit" if limited
             else "selection_without_reported_limit" if selected else "no_selection_without_reported_limit")
    return {"expected": score["expected"], "stages": stages,
            "first_missing": first_missing if score["expected"] == "resolved" else None,
            "public_top1_with_prior_observation_gap": bool(score["top1"] and first_missing),
            "assessment_observations": assessed, "target_count": len(allowed),
            "selected_id": score["selected_id"], "selected_tier": score["selected_tier"],
            "availability": score["availability"], "review": score["review"], "content": score["content"],
            "selection_search_state": state, "public_score": {k: score[k] for k in
                ("success", "top1", "hit_at_5", "recall_at_5", "ranked_ids", "honest_abstain",
                 "known_unavailable", "fluff_selected")}}


def summarize(rows):
    positive = [r for r in rows if r.get("expected") == "resolved"]
    measured = [r for r in positive if "stages" in r]
    return {"n": len(rows), "positive_n": len(positive), "positive_measured_n": len(measured),
            "endpoint_errors": sum("endpoint_error" in r for r in rows),
            "stages": {s: sum(r["stages"][s] for r in measured) for s in STAGES},
            "first_missing": dict(Counter(r["first_missing"] or "none" for r in measured)),
            "public_top1_with_prior_observation_gap": sum(r["public_top1_with_prior_observation_gap"] for r in measured),
            "selection_search_states": dict(Counter(r["selection_search_state"] for r in rows
                                                    if "selection_search_state" in r)),
            "correct": sum((r.get("public_score") or {}).get("success") is True for r in rows)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--split", choices=("dev", "holdout"), default="dev")
    ap.add_argument("--mode", choices=("mode0", "mock", "both"), default="both")
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args(argv)
    corpus, tasks, gold = replay.load_dataset()
    tasks = [t for t in tasks if t["split"] == args.split]
    corpus = [d for d in corpus if d["split"] == args.split]
    modes = ("mode0", "mock") if args.mode == "both" else (args.mode,)
    rows = []
    with args.output.open("x", encoding="utf-8") as fh:
        fh.write(json.dumps({"type": "metadata", "version": 1, "split": args.split,
            "mode": args.mode, "data_sha256": replay.hashes(), "expected_rows": len(tasks)*len(modes),
            "observation": "cold_synthetic_fixture_only", "real_network_tested": False,
            "real_model_tested": False, "skill_execution_tested": False}) + "\n")
        for mode in modes:
            for case in tasks:
                base = {"type": "case", "case_id": case["case_id"], "split": case["split"],
                        "track": case["track"], "mode": mode}
                try:
                    result, _, trace = observed_case(case, corpus, mode == "mock")
                    row = {**base, **funnel_row(gold[case["case_id"]], result, trace)}
                except Exception as exc:
                    row = {**base, "expected": gold[case["case_id"]]["expected"], "endpoint_error": type(exc).__name__}
                rows.append(row)
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                fh.flush()
                if len(rows) % 50 == 0:
                    print("rows complete:", len(rows), file=sys.stderr, flush=True)
        groups = {m: summarize([r for r in rows if r["mode"] == m]) for m in modes}
        tracks = {f"{m}/{t}": summarize([r for r in rows if (r["mode"], r["track"]) == (m, t)])
                  for m, t in sorted({(r["mode"], r["track"]) for r in rows})}
        summary = {"type": "summary", "completed_rows": len(rows), "by_mode": groups, "by_track": tracks}
        fh.write(json.dumps(summary, ensure_ascii=False) + "\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 2 if any("endpoint_error" in row for row in rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())
