"""Aggregate ordinary Dev fixture evidence after a completed offline funnel run.

This is a read-only evaluation, not a resolver or an admission policy. No
raw query, document, missing term, candidate name or case ID is emitted.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from benchmarks import run_synthetic_eval as replay
from skillguard.query_planner import build_query_plan

MODES = ("mode0", "mock")
FIELDS = (
    "positive_rows", "public_top1", "ab_observed", "ab_observed_top1",
    "ab_with_explicit_plan", "ab_explicit_fixture_match", "ab_explicit_fixture_no_match",
    "ab_without_explicit_plan", "ab_missed_top1", "missed_explicit_fixture_match",
    "missed_explicit_fixture_no_match", "missed_without_explicit_plan",
    "missed_target_shortlisted", "missed_target_public_hit_at_5",
    "missed_explicit_fixture_match_not_shortlisted",
)


def read_dev_replay(path: Path, tasks: list[dict], expected_hashes: dict) -> list[dict]:
    """Accept only a complete two-arm Dev replay of the same frozen datasets."""
    if not tasks or any(t.get("split") != "dev" for t in tasks):
        raise ValueError("Expected Dev task fixtures only")
    task_by_id = {t["case_id"]: t for t in tasks}
    if len(task_by_id) != len(tasks):
        raise ValueError("Duplicate Dev task fixture")
    with path.open(encoding="utf-8") as fh:
        values = [json.loads(line) for line in fh if line.strip()]
    if len(values) < 2 or not all(isinstance(row, dict) for row in values):
        raise ValueError("Expected complete JSONL replay")
    meta, *rows, summary = values
    expected = {(case_id, mode) for case_id in task_by_id for mode in MODES}
    if (meta.get("type") != "metadata" or meta.get("version") != 1 or meta.get("split") != "dev"
            or meta.get("mode") != "both" or meta.get("data_sha256") != expected_hashes
            or meta.get("expected_rows") != len(expected)
            or meta.get("observation") != "cold_synthetic_fixture_only"
            or any(meta.get(key) is not False for key in ("real_network_tested", "real_model_tested", "skill_execution_tested"))):
        raise ValueError("Replay metadata does not match completed offline Dev evaluation")
    seen = set()
    for row in rows:
        key = (row.get("case_id"), row.get("mode"))
        if (row.get("type") != "case" or row.get("split") != "dev" or key not in expected or key in seen
                or row.get("track") != task_by_id[key[0]]["track"] or "endpoint_error" in row):
            raise ValueError("Invalid, duplicate or failed Dev case observation")
        if row.get("expected") not in {"resolved", "abstain", "unavailable"}:
            raise ValueError("Invalid outcome label")
        seen.add(key)
    if seen != expected or summary.get("type") != "summary" or summary.get("completed_rows") != len(expected):
        raise ValueError("Incomplete Dev replay")
    return rows


def _observe(row: dict, task: dict, docs: dict[str, dict]) -> Counter:
    """Compare only known expected A/B fixture observations, never change selection."""
    counts = Counter()
    if row["expected"] != "resolved":
        return counts
    counts["positive_rows"] = 1
    stage = row.get("stages") or {}
    score = row.get("public_score") or {}
    for value in (stage.get("assessment_ab_without_review"), stage.get("ranker_shortlist"),
                  score.get("top1"), score.get("hit_at_5")):
        if type(value) is not bool:
            raise ValueError("Missing finite stage observation")
    counts["public_top1"] = int(score["top1"])
    observed = row.get("assessment_observations")
    if not isinstance(observed, dict):
        raise ValueError("Missing assessment observations")
    targets = []
    for ident, observations in observed.items():
        if ident not in docs or not isinstance(observations, list) or not all(
                isinstance(item, list) and len(item) == 2 and item[0] in {"A", "B", "C", "D", "unknown"}
                and item[1] in {"explicitly_empty", "reported_flags", "not_observed"} for item in observations):
            raise ValueError("Invalid expected fixture assessment observation")
        if any(tier in {"A", "B"} and flags == "explicitly_empty" for tier, flags in observations):
            targets.append(docs[ident])
    if bool(targets) != stage["assessment_ab_without_review"]:
        raise ValueError("A/B evidence disagrees with stage observation")
    if not targets:
        return counts
    counts["ab_observed"] = 1
    counts["ab_observed_top1"] = int(score["top1"])
    missed = not score["top1"]
    if missed:
        counts["ab_missed_top1"] = 1
        counts["missed_target_shortlisted"] = int(stage["ranker_shortlist"])
        counts["missed_target_public_hit_at_5"] = int(score["hit_at_5"])
    plan = build_query_plan(task["query"])
    # Deliberately separate plans without explicitly required entities. Do not
    # claim success based solely on weak dictionary translations or concepts.
    if not plan.entities:
        counts["ab_without_explicit_plan"] = 1
        if missed:
            counts["missed_without_explicit_plan"] = 1
        return counts
    counts["ab_with_explicit_plan"] = 1
    # This checks the canonical fixture's complete text plus its existing label
    # and description. It is not a replay of the internal score, actual gate
    # state, assessment projection, availability or fetch/authority decisions.
    accepted = any(plan.accepts("\n".join((doc["id"], doc["description"], doc["body"]))) for doc in targets)
    counts["ab_explicit_fixture_match" if accepted else "ab_explicit_fixture_no_match"] = 1
    if missed:
        counts["missed_explicit_fixture_match" if accepted else "missed_explicit_fixture_no_match"] = 1
        counts["missed_explicit_fixture_match_not_shortlisted"] = int(accepted and not stage["ranker_shortlist"])
    return counts


def summarize_dev_evidence(corpus: list[dict], tasks: list[dict], rows: list[dict]) -> dict:
    if any(d.get("split") != "dev" for d in corpus) or any(t.get("split") != "dev" for t in tasks):
        raise ValueError("Expected Dev fixtures only")
    docs = {replay.document_id(d): d for d in corpus}
    task_by_id = {t["case_id"]: t for t in tasks}
    if len(docs) != len(corpus) or len(task_by_id) != len(tasks):
        raise ValueError("Duplicate fixture")
    modes, tracks = defaultdict(Counter), defaultdict(Counter)
    for row in rows:
        if row.get("split") != "dev" or row.get("mode") not in MODES or row.get("case_id") not in task_by_id:
            raise ValueError("Expected only Dev observations")
        task = task_by_id[row["case_id"]]
        if row.get("track") != task["track"]:
            raise ValueError("Unexpected Dev track")
        counts = _observe(row, task, docs)
        modes[row["mode"]].update(counts)
        tracks[f"{row['mode']}/{task['track']}"].update(counts)
    def shaped(groups):
        return {k: {f: c[f] for f in FIELDS} for k, c in sorted(groups.items())}
    return {"scope": "dev_fixture_evidence_only", "rows": len(rows),
            "by_mode": shaped(modes), "by_track": shaped(tracks)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    # Filter immediately; no Holdout query, label, or report contributes.
    tasks = [t for t in json.loads((replay.DATA / "tasks.json").read_text(encoding="utf-8")) if t["split"] == "dev"]
    docs = [d for d in json.loads((replay.DATA / "corpus.json").read_text(encoding="utf-8")) if d["split"] == "dev"]
    hashes = replay.hashes()
    result = summarize_dev_evidence(docs, tasks, read_dev_replay(args.replay, tasks, hashes))
    result["data_sha256"] = hashes
    with args.output.open("x", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    print(json.dumps(result["by_mode"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
