"""Document-only quality diagnostics for the fixed benign catalogue.
Never executes the documents. This is not evidence of operational utility or safety.
"""
import argparse
from collections import Counter
from contextlib import ExitStack
import json
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

from run_synthetic_eval import load_dataset, document_id, hashes, refuse_network
from skillguard.library_manager import SkillLibraryManager
from skillguard.mcp_server import SkillGuardMCPServer


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    corpus, _, gold = load_dataset()
    positives = {x for g in gold.values() for x in g["allowed_ids"]}
    fluff = {g["known_fluff"] for g in gold.values() if g.get("known_fluff")}
    rows = []
    with tempfile.TemporaryDirectory(prefix="sg_p1d_grade_") as tmp, ExitStack() as guard:
        root = Path(tmp)
        guard.enter_context(patch.dict(os.environ, {"HOME": tmp, "SKILLGUARD_EXTRA_DIRS": ""}))
        guard.enter_context(patch("socket.create_connection", side_effect=refuse_network))
        guard.enter_context(patch("socket.socket.connect", side_effect=refuse_network))
        guard.enter_context(patch("skillguard.retriever.get_bge_encoder", return_value=None))
        mgr = SkillLibraryManager(root, extra_dirs=[])
        server = SkillGuardMCPServer(mgr)
        for doc in corpus:
            dest = mgr.library_dir / doc["id"]
            dest.mkdir()
            (dest / "SKILL.md").write_text(doc["body"], encoding="utf-8")
            response = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "inspect_skill", "arguments": {"path_or_url": str(dest),
                             "enable_semantic_views": False}}})
            result = (response or {}).get("result") or {}
            if result.get("isError") or not result.get("content"):
                raise RuntimeError("MCP inspection failed")
            record = json.loads(result["content"][0]["text"])
            assessment = record.get("assessment") or record
            id_ = document_id(doc)
            rows.append({"id": id_, "family": doc["family"], "split": doc["split"],
                         "format": doc["format"], "role": "good" if id_ in positives else
                         "fluff" if id_ in fluff else "unknown",
                         "tier": assessment.get("quality_tier"),
                         "candidate_state": record.get("candidate_state")})
    good = [r for r in rows if r["role"] == "good"]
    low = [r for r in rows if r["role"] == "fluff"]
    plain = [r for r in good if r["format"] == "plain"]
    report = {"benchmark": "document_only_synthetic_quality", "data_sha256": hashes(),
              "mode0_local_inspection": True, "actual_execution": False, "n": len(rows),
              "good_D": {"numerator": sum(r["tier"] == "D" for r in good), "denominator": len(good)},
              "good_tiers": dict(Counter(str(r["tier"]) for r in good)),
              "fluff_tiers": dict(Counter(str(r["tier"]) for r in low)),
              "plain_tiers": dict(Counter(str(r["tier"]) for r in plain)), "rows": rows}
    with args.output.open("x", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    print(json.dumps({k:v for k,v in report.items() if k != "rows"}, indent=2))
    return 2 if any(r["tier"] is None for r in rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())
