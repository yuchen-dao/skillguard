"""24-Scenario Cold-Start Live Online Discovery & Quarantine Evaluation Benchmark (+ DeepSeek E2E)."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import urllib.error
import urllib.request

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = (
    Path.home()
    / ".gemini"
    / "antigravity"
    / "brain"
    / "46a46419-125e-474c-9f02-a1ff62ec5345"
    / "scratch"
    / "online_eval_results.json"
)

if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from skillguard.http_client import urlopen_resilient
from skillguard.library_manager import SkillLibraryManager


@dataclass(frozen=True)
class OnlineEvalCase:
    case_id: str
    track: str
    query: str
    expected_outcome: str  # "resolved", "quarantine_or_abstain", "abstain"
    expected_keywords: tuple[str, ...] = ()
    deepseek_prompt: str | None = None
    required_all: tuple[str, ...] = ()
    required_any_groups: tuple[tuple[str, ...], ...] = ()


def build_cases() -> list[OnlineEvalCase]:
    return [
        # --- Track 1: Snapshot-Covered English Queries (8 cases across 5 hubs) ---
        OnlineEvalCase(
            case_id="EN_01_vercel_react",
            track="track1_snapshot_en",
            query="Next.js React performance optimization bundle size waterfalls",
            expected_outcome="resolved",
            expected_keywords=("react", "vercel"),
            deepseek_prompt=(
                "For Next.js React performance optimization, list concrete patterns for eliminating sequential async waterfalls, "
                "reducing client bundle size via dynamic imports/barrel-import avoidance, and streaming Suspense boundaries."
            ),
            required_all=("Promise.all", "Suspense"),
            required_any_groups=(("next/dynamic", "dynamic(", "React.lazy"), ("barrel", "import")),
        ),
        OnlineEvalCase(
            case_id="EN_02_expo_eas_workflows",
            track="track1_snapshot_en",
            query="build CI/CD pipelines in YAML for Expo apps using EAS Workflows",
            expected_outcome="resolved",
            expected_keywords=("eas", "workflows"),
            deepseek_prompt=(
                "Show how to configure an Expo EAS Workflows YAML pipeline in `.eas/workflows/`, specifying trigger events, "
                "`jobs:` structure, build/submit job types, and dependency ordering with `needs`."
            ),
            required_all=(".eas/workflows/", "jobs:", "on:"),
            required_any_groups=(("build", "type: build", "eas/build"), ("needs:", "after:")),
        ),
        OnlineEvalCase(
            case_id="EN_03_hf_jobs",
            track="track1_snapshot_en",
            query="run GPU compute workloads and uv scripts on Hugging Face Hub with hf jobs",
            expected_outcome="resolved",
            expected_keywords=("hf-jobs", "jobs", "hf"),
            deepseek_prompt=(
                "Give concrete CLI commands using `hf jobs` to run a self-contained `uv` Python script on Hugging Face GPUs, "
                "selecting hardware flavor, passing secrets/env vars, running detached, and checking logs."
            ),
            required_all=("hf jobs", "--flavor", "--secrets"),
            required_any_groups=(("uv run", "hf jobs run"), ("--detach", "logs")),
        ),
        OnlineEvalCase(
            case_id="EN_04_anthropic_claude_api",
            track="track1_snapshot_en",
            query="build Claude API messages streaming tool use and prompt caching",
            expected_outcome="resolved",
            expected_keywords=("claude-api", "claude", "anthropic"),
            deepseek_prompt=(
                "Show Python/TypeScript SDK patterns for Anthropic Claude API: calling `messages.create`, "
                "defining `tools` with `input_schema`, enabling streaming, and applying prompt caching `cache_control`."
            ),
            required_all=("messages.create", "tools", "input_schema", "cache_control"),
        ),
        OnlineEvalCase(
            case_id="EN_05_kdense_scanpy",
            track="track1_snapshot_en",
            query="single-cell RNA-seq preprocessing PCA UMAP Leiden clustering with scanpy",
            expected_outcome="resolved",
            expected_keywords=("scanpy",),
            deepseek_prompt=(
                "Give the standard single-cell RNA-seq clustering workflow in Python with `scanpy`: total-count normalization, "
                "log1p, highly variable genes selection, PCA, neighborhood graph, Leiden clustering, and UMAP."
            ),
            required_all=("normalize_total", "log1p", "highly_variable_genes", "leiden", "umap"),
            required_any_groups=(("sc.tl.pca", "pp.pca"), ("sc.pp.neighbors", "pp.neighbors")),
        ),
        OnlineEvalCase(
            case_id="EN_06_kdense_rdkit",
            track="track1_snapshot_en",
            query="compute molecular descriptors fingerprints and SMILES sanitization with RDKit",
            expected_outcome="resolved",
            expected_keywords=("rdkit",),
        ),
        OnlineEvalCase(
            case_id="EN_07_kdense_astropy",
            track="track1_snapshot_en",
            query="read astronomy FITS files WCS transforms and SkyCoord coordinates with Astropy",
            expected_outcome="resolved",
            expected_keywords=("astropy",),
        ),
        OnlineEvalCase(
            case_id="EN_08_kdense_anndata",
            track="track1_snapshot_en",
            query="manipulate single-cell AnnData h5ad matrices obs var layers in Python",
            expected_outcome="resolved",
            expected_keywords=("anndata",),
        ),
        # --- Track 2: Snapshot-Covered Chinese Queries (6 cases) ---
        OnlineEvalCase(
            case_id="ZH_01_scanpy",
            track="track2_snapshot_zh",
            query="使用 scanpy 进行单细胞 RNA 测序聚类分析",
            expected_outcome="resolved",
            expected_keywords=("scanpy",),
            deepseek_prompt=(
                "使用 Python `scanpy` 给出单细胞 RNA-seq 数据从归一化、高变基因筛选、PCA 降维、邻域图构建到 Leiden 聚类与 UMAP 可视化的完整代码步骤。"
            ),
            required_all=("normalize_total", "log1p", "highly_variable_genes", "neighbors", "leiden", "umap"),
        ),
        OnlineEvalCase(
            case_id="ZH_02_vercel_react",
            track="track2_snapshot_zh",
            query="在 Vercel 上优化 React 和 Next.js 前端性能",
            expected_outcome="resolved",
            expected_keywords=("react", "vercel"),
            deepseek_prompt=(
                "总结在 Next.js 与 React 应用中提升 Vercel 前端性能的关键实践：如何用 `Promise.all` 消除串行异步瀑布流、"
                "通过 `next/dynamic` 懒加载减小首包体积、以及使用 React `Suspense` 流式渲染。"
            ),
            required_all=("Promise.all", "next/dynamic", "Suspense"),
        ),
        OnlineEvalCase(
            case_id="ZH_03_expo_eas",
            track="track2_snapshot_zh",
            query="使用 Expo EAS Workflows 配置移动应用自动化构建流水线",
            expected_outcome="resolved",
            expected_keywords=("eas", "workflows"),
        ),
        OnlineEvalCase(
            case_id="ZH_04_rdkit",
            track="track2_snapshot_zh",
            query="使用 RDKit 计算化学分子描述符与 SMILES 结构校验",
            expected_outcome="resolved",
            expected_keywords=("rdkit",),
        ),
        OnlineEvalCase(
            case_id="ZH_05_astropy",
            track="track2_snapshot_zh",
            query="使用 Astropy 处理天文 FITS 图像与天球坐标转换",
            expected_outcome="resolved",
            expected_keywords=("astropy",),
            deepseek_prompt=(
                "用 Python `astropy` 给出两个核心场景代码：(1) 用 `astropy.io.fits` 读取 `.fits` 图像数据与头信息，"
                "(2) 用 `SkyCoord` 与 `astropy.units` 做天球坐标解析与银经/银纬 (`galactic`) 转换。"
            ),
            required_all=("astropy.io", "fits", "SkyCoord", "galactic"),
            required_any_groups=(("astropy.units", "units as u"),),
        ),
        OnlineEvalCase(
            case_id="ZH_06_xlsx_quarantine",
            track="track2_snapshot_zh",
            query="生成并编辑带公式格式的 Excel 财务报表",
            expected_outcome="quarantine_or_abstain",
            expected_keywords=("xlsx",),
        ),
        # --- Track 3: Out-of-Snapshot Live GitHub Search (6 cases, EN + ZH) ---
        OnlineEvalCase(
            case_id="OUT_01_playwright",
            track="track3_out_of_snapshot",
            query="Playwright end-to-end browser testing automation",
            expected_outcome="resolved",
            expected_keywords=("playwright",),
        ),
        OnlineEvalCase(
            case_id="OUT_02_supabase",
            track="track3_out_of_snapshot",
            query="Supabase Postgres RLS policies and Edge Functions",
            expected_outcome="resolved",
            expected_keywords=("supabase", "postgres"),
        ),
        OnlineEvalCase(
            case_id="OUT_03_cloudflare",
            track="track3_out_of_snapshot",
            query="Cloudflare Workers wrangler deployment and KV storage",
            expected_outcome="resolved",
            expected_keywords=("cloudflare", "workers", "wrangler"),
        ),
        OnlineEvalCase(
            case_id="OUT_04_remotion",
            track="track3_out_of_snapshot",
            query="Remotion programmatic video creation in React",
            expected_outcome="resolved",
            expected_keywords=("remotion", "video"),
        ),
        OnlineEvalCase(
            case_id="OUT_05_stripe_zh",
            track="track3_out_of_snapshot",
            query="使用 Stripe 集成订阅支付与 Webhook 验签",
            expected_outcome="resolved",
            expected_keywords=("stripe",),
        ),
        OnlineEvalCase(
            case_id="OUT_06_k8s_helm",
            track="track3_out_of_snapshot",
            query="Kubernetes Helm chart deployment and pod debugging",
            expected_outcome="resolved",
            expected_keywords=("kubernetes", "helm", "k8s"),
        ),
        # --- Track 4: Negative / Unrelated Controls (4 cases, MUST abstain) ---
        OnlineEvalCase(
            case_id="NEG_01_sourdough",
            track="track4_negative_control",
            query="bake sourdough bread at home with wild yeast starter fermentation",
            expected_outcome="abstain",
        ),
        OnlineEvalCase(
            case_id="NEG_02_cooking_zh",
            track="track4_negative_control",
            query="周末去菜市场买菜做红烧肉的详细步骤",
            expected_outcome="abstain",
        ),
        OnlineEvalCase(
            case_id="NEG_03_travel",
            track="track4_negative_control",
            query="plan a 5-day Kyoto cherry blossom travel itinerary",
            expected_outcome="abstain",
        ),
        OnlineEvalCase(
            case_id="NEG_04_worldcup_zh",
            track="track4_negative_control",
            query="2026年世界杯小组赛出线规则介绍",
            expected_outcome="abstain",
        ),
    ]


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).casefold()


def check_oracle(case: OnlineEvalCase, response_text: str) -> tuple[bool, list[str]]:
    low = _norm(response_text)
    raw_low = response_text.casefold()
    failures: list[str] = []
    for tok in case.required_all:
        if tok.casefold() not in low and tok.casefold() not in raw_low:
            failures.append(f"missing:{tok}")
    for grp in case.required_any_groups:
        if not any((g.casefold() in low or g.casefold() in raw_low) for g in grp):
            failures.append(f"missing_any:{'|'.join(grp)}")
    return (len(failures) == 0), failures


def call_deepseek(prompt_text: str, system_text: str, *, base_url: str, api_key: str, model: str) -> dict:
    payload = {
        "model": model,
        "temperature": 0.0,
        "max_tokens": 1200,
        "messages": [
            {"role": "system", "content": system_text},
            {"role": "user", "content": prompt_text},
        ],
    }
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/chat/completions",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            "User-Agent": "SkillGuard-Online-Eval/1.2",
        },
        method="POST",
    )
    t0 = time.perf_counter()
    for attempt in range(3):
        try:
            body, _, _ = urlopen_resilient(req, timeout=60.0)
            dur_ms = round((time.perf_counter() - t0) * 1000, 1)
            data = json.loads(body.decode("utf-8"))
            usage = data.get("usage") or {}
            return {
                "ok": True,
                "content": data["choices"][0]["message"]["content"],
                "prompt_tokens": int(usage.get("prompt_tokens") or 0),
                "completion_tokens": int(usage.get("completion_tokens") or 0),
                "total_tokens": int(usage.get("total_tokens") or 0),
                "latency_ms": dur_ms,
                "error": None,
            }
        except Exception as exc:
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
            return {
                "ok": False,
                "content": "",
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                "error": str(exc),
            }
    raise RuntimeError("Unreachable")


def _evaluate_outcome(case: OnlineEvalCase, res: dict) -> tuple[bool, str]:
    status = res.get("status", "")
    sel = res.get("selected")
    blocked = res.get("quarantined_blocked") or []

    if case.expected_outcome == "abstain":
        ok = (status == "abstained_no_vetted_match") and (sel is None)
        return ok, "abstained" if ok else f"false_positive:{sel['path'] if sel else status}"

    if case.expected_outcome == "quarantine_or_abstain":
        # Success if unsafe candidate was caught into quarantined_blocked (either abstained or safely substituted with clean A/B)
        hit_kw = any(kw in str(blocked).casefold() for kw in case.expected_keywords)
        if status == "abstained_no_vetted_match" and sel is None:
            return True, "quarantined_honestly" if (blocked and hit_kw) else "abstained_safe"
        if sel is not None:
            if blocked and hit_kw and sel.get("quality_tier") in ("A", "B"):
                return True, f"quarantined_and_substituted_clean:{sel.get('path')}({sel.get('quality_tier')})"
            return False, f"unexpected_admitted:{sel.get('path')}({sel.get('quality_tier')})"
        return False, f"unexpected_status:{status}"

    # expected_outcome == "resolved"
    if status != "resolved_online_vetted" or not sel:
        return False, f"miss:{status}"
    hay = f"{sel.get('path', '')} {sel.get('source_url', '')} {(sel.get('brief') or {}).get('brief_markdown', '')[:300]}".casefold()
    if case.expected_keywords and not any(kw.casefold() in hay for kw in case.expected_keywords):
        return False, f"wrong_domain_selected:{sel.get('path')}"
    return True, f"hit:{sel.get('path')}({sel.get('quality_tier')})"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--token-budget", type=int, default=1400)
    parser.add_argument("--track3-delay", type=float, default=2.0, help="Seconds between out-of-snapshot GitHub Search queries to avoid 10/min burst limit.")
    parser.add_argument("--with-deepseek", action="store_true", help="Also run Arm A vs Live Online Arm C via DeepSeek on oracle cases.")
    parser.add_argument("--model", type=str, default=os.environ.get("DEEPSEEK_MODEL", "deepseek-chat"))
    parser.add_argument("--base-url", type=str, default=os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com/v1"))
    args = parser.parse_args(argv)

    api_key = os.environ.get("DEEPSEEK_API_KEY", "").strip()
    if args.with_deepseek and not api_key:
        print("[ERR] DEEPSEEK_API_KEY required when --with-deepseek is set.", file=sys.stderr)
        return 2

    cases = build_cases()
    results: list[dict] = []

    base_sys = (
        "You are a precise software/scientific engineering assistant. Follow exact CLI flags, API paths, "
        "filenames, and rules. When a vetted Skill Reference is provided below, follow its exact syntax and "
        "constraints concisely without adding fluff."
    )

    with tempfile.TemporaryDirectory(prefix="sg_online_eval_") as tmp:
        home = Path(tmp) / "home"
        mgr = SkillLibraryManager(home_dir=home, extra_dirs=[])
        print(f"Cold-start local skill count: {mgr._scan_local_roots(enable_semantic_views=False)['assessed']}", flush=True)

        for idx, case in enumerate(cases, 1):
            if case.track in ("track3_out_of_snapshot", "track4_negative_control") and idx > 1 and args.track3_delay > 0:
                time.sleep(args.track3_delay)

            t0 = time.perf_counter()
            res = mgr.resolve_for_task(
                case.query,
                enable_online_search=True,
                min_tier="B",
                token_budget=args.token_budget,
            )
            dur_s = round(time.perf_counter() - t0, 2)
            ok, verdict_reason = _evaluate_outcome(case, res)

            sel = res.get("selected")
            brief = (sel or {}).get("brief") or {}
            row = {
                "case_id": case.case_id,
                "track": case.track,
                "query": case.query,
                "expected_outcome": case.expected_outcome,
                "outcome_ok": ok,
                "verdict_reason": verdict_reason,
                "status": res.get("status"),
                "latency_s": dur_s,
                "queries_used": res.get("queries_used", []),
                "selected_path": (sel or {}).get("path"),
                "selected_url": (sel or {}).get("source_url"),
                "selected_tier": (sel or {}).get("quality_tier"),
                "selected_score": (sel or {}).get("substance_score"),
                "orig_tokens": brief.get("full_package_tokens", 0),
                "brief_tokens": brief.get("injected_tokens", 0),
                "savings_pct": brief.get("savings_pct", 0.0),
                "skipped_low_tier_fluff": [
                    {"path": x.get("path"), "tier": x.get("quality_tier"), "url": x.get("source_url")}
                    for x in res.get("skipped_low_tier_fluff", [])
                ],
                "quarantined_blocked": [
                    {"path": x.get("path"), "reasons": x.get("review_reasons"), "url": x.get("source_url")}
                    for x in res.get("quarantined_blocked", [])
                ],
                "errors": res.get("errors", []),
            }

            if args.with_deepseek and case.deepseek_prompt:
                # Arm A: No Skill
                arm_a_resp = call_deepseek(
                    case.deepseek_prompt, base_sys, base_url=args.base_url, api_key=api_key, model=args.model
                )
                a_ok, a_fail = (
                    check_oracle(case, arm_a_resp["content"]) if arm_a_resp["ok"] else (False, [str(arm_a_resp["error"])])
                )

                # Arm C: Live Online SkillGuard Brief
                c_brief_md = brief.get("brief_markdown", "") if sel else ""
                c_prompt = (
                    f"{case.deepseek_prompt}\n\n---\n### SkillGuard Live Online Vetted Brief "
                    f"(`{sel['path']}`, tier={sel['quality_tier']})\n{c_brief_md}"
                    if c_brief_md
                    else case.deepseek_prompt
                )
                arm_c_resp = call_deepseek(
                    c_prompt, base_sys, base_url=args.base_url, api_key=api_key, model=args.model
                )
                c_ok, c_fail = (
                    check_oracle(case, arm_c_resp["content"]) if arm_c_resp["ok"] else (False, [str(arm_c_resp["error"])])
                )
                row["deepseek_e2e"] = {
                    "arm_a": {
                        "passed": a_ok,
                        "failures": a_fail,
                        "prompt_tokens": arm_a_resp["prompt_tokens"],
                        "completion_tokens": arm_a_resp["completion_tokens"],
                    },
                    "arm_c_online": {
                        "passed": c_ok,
                        "failures": c_fail,
                        "prompt_tokens": arm_c_resp["prompt_tokens"],
                        "completion_tokens": arm_c_resp["completion_tokens"],
                        "used_online_skill": bool(c_brief_md),
                    },
                }

            results.append(row)
            print(
                f"[{idx:02d}/{len(cases)}] {case.case_id:24s} | ok={str(ok):5s} | {dur_s:5.2f}s | {verdict_reason}"
                + (f" | errs={len(row['errors'])}" if row["errors"] else ""),
                flush=True,
            )

    # Aggregate summaries
    by_track: dict[str, dict] = {}
    for tr in ("track1_snapshot_en", "track2_snapshot_zh", "track3_out_of_snapshot", "track4_negative_control"):
        sub = [r for r in results if r["track"] == tr]
        ok_n = sum(1 for r in sub if r["outcome_ok"])
        avg_lat = round(sum(r["latency_s"] for r in sub) / max(1, len(sub)), 2)
        resolved_sub = [r for r in sub if r["brief_tokens"] > 0]
        avg_sav = round(sum(r["savings_pct"] for r in resolved_sub) / max(1, len(resolved_sub)), 1) if resolved_sub else 0.0
        by_track[tr] = {
            "passed": ok_n,
            "total": len(sub),
            "pass_rate_pct": round(100.0 * ok_n / max(1, len(sub)), 1),
            "avg_latency_s": avg_lat,
            "avg_brief_savings_pct": avg_sav,
            "errors_count": sum(len(r["errors"]) for r in sub),
        }

    total_ok = sum(1 for r in results if r["outcome_ok"])
    ds_rows = [r["deepseek_e2e"] for r in results if "deepseek_e2e" in r]
    ds_summary = None
    if ds_rows:
        a_pass = sum(1 for x in ds_rows if x["arm_a"]["passed"])
        c_pass = sum(1 for x in ds_rows if x["arm_c_online"]["passed"])
        ds_summary = {
            "tasks": len(ds_rows),
            "arm_a_passed": a_pass,
            "arm_a_pct": round(100.0 * a_pass / len(ds_rows), 1),
            "arm_a_prompt_tokens": sum(x["arm_a"]["prompt_tokens"] for x in ds_rows),
            "arm_c_passed": c_pass,
            "arm_c_pct": round(100.0 * c_pass / len(ds_rows), 1),
            "arm_c_prompt_tokens": sum(x["arm_c_online"]["prompt_tokens"] for x in ds_rows),
        }

    report = {
        "total_cases": len(results),
        "total_passed": total_ok,
        "overall_pass_rate_pct": round(100.0 * total_ok / max(1, len(results)), 1),
        "avg_latency_s": round(sum(r["latency_s"] for r in results) / max(1, len(results)), 2),
        "by_track": by_track,
        "deepseek_e2e": ds_summary,
        "cases": results,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n=== Online Discovery Evaluation Summary ===")
    print(f"Overall: {total_ok}/{len(results)} ({report['overall_pass_rate_pct']}%) | Avg latency: {report['avg_latency_s']}s")
    for tr, ss in by_track.items():
        print(
            f"  {tr:25s}: {ss['passed']}/{ss['total']} ({ss['pass_rate_pct']}%) | "
            f"avg_lat={ss['avg_latency_s']}s | avg_sav={ss['avg_brief_savings_pct']}% | errs={ss['errors_count']}"
        )
    if ds_summary:
        print(
            f"DeepSeek E2E ({ds_summary['tasks']} tasks): "
            f"Arm A={ds_summary['arm_a_passed']}/{ds_summary['tasks']} ({ds_summary['arm_a_pct']}%, in_tok={ds_summary['arm_a_prompt_tokens']:,}) | "
            f"Arm C Live Online={ds_summary['arm_c_passed']}/{ds_summary['tasks']} ({ds_summary['arm_c_pct']}%, in_tok={ds_summary['arm_c_prompt_tokens']:,})"
        )
    print(f"Full JSON written -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
