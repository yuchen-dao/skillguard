"""Unified CLI for SkillGuard: inspect, catalog, resolve (local+online), import, feedback, status, serve-mcp."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys

from . import __version__
from .bilingual_dict import cedict_install_dir, cedict_status
from .cedict_asset import import_dictionary
from .client_init import apply_ops, plan_init
from .document_review import review_document
from .engine import ProgressiveEvaluationPipeline, assess_skill, VENDOR_RULES_DIR
from .library_manager import SkillLibraryManager
from .mcp_server import SkillGuardMCPServer, main as mcp_main
from .online_discovery import default_public_index_path
from .paths import get_cache_breakdown_bytes, get_cache_layout, resolve_asset_path
from .shard_syncer import local_signed_snapshot_status


def _emit_cli_error(exc: Exception, *, as_json: bool = False, target: str | None = None) -> int:
    if os.environ.get("SKILLGUARD_DEBUG") == "1":
        raise exc
    if as_json:
        payload: dict[str, object] = {
            "ok": False,
            "error_type": type(exc).__name__,
            "message": str(exc),
        }
        if target is not None:
            payload["target"] = target
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"[ERR] {type(exc).__name__}: {exc}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = argparse.ArgumentParser(prog="skillguard", description=__doc__)
    parser.add_argument("--version", action="version", version=f"skillguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Audit a local skill folder, .md file, or GitHub repo/URL.")
    p_ins.add_argument("target", type=str)
    p_ins.add_argument("--json", action="store_true")

    p_review = sub.add_parser("review-document", help="Read-only editorial feedback on a local .md/.txt document (not skill admission).")
    p_review.add_argument("path", type=Path)
    p_review.add_argument("--json", action="store_true")

    p_cat = sub.add_parser("catalog", help="Evaluate all skills in a local directory.")
    p_cat.add_argument("path", type=Path)
    p_cat.add_argument("--cache", type=Path, default=None)
    p_cat.add_argument("--sub-category", default=None)
    p_cat.add_argument("--json", action="store_true")

    p_res = sub.add_parser("resolve", help="Resolve the best vetted skill for a task (local library + optional online GitHub).")
    p_res.add_argument("task", type=str)
    p_res.add_argument("--online", action="store_true", help="Allow live online GitHub discovery if local library has no match.")
    p_res.add_argument("--llm", action="store_true", help="Request optional host-injected query planning (stock CLI has no provider; deterministic fallback).")
    p_res.add_argument("--min-tier", choices=["A", "B", "C"], default="B")
    p_res.add_argument("--sub-category", default=None)
    p_res.add_argument("--budget", type=int, default=1400)
    p_res.add_argument("--json", action="store_true")

    p_imp = sub.add_parser("import", help="Batch-vet and import A/B skills from a local folder or GitHub repo into ~/.skillguard/library.")
    p_imp.add_argument("source", type=str)
    p_imp.add_argument("--min-tier", choices=["A", "B", "C"], default="B")
    p_imp.add_argument("--json", action="store_true")

    p_fb = sub.add_parser("feedback", help="Record PASS/FAIL task outcome to promote or demote a skill.")
    p_fb.add_argument("skill_name", type=str)
    p_fb.add_argument("verdict", choices=["PASS", "FAIL"])
    p_fb.add_argument("--delta", type=float, default=None)
    p_fb.add_argument("--notes", type=str, default="")
    p_fb.add_argument("--json", action="store_true")

    p_sbx = sub.add_parser("verify-sandbox", help="Run Tier-3 isolated Docker/subprocess verification checks on a skill.")
    p_sbx.add_argument("target", type=str)
    p_sbx.add_argument("--mode", choices=["auto", "docker", "subprocess"], default="auto")
    p_sbx.add_argument("--timeout", type=int, default=15)
    p_sbx.add_argument("--apply-feedback", action="store_true")
    p_sbx.add_argument("--allow-host-subprocess", action="store_true", help="Allow unsandboxed host subprocess fallback if Docker is unavailable.")
    p_sbx.add_argument("--json", action="store_true")

    sub.add_parser("status", help="Show local curated library health and model/online readiness.")
    sub.add_parser("serve-mcp", help="Run the Stdio MCP JSON-RPC 2.0 server.")
    sub.add_parser("mcp", help="Run the Stdio MCP JSON-RPC 2.0 server (alias for serve-mcp).")
    sub.add_parser("doctor", help="Check packaged assets, writable cache dir, and runtime environment.")
    p_dict = sub.add_parser("import-cedict", help="Install a manually obtained local CC-CEDICT .txt/.gz; no network access.")
    p_dict.add_argument("source", type=Path)
    p_dict.add_argument("--data-version", required=True, help="User-reported release/version label of the supplied data.")
    p_dict.add_argument("--source-sha256", help="Optional independently obtained SHA-256 for the original file.")
    p_dict.add_argument("--output-dir", type=Path, help="Destination directory (default: active model directory).")
    p_dict.add_argument("--replace", action="store_true", help="Explicitly replace an existing, different dictionary asset.")

    p_init = sub.add_parser(
        "init",
        help="Non-destructively register SkillGuard MCP and auto-invocation rules for AI coding clients.",
    )
    p_init.add_argument(
        "--client",
        required=True,
        help="Target client(s): claude, cursor, antigravity, codex, gemini, all (comma-separated allowed).",
    )
    p_init.add_argument("--scope", choices=["project", "user"], default="project")
    p_init.add_argument("--project-dir", type=Path, default=None)
    p_init.add_argument("--config-path", type=Path, default=None)
    p_init.add_argument("--with-hook", action="store_true", help="Also inject UserPromptSubmit reminder hook (Claude).")
    p_init.add_argument("--dry-run", action="store_true", help="Preview changes and unified diffs without writing files.")
    p_init.add_argument("--uninstall", action="store_true", help="Remove only SkillGuard entries and managed rule blocks.")
    p_init.add_argument("--force", action="store_true", help="Allow overwriting unmanaged standalone rule files.")
    p_init.add_argument(
        "--unpinned",
        action="store_true",
        help="Write floating `uvx skillguard-mcp` instead of pinning to the current package version.",
    )
    p_init.add_argument(
        "--pin-version",
        type=str,
        default=None,
        help="Pin `uvx --from skillguard-mcp==VERSION` to an explicit release version (default: installed version).",
    )

    args = parser.parse_args(argv)

    if args.command == "inspect":
        target_p = Path(args.target)
        try:
            if target_p.exists():
                out = SkillLibraryManager().inspect_target(str(target_p))
            else:
                out = SkillLibraryManager().inspect_target(args.target)
        except (ValueError, FileNotFoundError, IsADirectoryError, PermissionError, OSError, sqlite3.Error) as exc:
            return _emit_cli_error(exc, as_json=args.json, target=args.target)
        if args.json or out["source_type"] == "github":
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            rep = out["assessment"]
            qg = rep["quality_grade"]
            pp = rep["purpose_profile"]
            print(f"=== SkillGuard Scorecard: {rep['name']} ===")
            print(f"  Quality Tier  : {qg['tier']} ({qg['sub_tier']}) | Substance: {qg['substance_score']}/100")
            print(f"  Hierarchy Tag : {pp.get('hierarchy_path') or 'abstain'} (confidence: {pp.get('confidence_tier')})")
            if rep["review_reasons"]:
                print(f"  [RED] Blocked : {', '.join(rep['review_reasons'])}")
            if rep["spec_warnings"]:
                print(f"  [YEL] Warning : {', '.join(sorted({w['rule'] for w in rep['spec_warnings']}))}")
        return 0

    if args.command == "review-document":
        out = review_document(args.path)
        if args.json:
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print(f"Document editorial review: {out['status']} ({out['reason']})")
            print(f"  Characterization: {out['classification']}")
            print(f"  Observations: {', '.join(out['observed_dimensions']) or 'none'}")
            print(f"  Review next: {', '.join(out['review_next']) or 'none'}")
            print("  Advisory only; does not evaluate or authorize skill admission or execution.")
        return 0 if out["status"] == "reviewed" else 2

    if args.command == "catalog":
        try:
            pipe = ProgressiveEvaluationPipeline(cache_path=args.cache, enable_semantic_views=False)
            try:
                cat = pipe.ingest_catalog(args.path)
                if args.sub_category:
                    pipe.apply_task_filter(cat, sub_category=args.sub_category)
            finally:
                pipe.close()
        except (ValueError, FileNotFoundError, IsADirectoryError, PermissionError, OSError, sqlite3.Error) as exc:
            return _emit_cli_error(exc, as_json=args.json, target=str(args.path))
        if args.json:
            print(json.dumps(cat, ensure_ascii=False, indent=2))
        else:
            print(f"Assessed: {cat['assessed']} | Tiers: {cat['quality_tier_counts']} | SubDomains: {cat['sub_category_counts']}")
        return 0

    if args.command == "verify-sandbox" and Path(args.target).exists() and not args.apply_feedback:
        try:
            out = SkillLibraryManager().verify_skill_sandbox(
                args.target,
                mode=args.mode,
                timeout_sec=args.timeout,
                apply_feedback=False,
                allow_host_subprocess=args.allow_host_subprocess,
                caller_context="cli",
            )
        except (ValueError, FileNotFoundError, IsADirectoryError, PermissionError, OSError, sqlite3.Error) as exc:
            return _emit_cli_error(exc, as_json=args.json, target=args.target)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    if args.command in {"serve-mcp", "mcp"}:
        return mcp_main()

    if args.command == "init":
        if args.unpinned and not args.uninstall:
            print(
                "[WARN] --unpinned uses floating `uvx skillguard-mcp` (auto-updates on future releases).",
                file=sys.stderr,
            )
        try:
            ops = plan_init(
                args.client,
                scope=args.scope,
                project_dir=args.project_dir,
                config_path=args.config_path,
                with_hook=args.with_hook,
                uninstall=args.uninstall,
                force=args.force,
                pinned=not args.unpinned,
                pin_version=args.pin_version,
            )
        except ValueError as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 2
        code, report = apply_ops(ops, dry_run=args.dry_run)
        if report:
            print(report)
        return code

    if args.command == "import-cedict":
        try:
            out = import_dictionary(args.source.expanduser(), args.output_dir.expanduser() if args.output_dir else cedict_install_dir(),
                                    data_version=args.data_version, source_sha256=args.source_sha256,
                                    replace=args.replace)
        except (ValueError, OSError) as exc:
            return _emit_cli_error(exc, as_json=True)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    if args.command == "doctor":
        snap_path = default_public_index_path()
        try:
            rules_path = resolve_asset_path("rules/AGENTS.md")
        except FileNotFoundError:
            rules_path = None
        layout = get_cache_layout()
        cache_dir = layout["root"]
        breakdown = get_cache_breakdown_bytes(cache_dir)
        usage_mb = round(breakdown["total"] / (1024 * 1024), 2)
        breakdown_mb = {
            k: round(breakdown[k] / (1024 * 1024), 2)
            for k in ("http_cache", "git_cache", "quarantine")
        }
        try:
            quota_mb = float(os.environ.get("SKILLGUARD_MAX_CACHE_MB", "50"))
        except ValueError:
            quota_mb = 50.0
        snap_generated_at = None
        if snap_path and snap_path.is_file():
            try:
                import gzip

                with gzip.open(snap_path, "rt", encoding="utf-8") as fh:
                    snap_generated_at = json.load(fh).get("generated_at_utc")
            except (OSError, ValueError):
                snap_generated_at = None
        pin_status: dict[str, str] = {}
        cwd_p = Path.cwd()
        home_p = Path.home()
        for label, cfg_p in (
            ("claude_project", cwd_p / ".mcp.json"),
            ("cursor_project", cwd_p / ".cursor" / "mcp.json"),
            ("gemini_project", cwd_p / ".gemini" / "settings.json"),
            ("antigravity_user", home_p / ".gemini" / "antigravity" / "mcp_config.json"),
        ):
            if cfg_p.is_file():
                try:
                    raw_cfg = json.loads(cfg_p.read_text(encoding="utf-8-sig"))
                    sg = (raw_cfg.get("mcpServers") or {}).get("skillguard")
                    if isinstance(sg, dict):
                        sg_args = sg.get("args") or []
                        pinned_arg = next((str(a) for a in sg_args if str(a).startswith("skillguard-mcp==")), None)
                        if pinned_arg:
                            pin_ver = pinned_arg.split("==", 1)[1]
                            pin_status[label] = (
                                f"pinned ({pin_ver})"
                                if pin_ver == __version__
                                else f"pinned_outdated ({pin_ver} vs {__version__}; re-run `skillguard init`)"
                            )
                        else:
                            pin_status[label] = "unpinned (re-run `skillguard init` to pin)"
                except (OSError, ValueError, TypeError):
                    pass
        diag = {
            "version": __version__,
            "python": sys.version.split()[0],
            "snapshot_path": str(snap_path) if snap_path else None,
            "snapshot_exists": bool(snap_path and snap_path.is_file()),
            "snapshot_generated_at_utc": snap_generated_at,
            "signed_index": local_signed_snapshot_status(
                os.getenv("SKILLGUARD_SIGNED_INDEX_DIR") or None,
                os.getenv("SKILLGUARD_SIGNED_INDEX_PUBLIC_KEY_FILE") or None,
            ),
            "cedict": cedict_status(),
            "vendor_rules_dir": str(VENDOR_RULES_DIR),
            "vendor_rules_exists": VENDOR_RULES_DIR.is_dir(),
            "rules_asset_path": str(rules_path) if rules_path else None,
            "cache_dir": str(cache_dir),
            "cache_usage_mb": usage_mb,
            "cache_breakdown_mb": breakdown_mb,
            "cache_quota_mb": quota_mb,
            "init_pin_status": pin_status,
            "github_token_configured": bool(
                os.environ.get("SKILLGUARD_GITHUB_TOKEN")
                or os.environ.get("GITHUB_TOKEN")
                or os.environ.get("GH_TOKEN")
            ),
        }
        print(json.dumps(diag, ensure_ascii=False, indent=2))
        return 0

    try:
        mgr = SkillLibraryManager()
    except (ValueError, FileNotFoundError, IsADirectoryError, PermissionError, OSError, sqlite3.Error) as exc:
        return _emit_cli_error(exc, as_json=bool(getattr(args, "json", False)))

    if args.command == "status":
        try:
            print(json.dumps(mgr.get_status(), ensure_ascii=False, indent=2))
        except (ValueError, FileNotFoundError, IsADirectoryError, PermissionError, OSError, sqlite3.Error) as exc:
            return _emit_cli_error(exc, as_json=False)
        return 0

    if args.command == "resolve":
        try:
            if args.budget <= 0:
                raise ValueError("--budget must be a positive integer")
            if args.llm:
                from .openai_provider import OpenAIQueryProvider
                from .semantic_provider import SemanticPlanner

                provider = OpenAIQueryProvider.from_env()
                if provider is not None:
                    mgr.searcher.semantic_planner = SemanticPlanner(provider)
            out = mgr.resolve_for_task(
                args.task,
                enable_online_search=args.online,
                use_llm=args.llm,
                sub_category=args.sub_category,
                min_tier=args.min_tier,
                token_budget=args.budget,
            )
        except (ValueError, FileNotFoundError, IsADirectoryError, PermissionError, OSError, sqlite3.Error) as exc:
            return _emit_cli_error(exc, as_json=args.json)
        if args.json:
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print(f"Status: {out['status']} (source={out['source']}, online={out['online_searched']})")
            sel = out.get("selected")
            if sel:
                br = sel["brief"]
                disp_name = sel.get("logical_name") or sel.get("name") or ""
                if not disp_name or disp_name == ".":
                    raw_p = str(sel.get("path") or "")
                    disp_name = raw_p if (raw_p and raw_p != ".") else Path(str(sel.get("abs_path") or "")).name or raw_p
                print(
                    f"Selected: {disp_name} [{sel['quality_tier']} | {sel['substance_score']}/100] "
                    f"(tokens: {br['injected_tokens']}/{br['full_package_tokens']}, saved {br['savings_pct']}%)"
                )
                print("-" * 60)
                print(br["brief_markdown"])
            else:
                print(out.get("message", "No vetted skill selected."))
        return 0

    if args.command == "import":
        try:
            out = mgr.import_collection(args.source, min_tier=args.min_tier)
        except (ValueError, FileNotFoundError, IsADirectoryError, PermissionError, OSError, sqlite3.Error) as exc:
            return _emit_cli_error(exc, as_json=args.json, target=args.source)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    if args.command == "feedback":
        try:
            out = mgr.record_outcome(args.skill_name, verdict=args.verdict, task_gain_delta=args.delta, notes=args.notes)
        except (ValueError, FileNotFoundError, IsADirectoryError, PermissionError, OSError, sqlite3.Error) as exc:
            return _emit_cli_error(exc, as_json=args.json, target=args.skill_name)
        payload = {"ok": True, **out} if args.json else out
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if args.command == "verify-sandbox":
        try:
            out = mgr.verify_skill_sandbox(
                args.target,
                mode=args.mode,
                timeout_sec=args.timeout,
                apply_feedback=args.apply_feedback,
                allow_host_subprocess=args.allow_host_subprocess,
                caller_context="cli",
            )
        except (ValueError, FileNotFoundError, IsADirectoryError, PermissionError, OSError, sqlite3.Error) as exc:
            return _emit_cli_error(exc, as_json=args.json, target=args.target)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
