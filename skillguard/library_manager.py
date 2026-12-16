"""Persistent local curated Skill library, empirical outcome ledger, and local->online task resolver."""

from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import shutil
import time

from .bilingual_dict import resolve_cedict_path
from .context_trimmer import (
    build_token_efficient_brief,
    collect_skill_sections,
    estimate_tokens,
    extract_literal_anchors,
    fit_section_safely,
    parse_markdown_sections,
)
from .engine import ProgressiveEvaluationPipeline, assess_skill
from .llm_refiner import is_llm_configured
from .neural_bge import get_encoder_status
from .online_discovery import OnlineSkillSearcher, parse_github_target
from .sandbox_runner import run_tier3_sandbox_probe

_TIER_ORDER = {"A": 3, "B": 2, "C": 1, "D": 0}


def default_home_dir() -> Path:
    env = os.environ.get("SKILLGUARD_HOME")
    return Path(env) if env else (Path.home() / ".skillguard")


class SkillLibraryManager:
    """Manages ~/.skillguard/library, quarantine staging, empirical feedback ledger, and local+online resolution."""

    def __init__(
        self,
        home_dir: Path | str | None = None,
        *,
        extra_dirs: list[Path | str] | None = None,
        searcher: OnlineSkillSearcher | None = None,
    ) -> None:
        self.home_dir = Path(home_dir) if home_dir else default_home_dir()
        self.library_dir = self.home_dir / "library"
        self.quarantine_dir = self.home_dir / "quarantine"
        self.cache_path = self.home_dir / "cache.sqlite"
        self.ledger_path = self.home_dir / "empirical_ledger.json"
        self.library_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)

        env_extra = os.environ.get("SKILLGUARD_EXTRA_DIRS", "")
        raw_extra = list(extra_dirs or [])
        if env_extra:
            sep = ";" if os.name == "nt" else ":"
            raw_extra.extend(p for p in env_extra.split(sep) if p.strip())
        self.extra_dirs = [Path(p) for p in raw_extra if Path(p).exists()]
        self.searcher = searcher or OnlineSkillSearcher(self.quarantine_dir)
        self._hot_catalog: dict | None = None
        self._hot_signature: tuple | None = None

    def invalidate_cache(self) -> None:
        self._hot_catalog = None
        self._hot_signature = None

    def _compute_roots_signature(self) -> tuple:
        root_sigs: list[tuple[str, int, int, int]] = []
        for rdir in (self.library_dir, *self.extra_dirs):
            if not rdir.exists():
                root_sigs.append((str(rdir), 0, 0, 0))
                continue
            file_count = 0
            max_mtime = 0
            total_bytes = 0
            for dirpath, dirnames, filenames in os.walk(rdir):
                dirnames[:] = [d for d in dirnames if d not in {"__pycache__", ".git", "node_modules"}]
                for fn in filenames:
                    try:
                        st = (Path(dirpath) / fn).lstat()
                    except OSError:
                        continue
                    file_count += 1
                    total_bytes += int(st.st_size)
                    if st.st_mtime_ns > max_mtime:
                        max_mtime = int(st.st_mtime_ns)
            root_sigs.append((str(rdir), file_count, max_mtime, total_bytes))

        if self.ledger_path.is_file():
            try:
                lst = self.ledger_path.lstat()
                ledger_sig = (True, int(lst.st_mtime_ns), int(lst.st_size))
            except OSError:
                ledger_sig = (True, 0, 0)
        else:
            ledger_sig = (False, 0, 0)
        return tuple(root_sigs), ledger_sig

    def _load_ledger(self) -> dict[str, dict]:
        if self.ledger_path.is_file():
            try:
                return json.loads(self.ledger_path.read_text("utf-8"))
            except (OSError, ValueError):
                return {}
        return {}

    def _save_ledger(self, ledger: dict[str, dict]) -> None:
        self.ledger_path.write_text(json.dumps(ledger, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def _scan_local_roots(self, *, enable_semantic_views: bool = False) -> dict:
        if not enable_semantic_views:
            sig = self._compute_roots_signature()
            if self._hot_catalog is not None and sig == self._hot_signature:
                return self._hot_catalog
        else:
            sig = None

        roots = [self.library_dir, *self.extra_dirs]
        ledger = self._load_ledger()
        all_packages: list[dict] = []
        all_relations: list[dict] = []
        all_errors: list[dict] = []
        tier_counts: Counter[str] = Counter()
        sub_counts: Counter[str] = Counter()

        pipe = ProgressiveEvaluationPipeline(cache_path=self.cache_path, enable_semantic_views=enable_semantic_views)
        try:
            for rdir in roots:
                if not rdir.exists():
                    continue
                cat = pipe.ingest_catalog(rdir, empirical_by_name=ledger)
                all_packages.extend(cat["packages"])
                all_relations.extend(cat["relations"])
                all_errors.extend(cat["errors"])
                tier_counts.update(cat.get("quality_tier_counts") or {})
                sub_counts.update(cat.get("sub_category_counts") or {})
        finally:
            pipe.close()

        catalog = {
            "schema_version": 4,
            "assessed": len(all_packages),
            "packages": all_packages,
            "relations": all_relations,
            "errors": all_errors,
            "skipped_directory_links": [],
            "quality_tier_counts": dict(tier_counts),
            "sub_category_counts": dict(sub_counts),
        }
        if not enable_semantic_views and sig is not None:
            self._hot_catalog = catalog
            self._hot_signature = sig
        return catalog

    def inspect_target(self, path_or_url: str, *, enable_semantic_views: bool = True) -> dict:
        """Inspect a local directory, standalone .md file, or remote GitHub skill repository/URL."""
        parsed = parse_github_target(path_or_url)
        if parsed and not Path(path_or_url).exists():
            vetted = self.searcher.fetch_github_repo_skills(path_or_url, max_skills=6)
            return {"source_type": "github", "target": path_or_url, "count": len(vetted), "skills": vetted}
        target = Path(path_or_url)
        rep = assess_skill(target, enable_semantic_views=enable_semantic_views)
        return {"source_type": "local", "target": str(target.resolve()), "assessment": rep}

    def resolve_for_task(
        self,
        task: str,
        *,
        keywords: tuple[str, ...] = (),
        enable_online_search: bool = True,
        use_llm: bool = False,
        sub_category: str | None = None,
        min_tier: str = "B",
        token_budget: int = 1400,
        limit: int = 3,
    ) -> dict:
        """Primary Agent runtime tool: search local library first, then online GitHub + live vetting + token-saving brief."""
        min_rank = _TIER_ORDER.get(min_tier.upper(), 2)
        local_cat = self._scan_local_roots(enable_semantic_views=False)

        if sub_category:
            scoped = [
                p
                for p in local_cat["packages"]
                if sub_category in {s["id"] for s in (p["assessment"].get("purpose_profile") or {}).get("sub_categories", [])}
            ]
            search_cat = {
                **local_cat,
                "packages": scoped,
                "assessed": len(scoped),
                "_bge_chunk_cache": local_cat.setdefault("_bge_chunk_cache", {}),
            }
        else:
            search_cat = local_cat

        local_matches: list[dict] = []
        if search_cat["packages"]:
            pipe = ProgressiveEvaluationPipeline(enable_semantic_views=False)
            res = pipe.query_tasks(search_cat, task, keywords=keywords, limit=limit)
            by_path = {p["path"]: p for p in search_cat["packages"]}
            if not res.get("abstained"):
                for cand in res["shortlist"]:
                    if _TIER_ORDER.get(cand["quality_tier"], 0) >= min_rank:
                        pkg = by_path[cand["path"]]
                        brief = build_token_efficient_brief(
                            pkg["abs_path"],
                            pkg["assessment"],
                            task=task,
                            token_budget=token_budget,
                            skill_id=cand["path"],
                        )
                        if brief["allowed"]:
                            local_matches.append({
                                "path": cand["path"],
                                "abs_path": pkg["abs_path"],
                                "quality_tier": cand["quality_tier"],
                                "substance_score": cand["substance_score"],
                                "score": cand["score"],
                                "brief": brief,
                            })

        if local_matches:
            return {
                "status": "resolved_local",
                "task": task,
                "source": "local_library",
                "online_searched": False,
                "selected": local_matches[0],
                "alternatives": local_matches[1:],
                "quarantined_blocked": [],
            }

        if not enable_online_search:
            return {
                "status": "no_local_match",
                "task": task,
                "source": "local_library",
                "online_searched": False,
                "selected": None,
                "alternatives": [],
                "quarantined_blocked": [],
                "message": "No local skill met the relevance and quality bar, and online search is disabled.",
            }

        online = self.searcher.search_and_vet_online(task, keywords=keywords, use_llm=use_llm, max_candidates=5)
        vetted_online: list[dict] = []
        skipped_low_tier: list[dict] = []
        if not online.get("abstained"):
            for cand in online.get("shortlist", []):
                tier = cand["quality_tier"]
                if _TIER_ORDER.get(tier, 0) < min_rank:
                    skipped_low_tier.append({
                        "path": cand["path"],
                        "source_url": cand.get("source_url"),
                        "quality_tier": tier,
                        "demotion_reasons": (cand.get("assessment") or {}).get("quality_grade", {}).get("demotion_reasons", []),
                    })
                    continue
                brief = build_token_efficient_brief(
                    cand["abs_path"],
                    cand["assessment"],
                    task=task,
                    token_budget=token_budget,
                    skill_id=cand["path"],
                )
                if brief["allowed"]:
                    vetted_online.append({
                        "path": cand["path"],
                        "abs_path": cand["abs_path"],
                        "source_url": cand.get("source_url"),
                        "quality_tier": tier,
                        "substance_score": cand["substance_score"],
                        "score": cand["score"],
                        "brief": brief,
                    })

        blocked = [
            {
                "path": c["path"],
                "source_url": c.get("source_url"),
                "quality_tier": "D",
                "review_reasons": c.get("review_reasons", []),
            }
            for c in online.get("quarantined_blocked", [])
        ]

        if vetted_online:
            return {
                "status": "resolved_online_vetted",
                "task": task,
                "source": "online_vetted",
                "online_searched": True,
                "queries_used": online.get("queries_used", []),
                "used_llm_refiner": online.get("used_llm_refiner", False),
                "selected": vetted_online[0],
                "alternatives": vetted_online[1:],
                "skipped_low_tier_fluff": skipped_low_tier,
                "quarantined_blocked": blocked,
                "errors": online.get("errors", []),
            }

        return {
            "status": "abstained_no_vetted_match",
            "task": task,
            "source": "online_vetted",
            "online_searched": True,
            "queries_used": online.get("queries_used", []),
            "selected": None,
            "alternatives": [],
            "skipped_low_tier_fluff": skipped_low_tier,
            "quarantined_blocked": blocked,
            "errors": online.get("errors", []),
            "message": "Online search found no safe, grounded skill meeting the minimum quality tier.",
        }

    def import_collection(self, source_path_or_url: str, *, min_tier: str = "B", max_online_skills: int = 10) -> dict:
        """Batch-vet a local folder or GitHub repo and import passing >= min_tier skills into ~/.skillguard/library."""
        min_rank = _TIER_ORDER.get(min_tier.upper(), 2)
        admitted: list[dict] = []
        rejected: list[dict] = []

        parsed = parse_github_target(source_path_or_url)
        if parsed and not Path(source_path_or_url).exists():
            fetched = self.searcher.fetch_github_repo_skills(source_path_or_url, max_skills=max_online_skills)
            candidates = [f for f in fetched if "assessment" in f]
        else:
            pipe = ProgressiveEvaluationPipeline(cache_path=self.cache_path, enable_semantic_views=False)
            try:
                cat = pipe.ingest_catalog(Path(source_path_or_url))
            finally:
                pipe.close()
            candidates = cat["packages"]

        for item in candidates:
            rep = item["assessment"]
            tier = rep["quality_tier"]
            if tier == "D" or _TIER_ORDER.get(tier, 0) < min_rank:
                rejected.append({
                    "path": item["path"],
                    "quality_tier": tier,
                    "reasons": rep["review_reasons"] or rep["quality_grade"]["demotion_reasons"],
                })
                continue
            src_path = Path(item["abs_path"])
            dest_name = src_path.stem if src_path.is_file() else src_path.name
            dest_dir = self.library_dir / dest_name
            if src_path.is_file():
                dest_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_path, dest_dir / "SKILL.md")
            else:
                if dest_dir.exists():
                    shutil.rmtree(dest_dir)
                shutil.copytree(src_path, dest_dir)
            admitted.append({
                "name": dest_name,
                "quality_tier": tier,
                "substance_score": rep["quality_grade"]["substance_score"],
                "hierarchy_path": rep["purpose_profile"].get("hierarchy_path"),
                "library_path": str(dest_dir.resolve()),
            })

        self.invalidate_cache()
        return {
            "source": source_path_or_url,
            "min_tier": min_tier.upper(),
            "admitted_count": len(admitted),
            "rejected_count": len(rejected),
            "admitted": admitted,
            "rejected": rejected,
        }

    def record_outcome(
        self,
        skill_name: str,
        *,
        verdict: str,
        task_gain_delta: float | None = None,
        notes: str = "",
    ) -> dict:
        """Record real task outcome: promote PASS quarantined skills into permanent library, or demote FAIL skills."""
        v = verdict.strip().upper()
        if v not in {"PASS", "FAIL"}:
            raise ValueError("verdict must be 'PASS' or 'FAIL'")

        delta = task_gain_delta if task_gain_delta is not None else (5.0 if v == "PASS" else -1.5)
        ledger = self._load_ledger()
        entry = {
            "verdict": v,
            "task_gain_delta": float(delta),
            "notes": notes,
            "recorded_at_unix": int(time.time()),
        }

        promoted_to: str | None = None
        q_dir = self.quarantine_dir / skill_name
        lib_dir = self.library_dir / skill_name

        target_dir = lib_dir if lib_dir.is_dir() else (q_dir if q_dir.is_dir() else None)
        if target_dir is None:
            raise ValueError(f"Skill '{skill_name}' not found in library or quarantine")

        rep = assess_skill(target_dir, empirical_eval=entry)
        if v == "PASS" and q_dir.is_dir() and not lib_dir.exists():
            if rep["review_reasons"]:
                return {
                    "skill": skill_name,
                    "promoted": False,
                    "quality_tier": rep["quality_tier"],
                    "reason": "Blocked from library promotion due to red-light security/integrity findings.",
                    "review_reasons": rep["review_reasons"],
                }
            shutil.copytree(q_dir, lib_dir)
            promoted_to = str(lib_dir.resolve())

        ledger[skill_name] = entry
        if rep.get("name"):
            ledger[rep["name"]] = entry
        self._save_ledger(ledger)
        self.invalidate_cache()

        return {
            "skill": skill_name,
            "verdict": v,
            "task_gain_delta": delta,
            "new_quality_tier": rep["quality_tier"],
            "new_sub_tier": rep["quality_grade"]["sub_tier"],
            "evaluation_basis": rep["quality_grade"]["evaluation_basis"],
            "promoted_to_library": promoted_to,
        }

    def verify_skill_sandbox(
        self,
        target: str,
        *,
        mode: str = "auto",
        timeout_sec: int = 15,
        apply_feedback: bool = False,
        allow_host_subprocess: bool = False,
        caller_context: str = "cli",
    ) -> dict:
        """Run Tier-3 isolated sandbox checks on a local path or named skill in library/quarantine."""
        p = Path(target)
        skill_key = target
        if not p.exists():
            lib_cand = self.library_dir / target
            q_cand = self.quarantine_dir / target
            if lib_cand.exists():
                p = lib_cand
            elif q_cand.exists():
                p = q_cand
            else:
                raise ValueError(f"Skill target not found locally, in library, or in quarantine: {target}")
        else:
            skill_key = p.name

        probe = run_tier3_sandbox_probe(
            p,
            mode=mode,
            timeout_sec=timeout_sec,
            allow_host_subprocess=allow_host_subprocess,
            caller_context=caller_context,
        )
        if apply_feedback and probe.get("verdict") in {"PASS", "FAIL"}:
            verdict = probe["verdict"]
            delta = 4.0 if verdict == "PASS" else -1.5
            fb_target = skill_key if ((self.library_dir / skill_key).is_dir() or (self.quarantine_dir / skill_key).is_dir()) else None
            if fb_target:
                probe["feedback_recorded"] = self.record_outcome(
                    fb_target,
                    verdict=verdict,
                    task_gain_delta=delta,
                    notes=f"Tier-3 sandbox {probe['mode']} verification ({verdict})",
                )
        return probe

    def read_skill_section(
        self,
        skill_id: str,
        section: str,
        *,
        max_tokens: int = 1200,
    ) -> dict:
        """Read a specific Markdown section from a vetted (A/B/C) skill in library/quarantine/extra_dirs.

        Enforces 4 security guards:
        1. Whitelist ID check (blocks path traversal '..', '~', '\\x00', drive letters, backslashes).
        2. Physical path containment (resolved path must stay inside allowed roots).
        3. Mandatory security audit check (blocks D/F-tier without leaking content or TOC).
        4. Fence/table-safe fitting within clamped max_tokens [200, 2000].
        """
        sid = (skill_id or "").strip()
        if (
            not sid
            or "\x00" in sid
            or ".." in sid
            or "\\" in sid
            or ":" in sid
            or sid.startswith(("~", "/"))
        ):
            return {
                "status": "invalid_id",
                "skill_id": skill_id,
                "reason": "skill_id must be a canonical skill ID without path traversal or raw filesystem paths.",
            }

        allowed_roots = [self.library_dir, self.quarantine_dir, *self.extra_dirs]
        resolved_target: Path | None = None
        for root in allowed_roots:
            if not root.exists():
                continue
            cand = root / sid
            if cand.exists():
                resolved_target = cand
                break
        if resolved_target is None:
            cat = self._scan_local_roots(enable_semantic_views=False)
            for pkg in cat["packages"]:
                p_path = pkg["path"]
                leaf = p_path.rsplit("/", 1)[-1]
                name = (pkg["assessment"].get("name") or "").strip()
                if sid in {p_path, leaf, name}:
                    resolved_target = Path(pkg["abs_path"])
                    break

        if resolved_target is None or not resolved_target.exists():
            return {
                "status": "not_found_skill",
                "skill_id": skill_id,
                "reason": "Skill ID not found in local library, quarantine, or configured extra_dirs.",
            }

        resolved_real = resolved_target.resolve()
        if not any(resolved_real.is_relative_to(r.resolve()) for r in allowed_roots if r.exists()):
            return {
                "status": "invalid_id",
                "skill_id": skill_id,
                "reason": "Path containment check failed (symlink escape blocked).",
            }

        rep = assess_skill(resolved_real)
        tier = rep.get("quality_tier") or "D"
        if tier == "D" or rep.get("review_reasons"):
            return {
                "status": "blocked",
                "skill_id": skill_id,
                "grade": "D",
                "reason": "Skill is quarantined due to security/integrity risks and cannot be read.",
            }

        md_file = resolved_real if resolved_real.is_file() else (resolved_real / "SKILL.md")
        if not md_file.is_file():
            return {
                "status": "not_found_skill",
                "skill_id": skill_id,
                "reason": "SKILL.md not found for the resolved skill.",
            }

        sections, _ = collect_skill_sections(resolved_real, rep)
        req = (section or "").strip().casefold()
        matched = None
        for sec in sections:
            if sec.heading_path.casefold() == req or sec.heading.casefold() == req:
                matched = sec
                break
        if matched is None and req:
            partial = [
                sec for sec in sections
                if req in sec.heading_path.casefold() or req in sec.heading.casefold()
            ]
            if partial:
                partial.sort(key=lambda s: (len(s.heading_path), s.idx))
                matched = partial[0]

        if matched is None:
            return {
                "status": "not_found",
                "skill_id": skill_id,
                "requested": section,
                "available_sections": [s.heading_path for s in sections],
            }

        clamped_budget = max(200, min(2000, int(max_tokens)))
        if matched.est_tokens <= clamped_budget:
            content = matched.body
            truncated = False
        else:
            fitted = fit_section_safely(
                matched,
                clamped_budget,
                set(),
                extract_literal_anchors(section),
            )
            content = fitted if fitted else matched.body[: clamped_budget * 3]
            truncated = True

        return {
            "status": "ok",
            "skill_id": skill_id,
            "grade": tier,
            "section": matched.heading_path,
            "content": content,
            "est_tokens": estimate_tokens(content),
            "truncated": truncated,
        }

    def get_status(self) -> dict:
        cat = self._scan_local_roots(enable_semantic_views=False)
        cedict_path = resolve_cedict_path()
        enc_status = get_encoder_status()
        return {
            "home_dir": str(self.home_dir.resolve()),
            "library_dir": str(self.library_dir.resolve()),
            "extra_dirs": [str(d.resolve()) for d in self.extra_dirs],
            "total_local_skills": cat["assessed"],
            "quality_tier_counts": cat["quality_tier_counts"],
            "sub_category_counts": cat["sub_category_counts"],
            "empirical_records": len(self._load_ledger()),
            "models": {
                **enc_status,
                "cedict_bilingual_ready": cedict_path.is_file(),
            },
            "online_integrations": {
                "github_token_configured": bool(os.environ.get("SKILLGUARD_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN")),
                "optional_llm_refiner_configured": is_llm_configured(),
            },
        }
