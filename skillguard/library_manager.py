"""Persistent local curated Skill library, empirical outcome ledger, and local->online task resolver."""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import time
import uuid

from .bilingual_dict import cedict_status
from .context_trimmer import (
    MarkdownSection,
    build_token_efficient_brief,
    collect_skill_sections,
    estimate_tokens,
    extract_literal_anchors,
    fit_section_safely,
    parse_markdown_sections,
)
from .decision_contract import candidate_quality, documentation_form, inspection_facts, quality_details, resolution_decision, review_state
from .engine import ProgressiveEvaluationPipeline, assess_skill
from .integrity import (
    IGNORED_DIR_NAMES,
    IGNORED_FILE_NAMES,
    IGNORED_FILE_SUFFIXES,
    MAX_PACKAGE_FILE_BYTES,
    VerifiedProvenanceBinding,
    _remove_readonly_and_rmtree,
    atomic_replace_directory_with_provenance,
    atomic_write_json,
    build_package_manifest,
    compute_file_sha256,
    compute_manifest_sha256,
    copy_manifest_files,
    file_lock,
    get_verified_provenance,
    is_symlink_or_reparse,
    is_system_temp_dir_name,
    is_valid_sha256_hex,
    load_provenance_registry,
    normalized_lock_key,
    remove_verified_provenance,
    validate_ancestor_chain,
)
from .local_route_index import LocalRouteIndex
from .local_search_hints import (normalize_local_search_hints, local_document_hint_preference,
                                 reorder_local_document_ties, wants_local_document_checklist,
                                 local_document_checklist_preference)
from .semantic_provider import semantic_status
from .neural_bge import get_encoder_status
from .online_discovery import OnlineSkillSearcher, fetch_admissible, is_online_provenance, parse_github_target
from .quality_grader import is_document_only_assessment
from .sandbox_runner import run_tier3_sandbox_probe

_TIER_ORDER = {"A": 3, "B": 2, "C": 1, "D": 0}


def _source_admissible(prov, folder, *, quarantine=False, item=None, github_import=False):
    """Require coverage for online sources and unverified quarantine entries."""
    item = item or {}
    evidence = prov or item.get("provenance") or item
    quarantine = quarantine or item.get("root_id") == "quarantine" or evidence.get("root_id") == "quarantine"
    if github_import and evidence is not item and not fetch_admissible(item, folder):
        return False
    if (github_import or is_online_provenance(evidence) or is_online_provenance(item)
            or (quarantine and not (prov and prov.get("verified_manifest_sha256")))):
        return fetch_admissible(evidence, folder)
    return True


def default_home_dir() -> Path:
    env = os.environ.get("SKILLGUARD_HOME", "").strip()
    return Path(env).expanduser().resolve() if env else (Path.home() / ".skillguard").resolve()


_UNSET = object()
_ROOT_REF_PREFIX = "sgroot1:"
_ALLOWED_MIN_TIERS = frozenset({"A", "B", "C"})


def _root_section_ref(root: Path, manifest: str | None) -> str | None:
    """Locator, not authority: hash the mount location and the audited package version."""
    if not is_valid_sha256_hex(manifest):
        return None
    location = os.fsencode(os.path.normcase(str(root.resolve())))
    return _ROOT_REF_PREFIX + hashlib.sha256(location + b"\x00" + manifest.encode("ascii")).hexdigest()


def normalize_min_tier(value: Any) -> str:
    """Validate and normalize min_tier strictly to A, B, or C (rejects D and unknown values)."""
    if not isinstance(value, str):
        raise ValueError(f"Invalid min_tier {value!r}: expected one of A, B, C")
    norm = value.strip().upper()
    if norm not in _ALLOWED_MIN_TIERS:
        raise ValueError(f"Invalid min_tier {value!r}: expected one of A, B, C")
    return norm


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
        self.state_dir = self.home_dir / "state"
        self.cache_path = self.home_dir / "cache.sqlite"
        self.ledger_path = self.home_dir / "empirical_ledger.json"
        self.library_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)

        env_extra = os.environ.get("SKILLGUARD_EXTRA_DIRS", "")
        raw_extra = list(extra_dirs or [])
        if env_extra:
            raw_extra.extend(p.strip() for p in env_extra.split(os.pathsep) if p.strip())
        self.extra_dirs = [Path(p) for p in raw_extra if Path(p).exists()]
        self.searcher = searcher or OnlineSkillSearcher(self.quarantine_dir)
        self._hot_catalog: dict | None = None
        self._hot_signature: tuple | None = None
        # Route features only; never a source of assessed packages.
        self._fresh_route_index: LocalRouteIndex | None = None

    def _drop_hot_catalog(self) -> None:
        if self._hot_catalog is not None:
            index = self._hot_catalog.pop("_local_route_index", None)
            if index is not None:
                index.close()
        self._hot_catalog = None
        self._hot_signature = None

    def _drop_fresh_route_index(self) -> None:
        if self._fresh_route_index is not None:
            self._fresh_route_index.close()
            self._fresh_route_index = None

    def invalidate_cache(self) -> None:
        self._drop_hot_catalog()
        self._drop_fresh_route_index()

    def _prepare_fresh_route_index(self, catalog: dict) -> None:
        """Attach route hints only after a fresh authoritative catalog scan.

        On platforms without reliable change metadata, every resolution still
        performs the conservative full scan and content assessment. Reuse is
        limited to deterministic ranking features when the entire newly assessed
        package list matches, and the index is rebound to the current list.
        It is not used to make freshness, trust or integrity decisions.
        """
        idx = self._fresh_route_index
        if idx is not None and idx.packages == catalog["packages"]:
            idx.packages = catalog["packages"]
        else:
            self._drop_fresh_route_index()
            try:
                idx = LocalRouteIndex(catalog["packages"], self.state_dir / "local_route.sqlite")
            except (OSError, ValueError, TypeError):
                return  # reference retriever remains available
            self._fresh_route_index = idx
        catalog["_local_route_index"] = idx

    def _managed_lock_path(self, prefix: str, target_path: Path) -> Path:
        return self.state_dir / "locks" / f"{prefix}_{normalized_lock_key(target_path)}.lock"

    def _trusted_provenance_for_path(
        self,
        target: Path,
        *,
        current_manifest_sha256: Any = _UNSET,
    ) -> tuple[str | None, str | None, dict | None]:
        """Resolve (root_id, rel_path, verified_entry) strictly via external registry + manifest SHA-256."""
        try:
            t_real = target.resolve()
        except OSError:
            return None, None, None
        root_id: str | None = None
        rel_path: str | None = None
        lib_real = self.library_dir.resolve()
        q_real = self.quarantine_dir.resolve()
        if t_real.is_relative_to(lib_real) and t_real != lib_real:
            root_id = "library"
            rel_path = t_real.relative_to(lib_real).as_posix()
        elif t_real.is_relative_to(q_real) and t_real != q_real:
            root_id = "quarantine"
            rel_path = t_real.relative_to(q_real).as_posix()
        if not root_id or not rel_path or not target.is_dir():
            return root_id, rel_path, None
        if current_manifest_sha256 is _UNSET:
            try:
                man = build_package_manifest(target, strict=False)
                cur_man = man.get("manifest_sha256")
            except (OSError, ValueError):
                return root_id, rel_path, None
        else:
            # Explicit None or invalid digest NEVER falls back to re-reading disk
            cur_man = current_manifest_sha256
        if not is_valid_sha256_hex(cur_man):
            return root_id, rel_path, None
        prov = get_verified_provenance(self.state_dir, root_id, rel_path, current_manifest_sha256=cur_man)
        return root_id, rel_path, prov

    def resolve_verified_provenance_binding(
        self,
        target: Path,
        *,
        precomputed_manifest: dict | None = None,
    ) -> tuple[str | None, str | None, VerifiedProvenanceBinding | None, dict | None]:
        """Shared trusted provenance binding resolver for inspect, promotion, sandbox, and CLI."""
        cur_man: Any = _UNSET
        if target.is_dir():
            if isinstance(precomputed_manifest, dict):
                cur_man = precomputed_manifest.get("manifest_sha256")
            else:
                try:
                    man = build_package_manifest(target, strict=False)
                    cur_man = man.get("manifest_sha256")
                except (OSError, ValueError):
                    cur_man = None
        root_id, rel_path, prov = self._trusted_provenance_for_path(target, current_manifest_sha256=cur_man)
        if (
            root_id
            and rel_path
            and prov is not None
            and is_valid_sha256_hex(cur_man)
            and prov.get("verified_manifest_sha256") == cur_man
            and prov.get("source_owner")
        ):
            binding = VerifiedProvenanceBinding(
                root_id=root_id,
                rel_path=rel_path,
                expected_manifest_sha256=str(cur_man),
                verified_source_owner=str(prov["source_owner"]),
                logical_name=str(prov.get("logical_name") or target.name),
                source_url=str(prov["source_url"]) if prov.get("source_url") else None,
            )
            return root_id, rel_path, binding, prov
        return root_id, rel_path, None, prov

    @staticmethod
    def _small_state_file_sig(path: Path) -> tuple[bool, int, int, str]:
        if not path.is_file():
            return (False, 0, 0, "")
        try:
            st = path.lstat()
            if st.st_size <= 2_000_000:
                return (True, int(st.st_mtime_ns), int(st.st_size), compute_file_sha256(path))
            return (True, int(st.st_mtime_ns), int(st.st_size), f"uncacheable:oversized:{uuid.uuid4().hex}")
        except OSError:
            return (True, 0, 0, f"uncacheable:error:{uuid.uuid4().hex}")

    @staticmethod
    def _is_uncacheable_sig(sig: tuple | None) -> bool:
        if not sig or len(sig) < 3:
            return True
        ledger_sig, prov_sig = sig[1], sig[2]
        return any(not r[-1] for r in sig[0]) or any(
            isinstance(part, tuple) and len(part) >= 4 and str(part[3]).startswith("uncacheable:")
            for part in (ledger_sig, prov_sig)
        )

    def _compute_roots_signature(self) -> tuple:
        """Conservative recursive metadata snapshot, including paths and directories.

        Never infer freshness from aggregate size or the latest file mtime.
        Where change metadata is unavailable, a scan cannot be hot-cached.
        """
        root_sigs = []
        for root in (self.library_dir, *self.extra_dirs):
            h = hashlib.sha256()
            total = 0
            try:
                root_stat = root.lstat()
            except FileNotFoundError:
                root_sigs.append((str(root), "missing", 0, True))
                continue
            except OSError:
                root_sigs.append((str(root), "", 0, False))
                continue
            # Enable recursive metadata snapshot across OSes (including Windows).
            # Tamper resistance for same-size/same-mtime edits is enforced downstream
            # by resolve_for_task re-checking the full manifest SHA-256 of the selected package.
            ok = True
            stack = [(str(root), "", root_stat)]
            while stack:
                path, relative, st = stack.pop()
                total += 1
                h.update(os.fsencode(relative))
                h.update(b"\x00")
                is_dir = stat.S_ISDIR(st.st_mode)
                # Directory mtime/ctime and transient Windows/sandbox bits (e.g. 0x10000000)
                # can change right after creation/scan; keep DIRECTORY (0x10) and REPARSE_POINT (0x400).
                stat_key = (
                    (st.st_mode, st.st_ino, st.st_dev, getattr(st, "st_file_attributes", 0) & 0x410)
                    if is_dir
                    else (
                        st.st_mode, st.st_ino, st.st_dev, st.st_size,
                        st.st_mtime_ns, st.st_ctime_ns,
                        getattr(st, "st_file_attributes", 0),
                    )
                )
                h.update(repr(stat_key).encode("ascii"))
                h.update(b"\x00")
                if not is_dir or getattr(st, "st_file_attributes", 0) & 0x400:
                    continue
                try:
                    with os.scandir(path) as entries:
                        entries = sorted(entries, key=lambda entry: entry.name, reverse=True)
                        for entry in entries:
                            if not relative and is_system_temp_dir_name(entry.name):
                                continue
                            child = entry.name if not relative else relative + "/" + entry.name
                            stack.append((entry.path, child, entry.stat(follow_symlinks=False)))
                except OSError:
                    ok = False
            root_sigs.append((str(root), h.hexdigest(), total, ok))
        ledger_sig = self._small_state_file_sig(self.ledger_path)
        prov_sig = self._small_state_file_sig(self.state_dir / "provenance_registry.json")
        return tuple(root_sigs), ledger_sig, prov_sig

    def _load_ledger(self) -> dict[str, dict]:
        if self.ledger_path.is_file():
            try:
                return json.loads(self.ledger_path.read_text("utf-8"))
            except (OSError, ValueError):
                return {}
        return {}

    def _save_ledger(self, ledger: dict[str, dict]) -> None:
        atomic_write_json(self.ledger_path, ledger)

    def _scan_local_roots(self, *, enable_semantic_views: bool = False) -> dict:
        if not enable_semantic_views:
            sig = self._compute_roots_signature()
            cacheable = not self._is_uncacheable_sig(sig)
            if cacheable and self._hot_catalog is not None and sig == self._hot_signature:
                return self._hot_catalog
            self._drop_hot_catalog()
        else:
            sig = None
            cacheable = False

        roots = [self.library_dir, *self.extra_dirs]
        ledger = self._load_ledger()
        all_packages: list[dict] = []
        all_relations: list[dict] = []
        all_errors: list[dict] = []
        tier_counts: Counter[str] = Counter()
        sub_counts: Counter[str] = Counter()

        prov_registry = load_provenance_registry(self.state_dir)
        pipe = ProgressiveEvaluationPipeline(cache_path=self.cache_path, enable_semantic_views=enable_semantic_views)
        try:
            for idx, rdir in enumerate(roots):
                if not rdir.exists():
                    continue
                rid = "library" if idx == 0 else f"extra:{idx - 1}"
                prov_by_rel = prov_registry.get(rid) if isinstance(prov_registry.get(rid), dict) else None
                cat = pipe.ingest_catalog(rdir, empirical_by_name=ledger, root_id=rid, provenance_by_rel=prov_by_rel)
                for pkg in cat["packages"]:
                    # Preserve the audited path and root binding; "." is not a display name.
                    if idx and pkg.get("logical_name") in (None, "", ".", "./"):
                        name = (pkg.get("assessment") or {}).get("name")
                        if not isinstance(name, str) or name.strip() in {"", ".", "./"}:
                            name = Path(pkg["abs_path"]).name
                        pkg = {**pkg, "logical_name": name.strip()}
                    all_packages.append(pkg)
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
        if not enable_semantic_views and cacheable and sig is not None and sig == self._compute_roots_signature():
            self._drop_fresh_route_index()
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
        pre_man = None
        if target.is_dir():
            pre_man = build_package_manifest(target, strict=False, include_bytes_snapshot=True)
        _, _, binding, prov = self.resolve_verified_provenance_binding(target, precomputed_manifest=pre_man)
        rep = assess_skill(
            target,
            source_url=(binding.source_url if binding else (prov or {}).get("source_url")),
            verified_source_owner=(binding.verified_source_owner if binding else None),
            logical_name=(binding.logical_name if binding else (prov or {}).get("logical_name")),
            enable_semantic_views=enable_semantic_views,
            precomputed_manifest=pre_man,
        )
        return {"source_type": "local", "target": str(target.resolve()), "assessment": rep, **inspection_facts(rep)}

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
        search_hints: list[str] | tuple[str, ...] | None = None,
    ) -> dict:
        """Primary Agent runtime tool: search local library first, then online GitHub + live vetting + token-saving brief."""
        if type(use_llm) is not bool or type(enable_online_search) is not bool:
            raise ValueError("use_llm and enable_online_search must be booleans")
        hints = normalize_local_search_hints(search_hints)
        discovery_options = {"search_hints": hints} if hints else {}
        checklist_intent = (not enable_online_search and not hints and wants_local_document_checklist(task))
        if token_budget <= 0:
            raise ValueError("--budget must be a positive integer")
        min_tier_norm = normalize_min_tier(min_tier)
        min_rank = _TIER_ORDER[min_tier_norm]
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

        def _candidate_integrity_ok(pkg_item: dict) -> bool:
            abs_p = Path(pkg_item["abs_path"])
            rep = pkg_item["assessment"]
            ident = rep.get("identity") or {}
            if abs_p.is_file():
                exp_doc = ident.get("document_sha256")
                if not is_valid_sha256_hex(exp_doc) or is_symlink_or_reparse(abs_p):
                    return False
                try:
                    return compute_file_sha256(abs_p) == exp_doc
                except OSError:
                    return False
            exp_man = ident.get("file_manifest_sha256")
            if not is_valid_sha256_hex(exp_man):
                return False
            try:
                excl = tuple((ident.get("delegated_subpackages") or rep.get("delegated_subpackages") or ()))
                cur_man = build_package_manifest(
                    abs_p,
                    excluded_subdirs=excl,
                    strict=False,
                ).get("manifest_sha256")
            except (OSError, ValueError):
                return False
            return cur_man == exp_man

        local_rejected: dict[str, int] = {}

        def reject(reason):
            local_rejected[reason] = local_rejected.get(reason, 0) + 1

        local_matches: list[dict] = []
        local_hint_preferences: list[int | None] = []
        for attempt in range(2):
            if not search_cat["packages"]:
                if search_cat is local_cat:
                    self._drop_fresh_route_index()
                break
            # Stable hot catalogs or freshly assessed complete catalogs can
            # use route hints. Scoped catalogs retain the original subset statistics.
            if search_cat is self._hot_catalog and "_local_route_index" not in search_cat:
                try:
                    search_cat["_local_route_index"] = LocalRouteIndex(
                        search_cat["packages"], self.state_dir / "local_route.sqlite")
                except (OSError, ValueError, TypeError):
                    pass  # the full reference retriever is still available
            elif search_cat is local_cat and search_cat is not self._hot_catalog:
                self._prepare_fresh_route_index(search_cat)
            pipe = ProgressiveEvaluationPipeline(enable_semantic_views=False)
            try:
                res = pipe.query_tasks(
                    search_cat, task, keywords=keywords, limit=limit,
                    eligible_tiers=frozenset(t for t, rank in _TIER_ORDER.items() if rank >= min_rank),
                )
            finally:
                pipe.close()
            by_key = {(p.get("root_id") or "", p["path"]): p for p in search_cat["packages"]}
            # Older catalogs without root labels are only unambiguous across all roots.
            path_counts = Counter(p["path"] for p in local_cat["packages"])
            by_path = {p["path"]: p for p in search_cat["packages"] if path_counts[p["path"]] == 1}
            drifted = False
            local_matches = []
            local_hint_preferences = []
            shortlisted = {(c.get("root_id") or "", c["path"]) for c in res.get("shortlist", [])}
            for key, package in by_key.items():
                if key in shortlisted and not res.get("abstained"):
                    continue
                report = package["assessment"]
                if report.get("review_reasons") or report.get("quality_tier") == "D":
                    reject("security_review_required")
                elif _TIER_ORDER.get(report.get("quality_tier"), 0) < min_rank:
                    reject("below_min_tier")
                elif res.get("abstained"):
                    reject("no_entity_match")
            if not res.get("abstained"):
                for cand in res["shortlist"]:
                    if _TIER_ORDER.get(cand["quality_tier"], 0) >= min_rank:
                        root_id = cand.get("root_id")
                        pkg = (by_key.get((root_id, cand["path"])) if root_id
                               else by_path.get(cand["path"]))
                        if pkg is None:
                            reject("catalog_identity_mismatch")
                            continue
                        # MED-06: verify disk manifest before trusting hot-cached assessment or script paths
                        if not _candidate_integrity_ok(pkg):
                            reject("manifest_mismatch")
                            drifted = True
                            break
                        # The catalog projects only part of the registry entry. Reuse the
                        # manifest checked above to retrieve all evidence, even on hot hits.
                        pkg_path = Path(pkg["abs_path"])
                        managed_root, _, prov = self._trusted_provenance_for_path(
                            pkg_path, current_manifest_sha256=pkg["assessment"]["identity"].get("file_manifest_sha256")
                        )
                        if not _source_admissible(prov, pkg_path, quarantine=managed_root == "quarantine", item=pkg):
                            reject("incomplete_fetch")
                            continue
                        section_id = cand["path"]
                        if section_id == ".":
                            section_id = _root_section_ref(
                                Path(pkg["abs_path"]), pkg["assessment"]["identity"].get("file_manifest_sha256"))
                            if section_id is None:
                                reject("catalog_identity_mismatch")
                                continue
                        try:
                            brief = build_token_efficient_brief(
                                pkg["abs_path"],
                                pkg["assessment"],
                                task=task,
                                token_budget=token_budget,
                                skill_id=section_id,
                                root_id=pkg.get("root_id"),
                                rel_path=cand["path"],
                            )
                        except ValueError:
                            reject("brief_not_allowed")
                            drifted = True
                            break
                        if brief["allowed"]:
                            if hints:
                                local_hint_preferences.append(local_document_hint_preference(pkg, hints))
                            elif checklist_intent:
                                local_hint_preferences.append(local_document_checklist_preference(pkg, brief))
                            local_matches.append({
                                "path": cand["path"],
                                "skill_id": section_id,
                                "root_id": pkg.get("root_id"),
                                "rel_path": cand["path"],
                                "logical_name": pkg.get("logical_name") or cand.get("logical_name"),
                                "name": pkg["assessment"].get("name") or pkg.get("logical_name"),
                                "abs_path": pkg["abs_path"],
                                "quality_tier": cand["quality_tier"],
                                **quality_details(pkg["assessment"]),
                                "quality_status": candidate_quality(pkg["assessment"]),
                                "documentation_form": documentation_form(pkg["assessment"]),
                                "substance_score": cand["substance_score"],
                                "score": cand["score"],
                                "brief": brief,
                            })
                        else:
                            reject("brief_not_allowed")
                    else:
                        reject("below_min_tier")
            if drifted and attempt == 0:
                self.invalidate_cache()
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
                continue
            break

        if local_matches:
            if hints or checklist_intent:
                local_matches = reorder_local_document_ties(local_matches, local_hint_preferences)
            return resolution_decision({
                "status": "resolved_local",
                "local_rejected_reasons": local_rejected,
                "offline_snapshot_hit": False,
                "discovery_status": "resolved_local",
                "task": task,
                "source": "local_library",
                "online_searched": False,
                "semantic": semantic_status(use_llm, "local_hit" if use_llm else "disabled"),
                "selected": local_matches[0],
                "alternatives": local_matches[1:],
                "quarantined_blocked": [],
            })

        if not enable_online_search:
            snap_res = self.searcher.search_offline_snapshot(task, keywords=keywords, **discovery_options)
            snap_cands = list(snap_res.get("candidates") or [])
            msg = (
                "No local skill met the relevance and quality bar, and online search is disabled. "
                f"Found {len(snap_cands)} metadata-only offline snapshot candidate(s) (requires_fetch=True)."
                if snap_cands
                else "No local skill met the relevance and quality bar, and online search is disabled."
            )
            return resolution_decision({
                "status": "offline_snapshot_hit" if snap_cands else "no_local_match",
                "local_rejected_reasons": local_rejected,
                "offline_snapshot_hit": bool(snap_cands),
                "discovery_status": "offline_snapshot_hit" if snap_cands else "no_match",
                "task": task,
                "source": "local_library",
                "online_searched": False,
                "offline_snapshot_searched": True,
                "semantic": semantic_status(use_llm, "offline" if use_llm else "disabled"),
                "offline_snapshot_candidates": snap_cands,
                "abstention_reason": snap_res.get("abstention_reason"),
                "selected": None,
                "alternatives": [],
                "quarantined_blocked": [],
                "message": msg,
            })

        online = self.searcher.search_and_vet_online(task, keywords=keywords, use_llm=use_llm, max_candidates=8, **discovery_options)
        snapshot_hit = online.get("source_origin") == "offline_snapshot" and bool(online.get("candidates"))
        skipped_incomplete: list[dict] = []
        vetted_online: list[dict] = []
        skipped_low_tier: list[dict] = []
        if not online.get("abstained"):
            for cand in online.get("shortlist", []):
                tier = cand["quality_tier"]
                if not fetch_admissible(cand, cand.get("abs_path")):
                    skipped_incomplete.append({
                        "path": cand["path"], "source_url": cand.get("source_url"),
                        "candidate_state": "review_pending", "quality_status": "not_determined",
                        "quality_tier": tier, "inventory_complete": cand.get("inventory_complete"),
                        "repo_tree_truncated": cand.get("repo_tree_truncated"),
                    })
                    continue
                if _TIER_ORDER.get(tier, 0) < min_rank:
                    skipped_low_tier.append({
                        "path": cand["path"],
                        "source_url": cand.get("source_url"),
                        "quality_tier": tier,
                        "candidate_state": "below_minimum_tier",
                        **quality_details(cand.get("assessment") or {}),
                        "quality_status": candidate_quality(cand.get("assessment") or {}),
                        "demotion_reasons": (cand.get("assessment") or {}).get("quality_grade", {}).get("demotion_reasons", []),
                    })
                    continue
                if not _candidate_integrity_ok(cand):
                    continue
                try:
                    brief = build_token_efficient_brief(
                        cand["abs_path"],
                        cand["assessment"],
                        task=task,
                        token_budget=token_budget,
                        skill_id=cand["path"],
                        root_id="quarantine",
                        rel_path=cand["path"],
                    )
                except ValueError:
                    continue
                if brief["allowed"]:
                    vetted_online.append({
                        **({"recall_source": "hint_only"} if cand.get("recall_source") == "hint_only" else {}),
                        "path": cand["path"],
                        "skill_id": cand["path"],
                        "root_id": "quarantine",
                        **quality_details(cand.get("assessment") or {}),
                        "quality_status": candidate_quality(cand.get("assessment") or {}),
                        "rel_path": cand["path"],
                        "logical_name": (cand.get("assessment") or {}).get("logical_name") or cand.get("logical_name"),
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
                "candidate_state": review_state(c.get("review_reasons") or []),
                "review_reasons": c.get("review_reasons", []),
            }
            for c in online.get("quarantined_blocked", [])
        ]

        if vetted_online:
            return resolution_decision({
                "status": "resolved_online_vetted",
                "local_rejected_reasons": local_rejected,
                "offline_snapshot_hit": snapshot_hit,
                "discovery_status": "resolved_online_vetted",
                "task": task,
                "source": "online_vetted",
                **{k: online[k] for k in (
                    "rate_limited", "rate_limit_resource", "rate_limit_resources", "degraded_reason",
                    "cooldown_until", "budget_exhausted", "candidates", "source_origin",
                ) if k in online},
                "online_searched": True,
                "queries_used": online.get("queries_used", []),
                "used_llm_refiner": online.get("used_llm_refiner", False),
                "queries_planned": online.get("queries_planned", []),
                "github_search_requests": online.get("github_search_requests", 0),
                "semantic": online.get("semantic", semantic_status(use_llm, "not_available")),
                "selected": vetted_online[0],
                "alternatives": vetted_online[1:],
                "skipped_low_tier_fluff": skipped_low_tier,
                "skipped_incomplete_fetch": skipped_incomplete,
                "quarantined_blocked": blocked,
                "errors": online.get("errors", []),
            })

        return resolution_decision({
            "status": "abstained_no_vetted_match",
            "local_rejected_reasons": local_rejected,
            "offline_snapshot_hit": snapshot_hit,
            "discovery_status": "offline_snapshot_hit" if snapshot_hit else "no_match",
            "task": task,
            "source": "online_vetted",
            **{k: online[k] for k in (
                "rate_limited", "rate_limit_resource", "rate_limit_resources", "degraded_reason",
                "cooldown_until", "budget_exhausted", "candidates", "source_origin",
            ) if k in online},
            "online_searched": True,
            "queries_used": online.get("queries_used", []),
            "queries_planned": online.get("queries_planned", []),
            "github_search_requests": online.get("github_search_requests", 0),
            "used_llm_refiner": online.get("used_llm_refiner", False),
            "semantic": online.get("semantic", semantic_status(use_llm, "not_available")),
            "selected": None,
            "alternatives": [],
            "skipped_low_tier_fluff": skipped_low_tier,
            "skipped_incomplete_fetch": skipped_incomplete,
            "quarantined_blocked": blocked,
            "errors": online.get("errors", []),
            "message": "Online search found no safe, grounded skill meeting the minimum quality tier.",
        })

    def import_collection(self, source_path_or_url: str, *, min_tier: str = "B", max_online_skills: int = 10) -> dict:
        """Batch-vet a local folder or GitHub repo and import passing >= min_tier skills into ~/.skillguard/library."""
        source_str = str(source_path_or_url)
        min_tier_norm = normalize_min_tier(min_tier)
        min_rank = _TIER_ORDER[min_tier_norm]
        admitted: list[dict] = []
        rejected: list[dict] = []

        parsed = parse_github_target(source_str)
        github_import = bool(parsed and not Path(source_str).exists())
        if github_import:
            fetched = self.searcher.fetch_github_repo_skills(source_str, max_skills=max_online_skills)
            candidates = [f for f in fetched if "assessment" in f]
        else:
            pipe = ProgressiveEvaluationPipeline(cache_path=self.cache_path, enable_semantic_views=False)
            try:
                cat = pipe.ingest_catalog(Path(source_str))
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
            root_id, _, src_prov = self._trusted_provenance_for_path(
                src_path, current_manifest_sha256=(rep.get("identity") or {}).get("file_manifest_sha256")
            )
            if not _source_admissible(src_prov, src_path, quarantine=root_id == "quarantine",
                                      item=item, github_import=github_import):
                rejected.append({"path": item["path"], "quality_tier": tier, "reasons": ["incomplete_fetch"]})
                continue
            dest_name = src_path.stem if src_path.is_file() else src_path.name
            dest_dir = self.library_dir / dest_name
            stage_root = self.state_dir / "staging"
            stage_root.mkdir(parents=True, exist_ok=True)
            stage_dir = stage_root / f"imp_{uuid.uuid4().hex[:12]}"
            staged_man_sha: str | None = None
            final_rep = rep
            try:
                stage_dir.mkdir(parents=True, exist_ok=False)
                if src_path.is_file():
                    # HIGH-01: bind source bytes to audited document_sha256 and re-audit stage_dir as a full package
                    exp_doc_sha = (rep.get("identity") or {}).get("document_sha256")
                    if not is_valid_sha256_hex(exp_doc_sha) or is_symlink_or_reparse(src_path):
                        rejected.append({
                            "path": item["path"],
                            "quality_tier": tier,
                            "reasons": ["invalid_or_symlink_standalone_source"],
                        })
                        continue
                    try:
                        st_src = src_path.lstat()
                        if st_src.st_size > MAX_PACKAGE_FILE_BYTES:
                            raise ValueError("Standalone markdown exceeds 4MB limit")
                        raw_md = src_path.read_bytes()
                    except (OSError, ValueError):
                        rejected.append({"path": item["path"], "quality_tier": tier, "reasons": ["standalone_read_failed"]})
                        continue
                    if hashlib.sha256(raw_md).hexdigest() != exp_doc_sha:
                        rejected.append({
                            "path": item["path"],
                            "quality_tier": tier,
                            "reasons": ["source_document_changed_after_audit"],
                        })
                        continue
                    (stage_dir / "SKILL.md").write_bytes(raw_md)
                    staged = build_package_manifest(stage_dir, strict=True, include_bytes_snapshot=True)
                    staged_man_sha = staged.get("manifest_sha256")
                    final_rep = assess_skill(
                        stage_dir,
                        package_path=dest_name,
                        logical_name=dest_name,
                        precomputed_manifest=staged,
                    )
                    final_tier = final_rep.get("quality_tier") or "D"
                    final_ident = final_rep.get("identity") or {}
                    if (
                        final_tier == "D"
                        or _TIER_ORDER.get(final_tier, 0) < min_rank
                        or final_rep.get("review_reasons")
                        or final_ident.get("document_sha256") != exp_doc_sha
                        or not is_valid_sha256_hex(final_ident.get("file_manifest_sha256"))
                    ):
                        rejected.append({
                            "path": item["path"],
                            "quality_tier": final_tier,
                            "reasons": list(final_rep.get("review_reasons") or final_rep.get("quality_grade", {}).get("demotion_reasons") or ["standalone_reaudit_failed"]),
                        })
                        continue
                else:
                    file_hashes = dict(rep.get("file_hashes") or {})
                    rel_files = sorted(file_hashes.keys())
                    exp_man = (rep.get("identity") or {}).get("file_manifest_sha256")
                    if not rel_files or not is_valid_sha256_hex(exp_man):
                        rejected.append({
                            "path": item["path"],
                            "quality_tier": tier,
                            "reasons": ["empty_or_incomplete_audited_manifest"],
                        })
                        continue
                    # H05/HIGH-04: stage ONLY audited manifest files before locked rollback-capable swap
                    staged = copy_manifest_files(
                        src_path,
                        stage_dir,
                        rel_files,
                        expected_file_hashes=file_hashes,
                        expected_manifest_sha256=exp_man,
                    )
                    staged_man_sha = staged.get("manifest_sha256")
                migrated_prov = None
                if src_prov and is_valid_sha256_hex(staged_man_sha):
                    migrated_prov = dict(src_prov)
                    migrated_prov.update({"root_id": "library", "rel_path": dest_name, "verified_manifest_sha256": staged_man_sha})
                atomic_replace_directory_with_provenance(
                    stage_dir,
                    dest_dir,
                    state_dir=self.state_dir,
                    root_id="library",
                    rel_path=dest_name,
                    provenance_entry=migrated_prov,
                    lock_path=self._managed_lock_path("swap", dest_dir),
                )
            finally:
                if stage_dir.exists():
                    _remove_readonly_and_rmtree(stage_dir)
            admitted.append({
                "name": dest_name,
                "quality_tier": final_rep["quality_tier"],
                "substance_score": final_rep["quality_grade"]["substance_score"],
                "hierarchy_path": final_rep["purpose_profile"].get("hierarchy_path"),
                "library_path": str(dest_dir.resolve()),
            })

        self.invalidate_cache()
        return {
            "source": source_str,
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
        root_id: str | None = None,
        rel_path: str | None = None,
        expected_manifest_sha256: str | None = None,
    ) -> dict:
        """Record real task outcome: promote PASS quarantined skills into permanent library, or demote FAIL skills."""
        v = verdict.strip().upper()
        if v not in {"PASS", "FAIL"}:
            raise ValueError("verdict must be 'PASS' or 'FAIL'")

        delta = task_gain_delta if task_gain_delta is not None else (5.0 if v == "PASS" else -1.5)
        entry = {
            "verdict": v,
            "task_gain_delta": float(delta),
            "notes": notes,
            "recorded_at_unix": int(time.time()),
        }

        promoted_to: str | None = None
        sid = (rel_path if rel_path is not None else skill_name or "").strip()
        if (
            not sid
            or sid in {".", "./"}
            or "\x00" in sid
            or ".." in sid
            or "\\" in sid
            or ":" in sid
            or sid.startswith(("~", "/"))
        ):
            raise ValueError(f"Invalid skill_name '{skill_name}': path traversal and absolute paths are forbidden")
        q_root = self.quarantine_dir.resolve()
        lib_root = self.library_dir.resolve()
        if root_id is not None:
            if root_id not in {"library", "quarantine"}:
                raise ValueError(f"Invalid root_id '{root_id}': expected 'library' or 'quarantine'")
            chosen_root = lib_root if root_id == "library" else q_root
            cand_dir = (self.library_dir if root_id == "library" else self.quarantine_dir) / sid
            if cand_dir.exists() and not cand_dir.resolve().is_relative_to(chosen_root):
                raise ValueError(f"Invalid skill_name '{skill_name}': symlink/path escapes {root_id} root")
            target_dir = cand_dir if cand_dir.is_dir() else None
            if target_dir is None:
                raise ValueError(f"Skill '{sid}' not found in explicit root '{root_id}'")
            eff_root_id = root_id
            lib_dir = self.library_dir / sid
            q_dir = self.quarantine_dir / sid
        else:
            q_dir = self.quarantine_dir / sid
            lib_dir = self.library_dir / sid
            if lib_dir.exists() and not lib_dir.resolve().is_relative_to(lib_root):
                raise ValueError(f"Invalid skill_name '{skill_name}': symlink/path escapes library root")
            if q_dir.exists() and not q_dir.resolve().is_relative_to(q_root):
                raise ValueError(f"Invalid skill_name '{skill_name}': symlink/path escapes quarantine root")
            target_dir = lib_dir if lib_dir.is_dir() else (q_dir if q_dir.is_dir() else None)
            if target_dir is None:
                raise ValueError(f"Skill '{sid}' not found in library or quarantine")
            eff_root_id = "library" if target_dir.resolve().is_relative_to(lib_root) else "quarantine"

        rel_id = (
            target_dir.resolve().relative_to(lib_root).as_posix()
            if eff_root_id == "library"
            else target_dir.resolve().relative_to(q_root).as_posix()
        )
        if not rel_id or rel_id == ".":
            raise ValueError(f"Invalid skill_name '{skill_name}': root directory cannot be targeted")
        if expected_manifest_sha256 is not None:
            if not is_valid_sha256_hex(expected_manifest_sha256):
                raise ValueError("Invalid expected_manifest_sha256 (expected 64-char lowercase hex)")
            pre_man = build_package_manifest(target_dir, strict=False).get("manifest_sha256")
            if pre_man != expected_manifest_sha256:
                raise ValueError(
                    f"Manifest mismatch for {eff_root_id}/{rel_id}: content changed since sandbox verification"
                )

        _, _, binding, prov = self.resolve_verified_provenance_binding(target_dir)
        rep = assess_skill(
            target_dir,
            source_url=(binding.source_url if binding else (prov or {}).get("source_url")),
            verified_source_owner=(binding.verified_source_owner if binding else None),
            logical_name=(binding.logical_name if binding else (prov or {}).get("logical_name")),
            empirical_eval=entry,
        )
        exp_man = (rep.get("identity") or {}).get("file_manifest_sha256")
        if expected_manifest_sha256 is not None and exp_man != expected_manifest_sha256:
            raise ValueError(
                f"Audited manifest mismatch for {eff_root_id}/{rel_id}: content changed during feedback verification"
            )
        if binding is not None and exp_man != binding.expected_manifest_sha256:
            raise ValueError(
                f"Provenance manifest mismatch for {eff_root_id}/{rel_id}: content changed during feedback verification"
            )
        entry["verified_manifest_sha256"] = exp_man if is_valid_sha256_hex(exp_man) else None
        canonical_key = f"{eff_root_id}/{rel_id}"
        dest_lib = self.library_dir / rel_id
        if v == "PASS" and eff_root_id == "quarantine" and not dest_lib.exists():
            if not _source_admissible(prov, target_dir, quarantine=True):
                return {"skill": sid, "promoted": False, "promoted_to_library": None, "quality_tier": rep["quality_tier"],
                        "task_outcome_evidence": "not_recorded", "execution_evidence": "not_observed",
                        "candidate_state": "review_pending",
                        "reason": "Incomplete fetch coverage", "review_reasons": ["incomplete_fetch"]}
            if rep["review_reasons"] or not is_valid_sha256_hex(exp_man):
                return {
                    "skill": sid,
                    "promoted": False,
                    "quality_tier": rep["quality_tier"],
                    "task_outcome_evidence": "not_recorded", "execution_evidence": "not_observed",
                    "candidate_state": "withheld_by_policy",
                    "reason": "Blocked from library promotion due to red-light security/integrity findings.",
                    "review_reasons": rep["review_reasons"] or ["incomplete_package_manifest"],
                }
            if is_document_only_assessment(rep):
                return {
                    "skill": sid,
                    "promoted": False,
                    "promoted_to_library": None,
                    "quality_tier": rep["quality_tier"],
                    "task_outcome_evidence": "not_recorded", "execution_evidence": "not_observed",
                    "candidate_state": "review_pending",
                    "reason": "Reported task success is not executable verification for a document-only package.",
                }
            file_hashes = dict(rep.get("file_hashes") or {})
            stage_root = self.state_dir / "staging"
            stage_root.mkdir(parents=True, exist_ok=True)
            stage_dir = stage_root / f"promo_{uuid.uuid4().hex[:12]}"
            try:
                stage_dir.mkdir(parents=True, exist_ok=False)
                copy_manifest_files(
                    target_dir,
                    stage_dir,
                    sorted(file_hashes.keys()),
                    expected_file_hashes=file_hashes,
                    expected_manifest_sha256=exp_man,
                )
                try:
                    migrated_prov = None
                    if (
                        prov
                        and binding is not None
                        and is_valid_sha256_hex(exp_man)
                        and exp_man == binding.expected_manifest_sha256
                    ):
                        migrated_prov = dict(prov)
                        migrated_prov.update({"root_id": "library", "rel_path": rel_id, "verified_manifest_sha256": exp_man})
                    atomic_replace_directory_with_provenance(
                        stage_dir,
                        dest_lib,
                        state_dir=self.state_dir,
                        root_id="library",
                        rel_path=rel_id,
                        provenance_entry=migrated_prov,
                        lock_path=self._managed_lock_path("swap", dest_lib),
                        allow_overwrite=False,
                    )
                    promoted_to = str(dest_lib.resolve())
                    canonical_key = f"library/{rel_id}"
                except FileExistsError:
                    # MED-04: never silently overwrite an existing library package during PASS promotion
                    promoted_to = None
                    canonical_key = f"quarantine/{rel_id}"
            finally:
                if stage_dir.exists():
                    _remove_readonly_and_rmtree(stage_dir)

        with file_lock(self.home_dir / ".ledger.lock"):
            ledger = self._load_ledger()
            # H07/MED-04: key strictly by root_id/rel_path (no bare basename collision across roots)
            ledger[canonical_key] = entry
            self._save_ledger(ledger)
        self.invalidate_cache()

        return {
            "skill": sid,
            "root_id": canonical_key.split("/", 1)[0],
            "verdict": v,
            "task_gain_delta": delta,
            "new_quality_tier": rep["quality_tier"],
            "new_sub_tier": rep["quality_grade"]["sub_tier"],
            "task_outcome_evidence": "reported_pass" if v == "PASS" else "reported_fail",
            "execution_evidence": "not_observed",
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

        managed_root_id, managed_rel_path, binding, prov = self.resolve_verified_provenance_binding(p)
        probe = run_tier3_sandbox_probe(
            p,
            mode=mode,
            timeout_sec=timeout_sec,
            allow_host_subprocess=allow_host_subprocess,
            caller_context=caller_context,
            logical_name=(binding.logical_name if binding else (prov or {}).get("logical_name")),
            verified_source_owner=(binding.verified_source_owner if binding else None),
            source_url=(binding.source_url if binding else (prov or {}).get("source_url")),
            provenance_binding=binding,
        )
        if apply_feedback and probe.get("verdict") in {"PASS", "FAIL"}:
            verdict = probe["verdict"]
            delta = 4.0 if verdict == "PASS" else -1.5
            exec_man = probe.get("executed_manifest_sha256")
            if managed_root_id and managed_rel_path and is_valid_sha256_hex(exec_man):
                probe["feedback_recorded"] = self.record_outcome(
                    managed_rel_path,
                    root_id=managed_root_id,
                    rel_path=managed_rel_path,
                    expected_manifest_sha256=exec_man,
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
        root_id: str | None = None,
        rel_path: str | None = None,
        max_tokens: int = 1200,
    ) -> dict:
        """Read a specific Markdown section from a vetted (A/B/C) skill in library/quarantine/extra_dirs.

        Enforces 4 security guards:
        1. Whitelist ID check (blocks path traversal '..', '~', '\\x00', drive letters, backslashes).
        2. Physical path containment + optional paired (root_id, rel_path) lock (no cross-root fallback).
        3. Mandatory security audit check (blocks D-tier without leaking content or TOC).
        4. Fence/table-safe fitting within clamped max_tokens [200, 2000].
        """
        if (root_id is None) != (rel_path is None):
            return {
                "status": "invalid_id",
                "skill_id": skill_id,
                "reason": "root_id and rel_path must be supplied together.",
            }
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
            return {
                "status": "invalid_id",
                "skill_id": skill_id,
                "reason": "max_tokens must be a positive integer.",
            }
        sid = (skill_id or "").strip()
        check_id = (rel_path if rel_path is not None else sid).strip()
        bound_root_ref = sid.startswith(_ROOT_REF_PREFIX)
        if bound_root_ref and (not is_valid_sha256_hex(sid[len(_ROOT_REF_PREFIX):])
                               or rel_path not in (None, ".")):
            return {"status": "invalid_id", "skill_id": skill_id, "diagnostic_code": "invalid_root_reference"}
        if not bound_root_ref and (
            not check_id
            or check_id in {".", "./"}
            or "\x00" in check_id
            or ".." in check_id
            or "\\" in check_id
            or ":" in check_id
            or check_id.startswith(("~", "/"))
        ):
            return {
                "status": "invalid_id",
                "skill_id": skill_id,
                "reason": "skill_id must be a canonical skill ID without path traversal or raw filesystem paths.",
            }

        root_map: list[tuple[str, Path]] = [("library", self.library_dir), ("quarantine", self.quarantine_dir)]
        for idx, ed in enumerate(self.extra_dirs):
            root_map.append((f"extra:{idx}", ed))
        allowed_roots = [r for _, r in root_map]
        resolved_target: Path | None = None
        resolved_root_id: str | None = None

        bound_pkg = None
        if bound_root_ref:
            # A token never participates in path joins. Resolve only a scanned root package.
            # The optional pair narrows the lookup and never falls back to another mount.
            roots = dict(root_map)
            matches = []
            for pkg in self._scan_local_roots(enable_semantic_views=False)["packages"]:
                rid = pkg.get("root_id")
                if pkg.get("path") != "." or rid not in roots or (root_id is not None and rid != root_id):
                    continue
                mount = roots[rid]
                try:
                    validate_ancestor_chain(mount)
                    digest = (pkg["assessment"].get("identity") or {}).get("file_manifest_sha256")
                    if mount.resolve() == Path(pkg["abs_path"]) and _root_section_ref(mount, digest) == sid:
                        matches.append((rid, mount, pkg))
                except (OSError, ValueError):
                    continue
            if len(matches) > 1:
                return {"status": "ambiguous", "skill_id": skill_id, "candidates": [m[0] for m in matches]}
            if not matches:
                return {"status": "not_found_skill", "skill_id": skill_id, "diagnostic_code": "reference_unavailable"}
            resolved_root_id, resolved_target, bound_pkg = matches[0]
        elif root_id is not None and rel_path is not None:
            matched_root = next((r for rid, r in root_map if rid == root_id), None)
            if matched_root is None or not matched_root.exists():
                return {
                    "status": "invalid_id",
                    "skill_id": skill_id,
                    "reason": f"Unknown or unavailable root_id '{root_id}'.",
                }
            cand = matched_root / check_id
            if not cand.exists():
                return {
                    "status": "not_found_skill",
                    "skill_id": skill_id,
                    "reason": "Skill not found inside the specified root_id.",
                }
            try:
                validate_ancestor_chain(cand, stop_at=matched_root)
                cand_real = cand.resolve()
                if not cand_real.is_relative_to(matched_root.resolve()):
                    raise ValueError("escapes root")
            except (OSError, ValueError):
                return {
                    "status": "invalid_id",
                    "skill_id": skill_id,
                    "reason": "Path containment check failed (symlink escape blocked).",
                }
            resolved_target = cand_real
            resolved_root_id = root_id
        else:
            combined_hits: dict[tuple[str, str], tuple[str, Path]] = {}
            for rid, root in root_map:
                if not root.exists():
                    continue
                cand = root / sid
                if cand.exists():
                    combined_hits[(rid, sid)] = (rid, cand)
            cat = self._scan_local_roots(enable_semantic_views=False)
            for pkg in cat["packages"]:
                p_path = pkg["path"]
                leaf = p_path.rsplit("/", 1)[-1]
                name = (pkg["assessment"].get("name") or "").strip()
                log_n = (pkg.get("logical_name") or "").strip()
                if sid in {p_path, leaf, name, log_n}:
                    rid = str(pkg.get("root_id") or "library")
                    combined_hits[(rid, p_path)] = (rid, Path(pkg["abs_path"]))
            if len(combined_hits) > 1:
                return {
                    "status": "ambiguous",
                    "skill_id": skill_id,
                    "candidates": [f"{rid}/{rel_p}" for rid, rel_p in sorted(combined_hits.keys())],
                }
            if len(combined_hits) == 1:
                resolved_root_id, resolved_target = next(iter(combined_hits.values()))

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

        if resolved_real.is_file() and resolved_real.suffix.lower() not in {".md", ".mdc"}:
            return {
                "status": "invalid_id",
                "skill_id": skill_id,
                "reason": "Target file is not a supported Markdown skill document (.md/.mdc).",
            }
        if resolved_real.is_dir() and not (resolved_real / "SKILL.md").is_file():
            return {
                "status": "not_found_skill",
                "skill_id": skill_id,
                "reason": "SKILL.md not found for the resolved skill.",
            }

        pre_man = build_package_manifest(resolved_real, strict=False, include_bytes_snapshot=True) if resolved_real.is_dir() else None
        if bound_pkg is not None:
            # Compare the exact indexed surface to a fresh complete snapshot, including files added
            # since selection. Keep the entire snapshot for the original (stricter) read audit.
            identity = bound_pkg["assessment"].get("identity") or {}
            delegated = (identity.get("delegated_subpackages")
                         or bound_pkg["assessment"].get("delegated_subpackages") or ())
            if not pre_man or not is_valid_sha256_hex(pre_man.get("manifest_sha256")):
                return {"status": "blocked", "skill_id": skill_id, "diagnostic_code": "integrity_unconfirmed"}
            indexed_hashes = {name: digest for name, digest in pre_man["file_hashes"].items()
                              if not any(name == d or name.startswith(d + "/") for d in delegated)}
            if _root_section_ref(resolved_real, compute_manifest_sha256(indexed_hashes)) != sid:
                return {"status": "not_found_skill", "skill_id": skill_id, "diagnostic_code": "reference_unavailable"}
        managed_rid, _, binding, prov = self.resolve_verified_provenance_binding(resolved_real, precomputed_manifest=pre_man)
        quarantine = managed_rid == "quarantine" or resolved_root_id == "quarantine"
        if not _source_admissible(prov, resolved_real, quarantine=quarantine):
            return {"status": "blocked", "skill_id": skill_id, "diagnostic_code": "fetch_coverage_unconfirmed"}
        rep = assess_skill(
            resolved_real,
            source_url=(binding.source_url if binding else (prov or {}).get("source_url")),
            verified_source_owner=(binding.verified_source_owner if binding else None),
            logical_name=(binding.logical_name if binding else (prov or {}).get("logical_name")),
            precomputed_manifest=pre_man,
        )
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

        if bound_pkg is not None:
            # A delegated child is a separate skill, not an expandable section of this one.
            rep = {**rep, "file_hashes": indexed_hashes}
        try:
            sections, _ = collect_skill_sections(resolved_real, rep)
        except ValueError as exc:
            return {
                "status": "blocked",
                "skill_id": skill_id,
                "grade": "D",
                "reason": "Section read failed",
                "diagnostic_code": "section_integrity_unconfirmed",
            }
        req_raw = (section or "").strip()
        req = req_raw.casefold()
        req_variants = {req}
        if "/" in req:
            req_variants.add(" > ".join(part.strip() for part in req.split(" / ") if part.strip()))
            req_variants.add(" > ".join(part.strip() for part in req.split("/") if part.strip()))
        if ">" in req:
            req_variants.add(" / ".join(part.strip() for part in req.split(">") if part.strip()))

        # Build structured heading node tree across ALL sections (short H2, split long H2, refs) once
        def _build_nodes(src_filter: str | None = None) -> list[tuple[tuple[str, ...], tuple[str, ...], int, str, str, object, tuple[str, int, int]]]:
            grouped: dict[str, list] = {}
            for s in sections:
                sf_key = s.source_file or "SKILL.md"
                if src_filter is not None and sf_key != src_filter:
                    continue
                grouped.setdefault(sf_key, []).append(s)
            nodes_out: list[tuple[tuple[str, ...], tuple[str, ...], int, str, str, object, tuple[str, int, int]]] = []
            for sf_key, sf_secs in grouped.items():
                stack: list[tuple[int, str]] = []
                for s in sf_secs:
                    lines = s.body.splitlines()
                    in_fence = False
                    fence_ch = ""
                    fence_len = 0
                    sub_headings: list[tuple[int, int, str]] = []
                    for i_ln, ln in enumerate(lines):
                        s_ln = ln.lstrip()
                        if not in_fence and (s_ln.startswith("```") or s_ln.startswith("~~~")):
                            ch0 = s_ln[0]
                            flen = len(s_ln) - len(s_ln.lstrip(ch0))
                            if flen >= 3:
                                in_fence, fence_ch, fence_len = True, ch0, flen
                        elif in_fence and s_ln.startswith(fence_ch * fence_len):
                            in_fence = False
                        elif not in_fence and s_ln.startswith("#"):
                            hashes = len(s_ln) - len(s_ln.lstrip("#"))
                            if 1 <= hashes <= 6 and hashes < len(s_ln) and s_ln[hashes] == " ":
                                title_h = s_ln[hashes:].strip()
                                if title_h:
                                    # Skip synthetic parent H2 header prepended during long-H2 splitting
                                    if (
                                        i_ln == 0
                                        and hashes == 2
                                        and getattr(s, "synthetic_parent_heading", None)
                                        and title_h.casefold() == str(s.synthetic_parent_heading).casefold()
                                    ):
                                        continue
                                    sub_headings.append((i_ln, hashes, title_h))
                    if not sub_headings:
                        lvl = max(1, s.level) if s.level > 0 else 1
                        t_raw = s.heading.strip()
                        while stack and stack[-1][0] >= lvl:
                            stack.pop()
                        stack.append((lvl, t_raw))
                        nodes_out.append((tuple(t.casefold() for _, t in stack), tuple(t for _, t in stack), lvl, t_raw, s.body, s, (sf_key, s.idx, -1)))
                        continue
                    _first_ln, first_lvl, _ = sub_headings[0]
                    if first_lvl >= 3 and " / " in s.heading_path:
                        parent_h2 = s.heading_path.split(" / ", 1)[0].strip()
                        if not any(lv == 2 and t.casefold() == parent_h2.casefold() for lv, t in stack):
                            while stack and stack[-1][0] >= 2:
                                stack.pop()
                            stack.append((2, parent_h2))
                    for sh_idx, (sh_ln, sh_lvl, sh_title) in enumerate(sub_headings):
                        while stack and stack[-1][0] >= sh_lvl:
                            stack.pop()
                        stack.append((sh_lvl, sh_title))
                        end_ln = len(lines)
                        for other_ln, other_lvl, _ in sub_headings[sh_idx + 1 :]:
                            if other_lvl <= sh_lvl:
                                end_ln = other_ln
                                break
                        sub_body = "\n".join(lines[sh_ln:end_ln]).strip()
                        nodes_out.append((tuple(t.casefold() for _, t in stack), tuple(t for _, t in stack), sh_lvl, sh_title, sub_body or s.body, s, (sf_key, s.idx, sh_ln)))
            return nodes_out

        def _format_node_label(node_tuple: tuple, all_nodes_list: list, src_filter: str | None = None) -> str:
            _n_cf, n_raw, n_lvl, _n_title, _n_body, n_sec, _n_key = node_tuple
            disp_raw = n_raw
            sf = n_sec.source_file or "SKILL.md"
            if len(n_raw) >= 2 and n_lvl >= 2 and any(
                x[2] == 1 and x[5].source_file == n_sec.source_file and x[1][0].casefold() == n_raw[0].casefold()
                for x in all_nodes_list
            ):
                disp_raw = n_raw[1:]
            if src_filter:
                return f"{src_filter} > {' > '.join(disp_raw)}"
            if sf != "SKILL.md":
                return f"{sf} > {' > '.join(disp_raw)}"
            return " > ".join(disp_raw)

        matched = None
        # Step 1: exact full heading_path match for breadcrumb queries, merged with heading tree ambiguity checks
        if req and (">" in req or "/" in req):
            exact_sec_hits = [sec for sec in sections if sec.heading_path.casefold() in req_variants]
            known_sources = sorted({s.source_file for s in sections if s.source_file}, key=len, reverse=True)
            src_filter: str | None = None
            tail_raw = req_raw
            for sf in known_sources:
                sf_cf = sf.casefold()
                for sep_tok in (" > ", ">", " / ", "/"):
                    pref = f"{sf_cf}{sep_tok}"
                    if req.startswith(pref):
                        src_filter = sf
                        tail_raw = req_raw[len(pref):].strip()
                        break
                if src_filter is not None:
                    break
            sep_pat = ">" if ">" in tail_raw else "/"
            segs_raw = [seg.strip() for seg in tail_raw.split(sep_pat) if seg.strip()]
            segs = [seg.casefold() for seg in segs_raw]
            all_nodes = _build_nodes(src_filter) if (len(segs) >= 2 or (src_filter is not None and segs)) else []
            exact_nodes_map: dict[tuple[str, int, int], tuple] = {}
            if all_nodes:
                t_segs = tuple(segs)
                cand_nodes = [n for n in all_nodes if n[0] == t_segs]
                if not cand_nodes and len(segs) >= 2:
                    cand_nodes = [
                        n for n in all_nodes
                        if len(n[0]) == len(t_segs) + 1
                        and any(x[2] == 1 and x[5].source_file == n[5].source_file and x[1][0].casefold() == n[0][0] for x in all_nodes)
                        and n[0][1:] == t_segs
                    ]
                if not cand_nodes:
                    cand_nodes = [
                        n for n in all_nodes
                        if len(n[0]) >= len(t_segs) and n[0][-len(t_segs):] == t_segs
                    ]
                for n in cand_nodes:
                    exact_nodes_map[n[6]] = n
            if exact_sec_hits:
                covered_sec_ids = {(n[5].source_file or "SKILL.md", n[5].idx) for n in exact_nodes_map.values()}
                for sec in exact_sec_hits:
                    sec_id_key = (sec.source_file or "SKILL.md", sec.idx)
                    if sec_id_key not in covered_sec_ids:
                        exact_nodes_map[(sec_id_key[0], sec_id_key[1], -1)] = (
                            (sec.heading_path.casefold(),),
                            (sec.heading_path,),
                            max(1, sec.level),
                            sec.heading,
                            sec.body,
                            sec,
                            (sec_id_key[0], sec_id_key[1], -1),
                        )
            exact_nodes = list(exact_nodes_map.values())
            if len(exact_nodes) > 1:
                return {
                    "status": "ambiguous",
                    "skill_id": skill_id,
                    "requested": section,
                    "candidates": [
                        (n[5].heading_path if n[6][2] == -1 and n[5].heading_path.casefold() in req_variants else _format_node_label(n, all_nodes, src_filter))
                        for n in exact_nodes
                    ],
                }
            if len(exact_nodes) == 1:
                only = exact_nodes[0]
                if only[6][2] == -1 and only[5].heading_path.casefold() in req_variants:
                    matched = only[5]
                else:
                    _n_cf, _n_raw, n_lvl, n_title, n_body, n_sec, _n_key = only
                    disp_label = _format_node_label(only, all_nodes, src_filter)
                    matched = MarkdownSection(
                        idx=n_sec.idx,
                        heading=n_title,
                        heading_path=disp_label,
                        level=n_lvl,
                        body=n_body,
                        est_tokens=estimate_tokens(n_body),
                        has_code=("```" in n_body or "~~~" in n_body),
                        has_table=("|" in n_body and "---" in n_body),
                        is_skeleton_candidate=False,
                        source_file=n_sec.source_file,
                    )

        # Step 2: unified leaf & exact heading match across ALL sections and nested heading nodes (deduped by source_file + line)
        if matched is None and req:
            all_nodes = _build_nodes(None)
            leaf_map: dict[tuple[str, int, int], tuple] = {}
            for n in all_nodes:
                if n[3].casefold() in req_variants or n[5].heading_path.casefold() in req_variants:
                    # Only include section-level heading_path match on its own primary node or when leaf matches
                    if n[3].casefold() in req_variants or (n[6][2] == 0 and n[5].heading_path.casefold() in req_variants):
                        leaf_map[n[6]] = n
            represented_sec_titles = {
                (n[5].source_file or "SKILL.md", n[5].idx, n[3].casefold())
                for n in leaf_map.values()
            }
            for sec in sections:
                sf_key = sec.source_file or "SKILL.md"
                if (sec.heading.casefold() in req_variants or sec.heading_path.casefold() in req_variants) and (
                    sf_key, sec.idx, sec.heading.casefold()
                ) not in represented_sec_titles:
                    key = (sf_key, sec.idx, -1)
                    leaf_map.setdefault(
                        key,
                        ((sec.heading.casefold(),), (sec.heading,), max(1, sec.level), sec.heading, sec.body, sec, key),
                    )
            leaf_nodes = list(leaf_map.values())
            if len(leaf_nodes) > 1:
                return {
                    "status": "ambiguous",
                    "skill_id": skill_id,
                    "requested": section,
                    "candidates": [_format_node_label(n, all_nodes, None) for n in leaf_nodes],
                }
            if len(leaf_nodes) == 1:
                only = leaf_nodes[0]
                _n_cf, _n_raw, n_lvl, n_title, n_body, n_sec, n_key = only
                if n_key[2] == -1 or n_sec.heading.casefold() == n_title.casefold():
                    matched = n_sec
                else:
                    matched = MarkdownSection(
                        idx=n_sec.idx,
                        heading=n_title,
                        heading_path=_format_node_label(only, all_nodes, None),
                        level=n_lvl,
                        body=n_body,
                        est_tokens=estimate_tokens(n_body),
                        has_code=("```" in n_body or "~~~" in n_body),
                        has_table=("|" in n_body and "---" in n_body),
                        is_skeleton_candidate=False,
                        source_file=n_sec.source_file,
                    )

        # Step 4: fallback partial substring match (ambiguity-aware)
        if matched is None and req:
            partial = [
                sec for sec in sections
                if any(v and (v in sec.heading_path.casefold() or v in sec.heading.casefold()) for v in req_variants)
            ]
            if len(partial) > 1:
                return {
                    "status": "ambiguous",
                    "skill_id": skill_id,
                    "requested": section,
                    "candidates": [s.heading_path for s in partial],
                }
            if len(partial) == 1:
                matched = partial[0]

        if matched is None:
            return {
                "status": "not_found",
                "skill_id": skill_id,
                "requested": section,
                "available_sections": [s.heading_path for s in sections],
            }

        requested_max_tokens = int(max_tokens)
        clamped_budget = max(200, min(2000, requested_max_tokens))
        was_clamped = clamped_budget != requested_max_tokens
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
            if fitted is None:
                return {
                    "status": "budget_too_small",
                    "skill_id": skill_id,
                    "grade": tier,
                    "section": matched.heading_path,
                    "content": "",
                    "est_tokens": 0,
                    "required_min_tokens": matched.est_tokens,
                    "requested_max_tokens": requested_max_tokens,
                    "effective_max_tokens": clamped_budget,
                    "clamped": was_clamped,
                    "truncated": True,
                    "message": "Section could not be safely trimmed within max_tokens without breaking structure.",
                }
            content = fitted
            truncated = True

        return {
            "status": "ok",
            "skill_id": skill_id,
            "grade": tier,
            "section": matched.heading_path,
            "content": content,
            "est_tokens": estimate_tokens(content),
            "requested_max_tokens": requested_max_tokens,
            "effective_max_tokens": clamped_budget,
            "clamped": was_clamped,
            "truncated": truncated,
        }

    def get_status(self) -> dict:
        cat = self._scan_local_roots(enable_semantic_views=False)
        dictionary = cedict_status()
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
                "cedict_bilingual_ready": dictionary["ready"],
                "cedict_status": dictionary["status"],
            },
            "online_integrations": {
                "github_token_configured": bool(
                    os.environ.get("SKILLGUARD_GITHUB_TOKEN")
                    or os.environ.get("GITHUB_TOKEN")
                    or os.environ.get("GH_TOKEN")
                ),
                "optional_llm_refiner_configured": bool(
                    getattr(getattr(self.searcher, "semantic_planner", None), "configured", False)),
                "semantic_provider_mode": "in_process_query_planning_only",
            },
        }
