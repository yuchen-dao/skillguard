"""Self-contained SkillGuard core assessment engine and 5-stage progressive evaluation pipeline."""

from __future__ import annotations

import ast
from collections import Counter
import copy
import csv
import functools
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import sqlite3
import stat
from time import perf_counter
from urllib.parse import unquote

try:
    import yaml
except ImportError:  # pragma: no cover - stdlib fallback
    yaml = None  # type: ignore[assignment]

from .eval_harness import build_sandbox_eval_skeleton
from .purpose_tagger import (
    build_purpose_profile,
    derive_evidence_capabilities,
    extract_bilingual_action,
    legacy_publisher_catalog,
)
from .quality_grader import grade_intrinsic_quality
from .relations import connect_relations
from .retriever import select_candidates
from .static_scanner import (
    resolve_spdx_license,
    scan_code_risks,
    scan_extended_interfaces,
    scan_extended_refs,
    scan_hygiene_and_context,
    scan_instruction_risks_with_abstention,
    scan_spec_and_robustness,
    scan_unicode_smuggling,
)
from .tree_discovery import discover_package_tree, is_link_or_junction

from .paths import resolve_asset_path

SCHEMA_VERSION = 4
PIPELINE_VERSION = "1.0-skillguard-plugin"
PKG_ROOT = Path(__file__).resolve().parent.parent


def _resolve_vendor_rules_dir() -> Path:
    dev = PKG_ROOT / "vendor_rules"
    if dev.is_dir():
        return dev
    try:
        return resolve_asset_path("vendor_rules")
    except FileNotFoundError:
        return dev


VENDOR_RULES_DIR = _resolve_vendor_rules_dir()

LINK_RE = re.compile(r"\[[^\]\n]*\]\(([^()\s]+)\)|`((?:\./)?(?:scripts|references|assets)/[\w./-]+\.[\w]+)`")


@functools.lru_cache(maxsize=2)
def load_taxonomy() -> dict:
    return json.loads((VENDOR_RULES_DIR / "taxonomy.json").read_bytes())


def parse_frontmatter(doc: str) -> dict:
    """Parse YAML frontmatter with a lightweight stdlib fallback when PyYAML is absent."""
    m = re.match(r"^---\s*\n(.*?)\n---(?:\s|$)", doc, re.S)
    if not m:
        return {}
    block = m[1]
    if yaml is not None:
        try:
            d = yaml.safe_load(block)
            return d if isinstance(d, dict) else {}
        except Exception:
            return {}
    # Minimal stdlib key: value fallback
    out: dict[str, str] = {}
    for line in block.splitlines():
        km = re.match(r"^([A-Za-z0-9_-]+):\s*(.+?)\s*$", line)
        if km:
            out[km[1]] = km[2].strip("\"'")
    return out


def inspect_local_refs(doc: str, files: dict[str, bytes]) -> tuple[list[str], list[str]]:
    refs: set[str] = set()
    for a, b in LINK_RE.findall(doc):
        path = (a or b).partition("#")[0].removeprefix("./")
        if re.fullmatch(r"[\w./-]+\.[\w]+", path) and not path.startswith("/") and ".." not in path.split("/"):
            refs.add(path)
    missing = sorted(refs - files.keys())
    return sorted(refs), missing


def inspect_python_interfaces(doc: str, files: dict[str, bytes]) -> tuple[list[list[str]], list[str]]:
    options: list[list[str]] = []
    for line in doc.splitlines():
        m = re.fullmatch(r"\s*python3?\s+(?:\./)?(scripts/[\w./-]+\.py)\s+([^|;&<>]+?)\s*", line)
        if not m or not files.get(m[1]):
            continue
        try:
            tree = ast.parse(files[m[1]])
            args = shlex.split(m[2])
        except (SyntaxError, ValueError):
            continue
        declared = {
            arg.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_argument"
            for arg in node.args
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str)
        }
        for flag in sorted({arg.split("=")[0] for arg in args if arg.startswith("--")}):
            options.append([m[1], flag, "literal_declaration_found" if flag in declared else "needs_review"])
    manifests = sorted(
        name
        for name in files
        if Path(name).name in {"requirements.txt", "pyproject.toml", "package.json", "Cargo.toml", "go.mod", "environment.yml"}
    )
    return options, manifests


def declared_tags(fields: dict) -> dict:
    description = fields.get("description")
    if not isinstance(description, str):
        return {}
    lead = re.split(r"(?<=[.!?])\s+|\s+[-–—]\s+", " ".join(description.split()), maxsplit=1)[0]
    match = re.match(
        r"(?i)^(create|build|evaluate|deploy|migrate|implement|debug|configure|integrate|add|check|generate|convert|validate|analyze|audit|test|compare|extract|publish|review)\s+(.+)",
        lead,
    )
    bilingual = extract_bilingual_action(description)
    return {
        "purpose": lead,
        "source": "frontmatter.description",
        "action": match[1].lower() if match else None,
        "object": match[2].rstrip(".") if match else None,
        "bilingual_action": bilingual.get("action"),
        "bilingual_object": bilingual.get("object"),
        "language": bilingual.get("language"),
    }


def owned_refs(doc: str, files: dict[str, bytes]) -> tuple[list[str], list[str], list[dict]]:
    owners: list[dict] = []

    def separate(match: re.Match) -> str:
        prefix = doc[max(0, match.start() - 150) : match.start()]
        owner = re.search(r"(?i)(?:route|refer|delegate) to `([\w.-]+)`[;,]\s*its\s+$", prefix)
        if owner and (match[1] or match[2]):
            owners.append({"owner": owner[1], "target": match[1] or match[2], "line": doc.count("\n", 0, match.start()) + 1})
            return ""
        return match[0]

    local = LINK_RE.sub(separate, doc)
    plain = re.compile(r"(?m)^\s*[-*]\s+(?:\./)?((?:references|scripts|assets)/[\w./-]+\.[a-zA-Z0-9]+)(?=\s|$)")
    plain_refs = {m[1] for m in plain.finditer(local) if ".." not in m[1].split("/")}
    for link in re.finditer(r"\[[^\]\n]*\]\((?:<([^<>\n]+)>|([^()\s]+))\)", local):
        raw = (link[1] or link[2]).split("#", 1)[0]
        if not (link[1] or "%" in raw):
            continue
        target = unquote(raw).removeprefix("./")
        if re.fullmatch(r"[\w ./-]+\.[\w]+", target) and not target.startswith("/") and ".." not in target.split("/"):
            plain_refs.add(target)
    for match in re.finditer(r"(?:`|\]\()\.\./([\w-]+)/((?:references|scripts|assets)/[\w./-]+)(?:`|\))", doc):
        owners.append({"owner": match[1], "target": match[2], "line": doc.count("\n", 0, match.start()) + 1})
    refs, missing = inspect_local_refs(local, files)
    return sorted(set(refs) | plain_refs), sorted(set(missing) | (plain_refs - files.keys())), owners


def evaluate_doc_claims(doc: str, files: dict[str, bytes], category: str | None) -> tuple[dict, list[str], str | None]:
    refs, missing, external = owned_refs(doc, files)
    options, manifests = inspect_python_interfaces(doc, files)
    examples = []
    for match in re.finditer(r"^```csv[ \t]*\r?\n(.*?)^```[ \t]*\r?$", doc, re.M | re.S | re.I):
        line = doc.count("\n", 0, match.start()) + 1
        try:
            rows = [r for r in csv.reader(io.StringIO(match[1]), strict=True) if r]
            state = "insufficient_rows" if len(rows) < 2 else ("consistent_width" if len({len(r) for r in rows}) == 1 else "review_row_width")
        except csv.Error:
            state = "review_csv_syntax"
        examples.append({"line": line, "status": state})
    facts = {"refs": refs, "missing": missing, "external": external, "options": options, "manifests": manifests, "csv_examples": examples}
    capabilities = []
    if refs:
        capabilities.append("local_references")
    if options:
        capabilities.append("documented_python_options")
    if examples:
        capabilities.append("documents_csv_example")
    followup = "seek_data_contract" if category == "data-analytics" and not examples else None
    return facts, capabilities, followup


def assess_skill(
    folder_or_md: Path | str,
    requested_category: str | None = None,
    *,
    excluded_subdirs: tuple[str, ...] | list[str] = (),
    parent_package: str | None = None,
    package_path: str | None = None,
    enable_semantic_views: bool = False,
    empirical_eval: dict | None = None,
) -> dict:
    """Evaluate a skill package directory or standalone .md file as untrusted data."""
    target = Path(folder_or_md)
    if is_link_or_junction(target):
        raise ValueError("Expected a regular package directory or markdown document")

    files: dict[str, bytes] = {}
    skipped: list[str] = []
    hashes: dict[str, str] = {}
    delegated_subpackages: list[str] = []

    if target.is_file() and target.suffix.lower() in {".md", ".mdc"}:
        surface_mode = "standalone_document"
        info = target.lstat()
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024 or info.st_size > 4_000_000:
            raise ValueError("Standalone document unreadable or exceeds 4MB limit")
        data = target.read_bytes()
        hashes["SKILL.md"] = hashlib.sha256(data).hexdigest()
        files["SKILL.md"] = data
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Standalone document is not valid UTF-8") from exc
        default_name = target.stem
    elif target.is_dir():
        surface_mode = "full_package"
        excluded_set = {PurePosixPath(s).as_posix().strip("/") for s in excluded_subdirs if s}

        def fail(error: OSError) -> None:
            raise error

        for parent, dirs, names in os.walk(target, onerror=fail):
            dirs.sort()
            rel_parent = Path(parent).relative_to(target).as_posix()
            for name in list(dirs):
                path = Path(parent) / name
                rel_child = name if rel_parent == "." else f"{rel_parent}/{name}"
                if rel_child in excluded_set:
                    dirs.remove(name)
                    delegated_subpackages.append(rel_child)
                    continue
                if is_link_or_junction(path):
                    dirs.remove(name)
                    skipped.append(rel_child)
            for name in sorted(names):
                if name == ".skillguard_provenance.json":
                    continue
                path = Path(parent) / name
                key = path.relative_to(target).as_posix()
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024 or info.st_size > 4_000_000:
                    skipped.append(key)
                    continue
                data = path.read_bytes()
                hashes[key] = hashlib.sha256(data).hexdigest()
                try:
                    data.decode("utf-8")
                except UnicodeDecodeError:
                    skipped.append(key)
                    continue
                files[key] = data
        if "SKILL.md" not in files:
            raise ValueError("SKILL.md is missing, unreadable, or exceeds 4MB")
        default_name = target.name
    else:
        raise ValueError("Expected a regular package directory or markdown document")

    doc = files["SKILL.md"].decode("utf-8-sig")
    fields = parse_frontmatter(doc)
    taxonomy = load_taxonomy()
    name_val = str(fields.get("name") or default_name)
    desc_val = str(fields.get("description") or "")

    tag, weight, margin = legacy_publisher_catalog(
        [{"name": name_val, "description": desc_val, "upstream_path": ""}],
        taxonomy,
    )[0]
    category = tag if weight and margin else None
    category_evidence = "suggested" if category else "tie" if weight else "no_signal"

    purpose_profile = build_purpose_profile(
        name=name_val,
        description=desc_val,
        doc_text=doc,
        upstream_path=package_path or default_name,
        taxonomy=taxonomy,
        enable_semantic_views=enable_semantic_views,
    )

    facts, capability_tags, followup = evaluate_doc_claims(doc, files, category or purpose_profile["primary_functional"])
    refs, missing, options, manifests = facts["refs"], facts["missing"], facts["options"], facts["manifests"]
    unresolved = sorted(set(missing) & set(skipped))
    missing = sorted(set(missing) - set(unresolved))

    extended_refs, extended_missing = scan_extended_refs(doc, files, refs, facts["external"])
    extended_options = scan_extended_interfaces(doc, files)

    unbundled_refs: list[str] = []
    if surface_mode == "standalone_document":
        unbundled_refs = sorted(set(missing) | set(extended_missing))
        missing = []
        extended_missing = []

    findings, bom_files = scan_unicode_smuggling(files, VENDOR_RULES_DIR / "unicode_smuggle_patterns.yaml")
    blocking_unicode = [f for f in findings if f.get("blocking", True)]
    benign_emoji_unicode = [f for f in findings if not f.get("blocking", True)]

    code_risk_findings = scan_code_risks(files, doc)
    instruction_risk_findings, risk_abstentions = scan_instruction_risks_with_abstention(doc)
    hygiene_findings, context_profile = scan_hygiene_and_context(doc, fields, files)
    blocking_spec_findings, spec_warnings = scan_spec_and_robustness(
        doc, fields, files, context_profile, surface_mode=surface_mode
    )
    license_info = resolve_spdx_license(fields, files)

    facts_ext = {**facts, "extended_refs": extended_refs, "extended_options": extended_options}
    evidence_capabilities = derive_evidence_capabilities(facts_ext, files, context_profile, license_info)

    unread_paths = sorted(set(skipped) - hashes.keys())
    manifest = json.dumps(sorted(hashes.items()), ensure_ascii=True, separators=(",", ":")).encode()
    manifest_sha = None if (unread_paths or surface_mode == "standalone_document") else hashlib.sha256(manifest).hexdigest()
    identity = {
        "surface_mode": surface_mode,
        "document_sha256": hashes["SKILL.md"],
        "file_manifest_sha256": manifest_sha,
        "unread_paths": unread_paths,
        "delegated_subpackages": sorted(delegated_subpackages),
        "parent_package": parent_package,
        "bom_files": bom_files,
    }

    claims = [
        {
            "claim": "package_ref",
            "target": p,
            "status": "unbundled_in_document_mode" if p in unbundled_refs else "missing" if p in missing else "unknown" if p in unresolved else "present",
        }
        for p in refs
    ]
    claims.extend(
        {
            "claim": "extended_package_ref",
            "target": p,
            "status": "unbundled_in_document_mode" if p in unbundled_refs else "missing" if p in extended_missing else "present",
        }
        for p in extended_refs
    )
    claims.extend({"claim": "documented_option", "target": p, "option": flag, "status": st} for p, flag, st in options)
    for p, flag, st in extended_options:
        if [p, flag, st] not in options:
            claims.append({"claim": "extended_documented_option", "target": p, "option": flag, "status": st})
    claims.extend({"claim": "external_package_ref", "status": "target_unverified", **r} for r in facts["external"])

    advisory_signals: list[str] = []
    if bom_files:
        advisory_signals.append("bom_at_file_start")
    if benign_emoji_unicode:
        advisory_signals.append("benign_emoji_presentation_selector")
    if risk_abstentions:
        advisory_signals.append("instruction_boundary_abstained")
    if unbundled_refs:
        advisory_signals.append("unbundled_references_in_document_mode")
    blocking_code_risks = [f for f in code_risk_findings if f.get("blocking", True)]
    for adv_rule in (
        "documented_api_client_network_access",
        "undocumented_official_api_endpoint",
        "unverified_third_party_api_endpoint",
        "dynamic_env_official_endpoint",
        "dynamic_env_unverified_endpoint",
        "supply_chain_unpinned_npx",
    ):
        if any(f.get("rule") == adv_rule for f in code_risk_findings):
            advisory_signals.append(adv_rule)

    reasons = []
    for signal, present in (
        ("literal_reference_missing", missing),
        ("extended_reference_missing", extended_missing),
        ("incomplete_scan", skipped),
        ("unicode_indicator", blocking_unicode),
        ("code_risk_detected", blocking_code_risks),
        ("instruction_risk_detected", instruction_risk_findings),
        ("spec_contract_violation", blocking_spec_findings),
        ("personal_path_or_secret_detected", hygiene_findings),
        ("missing_description", not fields.get("description")),
        ("external_reference_unverified", facts["external"] if surface_mode == "full_package" else []),
        ("option_needs_context", any(o[2] == "needs_review" for o in extended_options) or any(o[2] == "needs_review" for o in options)),
    ):
        if present:
            reasons.append(signal)
    if any(row["status"].startswith("review_") for row in facts["csv_examples"]):
        reasons.append("csv_example_needs_context")

    review = bool(reasons)
    effective_category = category or purpose_profile.get("resolved_functional") or purpose_profile.get("primary_functional")
    relevance = (
        "unspecified"
        if requested_category is None
        else "unknown"
        if effective_category is None
        else "candidate_match"
        if requested_category == effective_category
        else "candidate_mismatch"
    )
    next_stage = (
        "resolve_static_findings"
        if review
        else "index_only"
        if requested_category is None
        else "review_relevance"
        if effective_category is None
        else "defer_category_mismatch"
        if requested_category != effective_category
        else "shortlist_for_evaluation"
    )

    result = dict(
        name=name_val,
        identity=identity,
        claims=claims,
        review_reasons=reasons,
        advisory_signals=advisory_signals,
        capability_tags=capability_tags,
        evidence_capabilities=evidence_capabilities,
        declared_tags=declared_tags(fields),
        purpose_profile=purpose_profile,
        external_refs=facts["external"],
        extended_refs=extended_refs,
        extended_missing=extended_missing,
        unbundled_refs=unbundled_refs,
        csv_examples=facts["csv_examples"],
        suggested_evidence=followup,
        decisions={
            "discovery": relevance,
            "static_review": "open" if review else "no_rule_hit",
            "adoption": "insufficient_evidence" if not empirical_eval else ("verified_positive" if empirical_eval.get("verdict") == "PASS" else "rejected_empirical"),
        },
        category=category,
        category_evidence=category_evidence,
        requested_category=requested_category,
        next_stage=next_stage,
        refs=refs,
        missing=missing,
        unresolved=unresolved,
        options=options,
        extended_options=extended_options,
        dependency_manifests=manifests,
        unicode_findings=findings,
        code_risk_findings=code_risk_findings,
        instruction_risk_findings=instruction_risk_findings,
        risk_abstentions=risk_abstentions,
        blocking_spec_findings=blocking_spec_findings,
        spec_warnings=spec_warnings,
        hygiene_findings=hygiene_findings,
        license_info=license_info,
        context_profile=context_profile,
        file_hashes=hashes,
        skipped=skipped,
        triage="review" if review else "catalog_candidate",
        overall_safety="unverified",
        task_gain="unmeasured" if not empirical_eval else str(empirical_eval.get("verdict")),
    )
    quality_grade = grade_intrinsic_quality(result, empirical_eval=empirical_eval)
    result["quality_grade"] = quality_grade
    result["quality_tier"] = quality_grade["tier"]
    result["eval_skeleton"] = build_sandbox_eval_skeleton(package_path or default_name, result)
    return result


def _quick_fingerprint_package(folder: Path, excluded_subdirs: tuple[str, ...]) -> tuple[str | None, str | None]:
    excluded_set = {PurePosixPath(s).as_posix().strip("/") for s in excluded_subdirs if s}
    hashes: dict[str, str] = {}
    unread = False
    for parent, dirs, names in os.walk(folder):
        dirs.sort()
        rel_parent = Path(parent).relative_to(folder).as_posix()
        for name in list(dirs):
            path = Path(parent) / name
            rel_child = name if rel_parent == "." else f"{rel_parent}/{name}"
            if rel_child in excluded_set:
                dirs.remove(name)
                continue
            if is_link_or_junction(path):
                dirs.remove(name)
                unread = True
        for name in sorted(names):
            path = Path(parent) / name
            key = path.relative_to(folder).as_posix()
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024 or info.st_size > 4_000_000:
                unread = True
                continue
            hashes[key] = hashlib.sha256(path.read_bytes()).hexdigest()
    doc_sha = hashes.get("SKILL.md")
    if not doc_sha:
        return None, None
    manifest = json.dumps(sorted(hashes.items()), ensure_ascii=True, separators=(",", ":")).encode()
    man_sha = None if unread else hashlib.sha256(manifest).hexdigest()
    return doc_sha, man_sha


class ContentAddressedCache:
    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS assessment_cache (cache_key TEXT PRIMARY KEY, payload_json TEXT NOT NULL)"
        )
        self.conn.commit()

    def get(self, key: str) -> dict | None:
        row = self.conn.execute("SELECT payload_json FROM assessment_cache WHERE cache_key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def put(self, key: str, payload: dict) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO assessment_cache (cache_key, payload_json) VALUES (?, ?)",
            (key, json.dumps(payload, ensure_ascii=True, separators=(",", ":"))),
        )

    def commit(self) -> None:
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


class ProgressiveEvaluationPipeline:
    """Two-phase decoupled evaluation & retrieval pipeline with SQLite content-addressed cache."""

    def __init__(self, cache_path: Path | str | None = None, *, enable_semantic_views: bool = False) -> None:
        self.cache = ContentAddressedCache(Path(cache_path)) if cache_path else None
        self.enable_semantic_views = enable_semantic_views

    def close(self) -> None:
        if self.cache:
            self.cache.close()

    def ingest_catalog(self, target: Path | str, *, empirical_by_name: dict[str, dict] | None = None) -> dict:
        root = Path(target)
        t_start = perf_counter()
        t_stage0 = perf_counter()
        errors: list[dict] = []
        skipped_links: list[str] = []
        work_items: list[tuple[str, Path, tuple[str, ...], str | None, str]] = []

        if root.is_file() and root.suffix.lower() in {".md", ".mdc"}:
            work_items.append((root.name, root, (), None, "standalone_document"))
        elif root.is_dir():
            nodes, errors, skipped_links = discover_package_tree(root)
            if nodes:
                for node in nodes:
                    work_items.append((node.rel_path, node.folder, node.excluded_subdirs, node.parent_path, "full_package"))
            else:
                for md_file in sorted(root.glob("*.md")):
                    if md_file.is_file() and not md_file.is_symlink():
                        work_items.append((md_file.name, md_file, (), None, "standalone_document"))
        else:
            raise ValueError("Expected a regular directory or markdown file")
        stage0_ms = round((perf_counter() - t_stage0) * 1000, 2)

        t_stage12 = perf_counter()
        packages: list[dict] = []
        cache_hits = 0
        cache_misses = 0

        for rel_path, item_path, excluded, parent_pkg, surface in work_items:
            cache_key = None
            report = None
            if self.cache is not None:
                if surface == "standalone_document":
                    doc_sha = hashlib.sha256(item_path.read_bytes()).hexdigest()
                    man_sha = "standalone"
                else:
                    doc_sha, man_sha = _quick_fingerprint_package(item_path, excluded)
                if doc_sha:
                    cache_key = f"{PIPELINE_VERSION}|{rel_path}|{doc_sha}|{man_sha}|{int(self.enable_semantic_views)}"
                    cached = self.cache.get(cache_key)
                    if cached is not None:
                        report = copy.deepcopy(cached)

            if report is not None:
                cache_hits += 1
            else:
                cache_misses += 1
                try:
                    report = assess_skill(
                        item_path,
                        None,
                        excluded_subdirs=excluded,
                        parent_package=parent_pkg,
                        package_path=rel_path,
                        enable_semantic_views=self.enable_semantic_views,
                    )
                except (OSError, ValueError, RecursionError) as exc:
                    errors.append({"path": rel_path, "error": str(exc)})
                    continue
                if self.cache is not None and cache_key is not None:
                    self.cache.put(cache_key, report)
                    report = copy.deepcopy(report)

            packages.append({
                "path": rel_path,
                "abs_path": str(item_path.resolve()),
                "parent_package": parent_pkg,
                "assessment": report,
            })

        if self.cache is not None and cache_misses:
            self.cache.commit()
        stage12_ms = round((perf_counter() - t_stage12) * 1000, 2)

        t_stage3 = perf_counter()
        relations = connect_relations(packages)
        by_path = {item["path"]: item["assessment"] for item in packages}

        for edge in relations:
            if edge["kind"] != "document_refers_to_file":
                continue
            report = by_path[edge["source"]]
            for claim in report["claims"]:
                if (
                    claim["claim"] == "external_package_ref"
                    and claim["owner"] == edge["owner"]
                    and claim["target"] == edge["file"]
                    and claim["line"] == edge["line"]
                ):
                    claim.update(status=edge["status"], file_sha256=edge["file_sha256"], resolution_scope=edge.get("resolution_scope"))
            reason = {"missing_in_sibling": "sibling_file_missing", "unverified": "external_reference_unverified"}.get(edge["status"])
            if reason and reason not in report["review_reasons"]:
                report["review_reasons"].append(reason)
                report["decisions"]["static_review"] = "open"
                report["triage"] = "review"
                report["next_stage"] = "resolve_static_findings"

        for item in packages:
            report = item["assessment"]
            if "external_reference_unverified" in report["review_reasons"] and all(
                c["status"] in {"present_in_sibling", "missing_in_sibling"}
                for c in report["claims"]
                if c["claim"] == "external_package_ref"
            ):
                report["review_reasons"].remove("external_reference_unverified")
                if not report["review_reasons"]:
                    report["decisions"]["static_review"] = "no_rule_hit"
                    report["triage"] = "catalog_candidate"
                    report["next_stage"] = "index_only"

            emp = None
            if empirical_by_name:
                emp = empirical_by_name.get(item["path"]) or empirical_by_name.get(report.get("name", ""))
            qg = grade_intrinsic_quality(report, empirical_eval=emp)
            report["quality_grade"] = qg
            report["quality_tier"] = qg["tier"]
            item["intrinsic_tier"] = qg["tier"]
            item["route"] = "index_only"
            item["category_match"] = False
            item["capability_match"] = False

        stage3_ms = round((perf_counter() - t_stage3) * 1000, 2)
        total_ms = round((perf_counter() - t_start) * 1000, 2)
        return {
            "schema_version": SCHEMA_VERSION,
            "pipeline_version": PIPELINE_VERSION,
            "relations": relations,
            "query": {"category": None, "sub_category": None, "capability": None, "match_mode": "capability_strict"},
            "quality_tier_counts": dict(Counter(item["intrinsic_tier"] for item in packages)),
            "sub_category_counts": dict(
                Counter(s["id"] for item in packages for s in (item["assessment"].get("purpose_profile") or {}).get("sub_categories", []))
            ),
            "counts": dict(Counter(r["route"] for r in packages)),
            "assessed": len(packages),
            "errors": errors,
            "skipped_directory_links": skipped_links,
            "packages": packages,
            "pipeline_telemetry": {
                "cache_hits": cache_hits,
                "cache_misses": cache_misses,
                "stage0_discovery_ms": stage0_ms,
                "stage12_assess_ms": stage12_ms,
                "stage3_graph_ms": stage3_ms,
                "total_ms": total_ms,
            },
        }

    def apply_task_filter(
        self,
        catalog: dict,
        *,
        category: str | None = None,
        sub_category: str | None = None,
        capability: str | None = None,
        match_mode: str = "capability_strict",
    ) -> dict:
        packages = catalog["packages"]
        for item in packages:
            report = item["assessment"]
            cap_set = set(report["capability_tags"]) | set(report.get("evidence_capabilities", []))
            evidence_match = bool(capability and capability in cap_set)
            pp = report.get("purpose_profile", {})
            effective_cat = report["category"] or pp.get("resolved_functional") or pp.get("primary_functional")
            sub_ids = {s["id"] for s in pp.get("sub_categories", [])}
            if sub_category is not None:
                category_match = bool(sub_category in sub_ids and (category is None or effective_cat == category))
            else:
                category_match = bool(category and effective_cat == category)

            has_cat_filter = bool(category or sub_category)
            if match_mode == "union":
                matched = bool(category_match or evidence_match)
            elif match_mode == "intersection":
                matched = (category_match and evidence_match) if (has_cat_filter and capability) else (evidence_match if capability else category_match)
            else:
                matched = evidence_match if capability else category_match

            if matched:
                route = "review_match" if report["review_reasons"] else "shortlist"
            elif has_cat_filter or capability:
                route = "no_match_evidence"
            else:
                route = "index_only"
            item.update(route=route, category_match=category_match, capability_match=evidence_match)

        catalog["query"] = {"category": category, "sub_category": sub_category, "capability": capability, "match_mode": match_mode}
        catalog["counts"] = dict(Counter(r["route"] for r in packages))
        return catalog

    def query_tasks(
        self,
        catalog: dict,
        task: str,
        keywords: tuple[str, ...] = (),
        limit: int = 5,
        *,
        rerank_pool: int = 25,
        enable_bilingual_bridge: bool = True,
        enable_neural_bge: bool = True,
    ) -> dict:
        t0 = perf_counter()
        result = select_candidates(
            catalog,
            task,
            keywords=keywords,
            limit=limit,
            enable_bilingual_bridge=enable_bilingual_bridge,
            enable_neural_bge=enable_neural_bge,
            rerank_pool=rerank_pool,
        )
        result["query_ms"] = round((perf_counter() - t0) * 1000, 2)
        return result
