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
from .integrity import (
    IGNORED_DIR_NAMES,
    IGNORED_FILE_NAMES,
    IGNORED_FILE_SUFFIXES,
    MAX_PACKAGE_FILE_BYTES,
    build_package_manifest,
    compute_manifest_sha256,
    extract_logical_skill_name,
    is_valid_sha256_hex,
)
from .purpose_tagger import (
    build_purpose_profile,
    derive_evidence_capabilities,
    extract_bilingual_action,
    legacy_publisher_catalog,
)
from .quality_grader import document_evidence, grade_intrinsic_quality
from .relations import connect_relations
from .retriever import select_candidates
from .static_scanner import (
    resolve_spdx_license,
    scan_code_risks,
    scan_extended_interfaces,
    scan_extended_refs,
    scan_hygiene_and_context,
    scan_instruction_risks_with_abstention,
    scan_skill_impersonation,
    scan_spec_and_robustness,
    scan_unicode_smuggling,
    scan_url_homoglyphs,
    _script_has_default_argparse_help,
)
from .tree_discovery import discover_package_tree, is_link_or_junction

from . import __version__
from .paths import resolve_asset_path

SCHEMA_VERSION = 4
PIPELINE_VERSION = f"{__version__}-rules"
_CACHE_SCHEMA_VERSION = 6
# Cache storage layout is unchanged; previously derived quality evidence must miss.
_QUALITY_PROFILE_REVISION = "technical_and_knowledge_evidence_v1"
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


@functools.lru_cache(maxsize=1)
def _vendor_rules_digest() -> str:
    """Short deterministic digest over bundled rule assets and brand snapshot so rule/snapshot edits invalidate cache."""
    h = hashlib.sha256()
    if VENDOR_RULES_DIR.is_dir():
        for fp in sorted(p for p in VENDOR_RULES_DIR.rglob("*") if p.is_file()):
            h.update(fp.relative_to(VENDOR_RULES_DIR).as_posix().encode("utf-8"))
            h.update(b"\x00")
            try:
                h.update(fp.read_bytes())
            except OSError:
                pass
            h.update(b"\x00")
    try:
        snap_p = resolve_asset_path("data/public_skill_index.json.gz")
        if snap_p.is_file():
            h.update(b"__snapshot__\x00")
            h.update(snap_p.read_bytes())
    except (FileNotFoundError, OSError):
        pass
    return h.hexdigest()[:12]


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


def inspect_local_refs(
    doc: str,
    files: dict[str, bytes],
    *,
    valid_paths: set[str] | None = None,
) -> tuple[list[str], list[str]]:
    refs: set[str] = set()
    present_set = valid_paths if valid_paths is not None else set(files.keys())
    for a, b in LINK_RE.findall(doc):
        path = (a or b).partition("#")[0].removeprefix("./")
        if re.fullmatch(r"[\w./-]+\.[\w]+", path) and not path.startswith("/") and ".." not in path.split("/"):
            refs.add(path)
    missing = sorted(refs - present_set)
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
        if _script_has_default_argparse_help(tree):
            declared.update({"--help", "-h"})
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


def owned_refs(
    doc: str,
    files: dict[str, bytes],
    *,
    valid_paths: set[str] | None = None,
) -> tuple[list[str], list[str], list[dict]]:
    owners: list[dict] = []
    present_set = valid_paths if valid_paths is not None else set(files.keys())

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
    refs, missing = inspect_local_refs(local, files, valid_paths=present_set)
    return sorted(set(refs) | plain_refs), sorted(set(missing) | (plain_refs - present_set)), owners


def evaluate_doc_claims(
    doc: str,
    files: dict[str, bytes],
    category: str | None,
    *,
    valid_paths: set[str] | None = None,
) -> tuple[dict, list[str], str | None]:
    refs, missing, external = owned_refs(doc, files, valid_paths=valid_paths)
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
    source_url: str | None = None,
    verified_source_owner: str | None = None,
    logical_name: str | None = None,
    enable_semantic_views: bool = False,
    empirical_eval: dict | None = None,
    precomputed_manifest: dict | None = None,
) -> dict:
    """Evaluate a skill package directory or standalone .md file as untrusted data."""
    target = Path(folder_or_md)
    if is_link_or_junction(target):
        raise ValueError("Expected a regular package directory or markdown document")

    files: dict[str, bytes] = {}
    skipped: list[str] = []
    hashes: dict[str, str] = {}
    valid_binary_assets: list[str] = []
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
        default_name = (logical_name or "").strip() or target.stem
    elif target.is_dir():
        surface_mode = "full_package"
        excluded_set = {PurePosixPath(s).as_posix().strip("/") for s in excluded_subdirs if s}
        if isinstance(precomputed_manifest, dict) and "file_bytes" in precomputed_manifest:
            pre_fb = precomputed_manifest.get("file_bytes")
            pre_fh = precomputed_manifest.get("file_hashes")
            if (isinstance(pre_fb, dict) and not pre_fb) and isinstance(pre_fh, dict) and "SKILL.md" in pre_fh:
                man = build_package_manifest(
                    target,
                    excluded_subdirs=excluded_set,
                    strict=False,
                    include_bytes_snapshot=True,
                )
                raw_pre_files = precomputed_manifest.get("files")
                if raw_pre_files is None:
                    pre_files = set(pre_fh.keys())
                    files_type_bad = False
                elif isinstance(raw_pre_files, (list, tuple, set)):
                    pre_files = set(raw_pre_files)
                    files_type_bad = False
                else:
                    pre_files = set()
                    files_type_bad = True
                raw_reb_files = man.get("files")
                reb_files = set(man["file_hashes"].keys()) if raw_reb_files is None else set(raw_reb_files)
                mismatch = (
                    files_type_bad
                    or pre_files != reb_files
                    or dict(pre_fh) != dict(man.get("file_hashes") or {})
                    or precomputed_manifest.get("manifest_sha256") != man.get("manifest_sha256")
                    or sorted(precomputed_manifest.get("skipped") or ()) != sorted(man.get("skipped") or ())
                    or sorted(precomputed_manifest.get("valid_binary_assets") or ()) != sorted(man.get("valid_binary_assets") or ())
                )
                if mismatch:
                    skipped.append("precomputed_manifest_mismatch")
            else:
                man = precomputed_manifest
        else:
            man = build_package_manifest(
                target,
                excluded_subdirs=excluded_set,
                strict=False,
                include_bytes_snapshot=True,
            )
        skipped.extend(man["skipped"])
        valid_binary_assets = list(man.get("valid_binary_assets") or [])
        delegated_subpackages = sorted(excluded_set)
        hashes = dict(man["file_hashes"])
        files = dict(man["file_bytes"])
        if "SKILL.md" not in files:
            raise ValueError("SKILL.md is missing, unreadable, or exceeds 4MB")
        default_name = (logical_name or "").strip() or target.name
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

    valid_ref_paths = set(files.keys()) | set(valid_binary_assets)
    facts, capability_tags, followup = evaluate_doc_claims(
        doc,
        files,
        category or purpose_profile["primary_functional"],
        valid_paths=valid_ref_paths,
    )
    refs, missing, options, manifests = facts["refs"], facts["missing"], facts["options"], facts["manifests"]
    unresolved = sorted(set(missing) & set(skipped))
    missing = sorted(set(missing) - set(unresolved))

    extended_refs, extended_missing = scan_extended_refs(doc, files, refs, facts["external"], valid_paths=valid_ref_paths)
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
    url_homoglyph_findings = scan_url_homoglyphs(files, doc)
    code_risk_findings.extend(url_homoglyph_findings)
    instruction_risk_findings: list[dict] = []
    risk_abstentions: list[dict] = []
    # Transitive discovery of package-internal references/*.txt across all owned .md/.mdc roots
    # (every owned Markdown doc is independently audited at depth 0; relative hop traversal bounded at depth <= 2;
    # unified cap of 16 distinct normalized references/*.txt files across direct + transitive refs; zero external reads).
    import posixpath

    _md_link_dest_re = re.compile(r"\[[^\]\n]*\]\((?:<([^<>\n]+)>|([^()\s]+))\)")
    _bare_ref_cand_re = re.compile(
        r"(?<![A-Za-z0-9_:/\\.-])((?:\.\.?[/\\])?[A-Za-z0-9_.%-]+(?:[/\\][A-Za-z0-9_.%-]+)*(?:\.(?:txt|md|mdc)|%[0-9A-Fa-f]{2}[A-Za-z0-9_.%-]*))(?![A-Za-z0-9_-])",
        re.I,
    )
    _file_keys = set(files.keys())

    def _iter_decoded_doc_refs(cur_text: str, suffixes: tuple[str, ...]) -> list[str]:
        found: list[str] = []
        seen_raw: set[str] = set()
        for ml in _md_link_dest_re.finditer(cur_text):
            raw_dest = (ml.group(1) or ml.group(2) or "").split("#", 1)[0]
            if not raw_dest:
                continue
            decoded = unquote(raw_dest)
            if decoded not in seen_raw and decoded.lower().endswith(suffixes):
                seen_raw.add(decoded)
                found.append(decoded)
        for mb in _bare_ref_cand_re.finditer(cur_text):
            raw_tok = mb.group(1)
            decoded = unquote(raw_tok)
            if decoded not in seen_raw and decoded.lower().endswith(suffixes):
                seen_raw.add(decoded)
                found.append(decoded)
        return found

    def _resolve_manifest_ref(cur_md_path: str, raw_ref: str) -> tuple[str | None, str | None]:
        if not raw_ref or "\x00" in raw_ref or "://" in raw_ref or ":" in raw_ref:
            return None, None
        norm_raw = raw_ref.replace("\\", "/")
        if norm_raw.startswith("/") or norm_raw.startswith("//"):
            return None, None
        parent_d = posixpath.dirname(cur_md_path)
        cand_rel = posixpath.normpath(posixpath.join(parent_d, norm_raw) if parent_d else norm_raw)
        cand_root = posixpath.normpath(norm_raw.removeprefix("./")) if not norm_raw.startswith("../") else None
        if cand_rel == ".." or cand_rel.startswith("../") or cand_rel.startswith("/"):
            return None, None
        if cand_root is not None and (cand_root == ".." or cand_root.startswith("../") or cand_root.startswith("/")):
            cand_root = None
        # Preserve package-root priority for explicit `references/` targets while keeping parent-relative resolution intact.
        prefer_root = norm_raw.removeprefix("./").lower().startswith("references/")
        if prefer_root:
            resolve_order = (cand_root, cand_rel)
        else:
            resolve_order = (cand_rel, cand_root)
        for r_cand in resolve_order:
            if not r_cand or r_cand not in _file_keys:
                continue
            if r_cand == cand_rel and cur_md_path != "SKILL.md":
                return r_cand, r_cand
            if r_cand == cand_root and (cur_md_path != "SKILL.md" or r_cand.lower().startswith("references/")):
                return r_cand, r_cand
            if r_cand == cand_rel and r_cand.lower().startswith("references/"):
                return r_cand, r_cand
        # Missing package-internal references/*.txt candidate for nonblocking advisory telemetry
        for m_cand in resolve_order:
            if m_cand and m_cand.lower().startswith("references/"):
                return None, m_cand
        if cur_md_path != "SKILL.md" and cur_md_path.lower().startswith("references/"):
            return None, cand_rel
        return None, None

    cited_ref_txt: set[str] = set()
    budget_exceeded_refs: set[str] = set()
    for raw_direct in sorted(set(refs) | set(extended_refs)):
        norm_d = posixpath.normpath(unquote(raw_direct).replace("\\", "/").removeprefix("./"))
        if norm_d.lower().startswith("references/") and norm_d.lower().endswith(".txt") and norm_d in _file_keys:
            if norm_d in cited_ref_txt:
                continue
            if len(cited_ref_txt) < 16:
                cited_ref_txt.add(norm_d)
            else:
                budget_exceeded_refs.add(norm_d)

    direct_missing_refs = set(missing) | set(extended_missing)
    transitive_missing_refs: set[str] = set()
    visited_md: set[str] = set()
    frontier: list[tuple[str, int]] = [("SKILL.md", 0)]
    for k, raw in sorted(files.items()):
        if raw is not None and k.lower().endswith((".md", ".mdc")):
            frontier.append((k, 0))
    while frontier:
        cur_md, depth = frontier.pop(0)
        if cur_md in visited_md or depth > 2:
            continue
        visited_md.add(cur_md)
        if cur_md == "SKILL.md":
            cur_text = doc
        elif cur_md in files and files[cur_md] is not None:
            cur_text = files[cur_md].decode("utf-8-sig", errors="replace")
        else:
            continue
        for raw_txt_ref in _iter_decoded_doc_refs(cur_text, (".txt",)):
            resolved_t, missing_cand = _resolve_manifest_ref(cur_md, raw_txt_ref)
            if resolved_t is not None:
                if resolved_t not in cited_ref_txt:
                    if len(cited_ref_txt) < 16:
                        cited_ref_txt.add(resolved_t)
                    else:
                        budget_exceeded_refs.add(resolved_t)
            elif (
                missing_cand is not None
                and surface_mode == "full_package"
                and missing_cand.lower().startswith("references/")
                and missing_cand not in valid_ref_paths
                and missing_cand not in skipped
                and missing_cand not in direct_missing_refs
            ):
                transitive_missing_refs.add(missing_cand)
        if depth < 2:
            for raw_md_ref in _iter_decoded_doc_refs(cur_text, (".md", ".mdc")):
                resolved_m, _ = _resolve_manifest_ref(cur_md, raw_md_ref)
                if resolved_m is not None and resolved_m not in visited_md:
                    frontier.append((resolved_m, depth + 1))

    md_items = [
        (k, raw.decode("utf-8-sig"))
        for k, raw in sorted(files.items())
        if raw is not None and (k.lower().endswith((".md", ".mdc")) or k in cited_ref_txt)
    ]
    if not any(k == "SKILL.md" for k, _ in md_items):
        md_items.insert(0, ("SKILL.md", doc))
    seen_code_lines = {(f.get("path"), f.get("line"), f.get("rule")) for f in code_risk_findings}
    from .static_scanner import _scan_shell_lines
    for txt_key in sorted(cited_ref_txt):
        txt_body = files[txt_key].decode("utf-8-sig", errors="replace")
        for hit in _scan_shell_lines(txt_key, txt_body, base_line=1):
            ckey = (hit.get("path"), hit.get("line"), hit.get("rule"))
            if ckey not in seen_code_lines:
                seen_code_lines.add(ckey)
                code_risk_findings.append(hit)
    seen_inst: set[tuple[str, int, str]] = set()
    for md_key, md_text in md_items:
        hi_hits, ab_hits = scan_instruction_risks_with_abstention(md_text, source_path=md_key)
        for h in hi_hits:
            hk = (str(h.get("path")), int(h.get("line", 0)), str(h.get("rule")))
            if hk not in seen_inst:
                instruction_risk_findings.append(h)
                seen_inst.add(hk)
        for a in ab_hits:
            ak = (str(a.get("path")), int(a.get("line", 0)), str(a.get("rule")))
            if ak not in seen_inst:
                risk_abstentions.append(a)
                seen_inst.add(ak)
    hygiene_findings, context_profile = scan_hygiene_and_context(doc, fields, files)
    blocking_spec_findings, spec_warnings = scan_spec_and_robustness(
        doc, fields, files, context_profile, surface_mode=surface_mode
    )
    has_verified_official_only = (
        any(f.get("rule") == "documented_api_client_network_access" for f in code_risk_findings)
        and not any(f.get("severity") != "info" for f in code_risk_findings)
        and not blocking_unicode
        and not instruction_risk_findings
        and not blocking_spec_findings
    )
    _imp_risk_re = re.compile(
        r"\b(?:os\.environ|os\.getenv|requests\.|httpx\.|urllib\.request|curl\s+|wget\s+|subprocess\."
        r"|eval\s*\(|exec\s*\(|compile\s*\("
        r"|base64\.b64decode|urlsafe_b64decode|codecs\.decode|zlib\.decompress"
        r"|(?:open|read_text|read_bytes|expanduser)\s*\([^)\n]*(?:/etc/(?:passwd|shadow)|\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.kube/config|\.netrc)"
        r"|(?:cat|head|tail)\s+[^\n]*(?:/etc/(?:passwd|shadow)|~/\.ssh|/\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.kube/config|\.netrc))",
        re.I,
    )
    has_risky_for_impersonation = bool(
        blocking_unicode
        or instruction_risk_findings
        or blocking_spec_findings
        or any(f.get("severity") != "info" for f in code_risk_findings)
        or (
            not has_verified_official_only
            and (
                bool(_imp_risk_re.search(doc))
                or any(
                    k.lower().endswith((".py", ".sh", ".bash", ".ps1", ".js", ".ts", ".mjs"))
                    and bool(_imp_risk_re.search(raw.decode("utf-8-sig", errors="ignore")))
                    for k, raw in files.items()
                    if raw is not None
                )
            )
        )
    )
    eff_source_url = source_url
    fm_source_url = str(fields.get("source_url") or fields.get("repository") or "").strip() or None
    pkg_label = package_path or default_name
    # H02: ONLY transport-verified `verified_source_owner` may exempt official brands (never frontmatter or API calls)
    impersonation_findings = scan_skill_impersonation(
        name_val,
        pkg_label,
        source_url=eff_source_url,
        frontmatter_source_url=fm_source_url,
        verified_source_owner=verified_source_owner,
        logical_name=logical_name,
        dir_name=default_name,
        has_risky_behavior=has_risky_for_impersonation,
    )
    license_info = resolve_spdx_license(fields, files)

    facts_ext = {**facts, "extended_refs": extended_refs, "extended_options": extended_options}
    evidence_capabilities = derive_evidence_capabilities(facts_ext, files, context_profile, license_info)

    unread_paths = sorted(set(skipped))
    manifest_complete = not bool(unread_paths)
    manifest_sha = None if (unread_paths or surface_mode == "standalone_document") else compute_manifest_sha256(hashes)
    identity = {
        "surface_mode": surface_mode,
        "document_sha256": hashes["SKILL.md"],
        "file_manifest_sha256": manifest_sha,
        "manifest_complete": manifest_complete,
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
    if transitive_missing_refs:
        advisory_signals.append("transitive_reference_missing")
    if budget_exceeded_refs:
        advisory_signals.append("transitive_reference_budget_exceeded")
    blocking_code_risks = [f for f in code_risk_findings if f.get("blocking", True)]
    blocking_impersonation = [f for f in impersonation_findings if f.get("blocking", True)]
    for adv_rule in (
        "documented_api_client_network_access",
        "undocumented_official_api_endpoint",
        "unverified_third_party_api_endpoint",
        "dynamic_env_official_endpoint",
        "dynamic_env_unverified_endpoint",
        "supply_chain_unpinned_npx",
        "url_hostname_non_ascii_idn",
        "url_hostname_malformed_punycode",
        "python_dynamic_compile_exec",
        "python_os_shell_recon",
        "ast_analysis_budget_truncated",
        "ast_budget_non_risk_truncated",
        "host_secret_path_referenced",
    ):
        if any(f.get("rule") == adv_rule for f in code_risk_findings):
            advisory_signals.append(adv_rule)
    for imp_f in impersonation_findings:
        if imp_f["rule"] not in advisory_signals:
            advisory_signals.append(imp_f["rule"])

    reasons = []
    for signal, present in (
        ("literal_reference_missing", missing),
        ("extended_reference_missing", extended_missing),
        ("incomplete_scan", bool(skipped) or bool(budget_exceeded_refs)),
        ("transitive_reference_budget_exceeded", budget_exceeded_refs),
        ("unicode_indicator", blocking_unicode),
        ("code_risk_detected", blocking_code_risks),
        ("impersonation_with_risky_behavior", blocking_impersonation),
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
        pipeline_version=PIPELINE_VERSION,
        name=name_val,
        logical_name=(logical_name or "").strip() or default_name,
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
        transitive_missing_refs=sorted(transitive_missing_refs),
        transitive_budget_exceeded_refs=sorted(budget_exceeded_refs),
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
        impersonation_findings=impersonation_findings,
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
    result["context_profile"].update(document_evidence(result, doc))
    quality_grade = grade_intrinsic_quality(result, empirical_eval=empirical_eval)
    if empirical_eval and quality_grade["evaluation_basis"] == "static_intrinsic_only":
        result["decisions"]["adoption"] = "insufficient_evidence"
    result["quality_grade"] = quality_grade
    result["quality_tier"] = quality_grade["tier"]
    result["eval_skeleton"] = build_sandbox_eval_skeleton(package_path or default_name, result)
    return result


def _quick_fingerprint_package(folder: Path, excluded_subdirs: tuple[str, ...]) -> tuple[str | None, str | None]:
    man = build_package_manifest(folder, excluded_subdirs=excluded_subdirs, strict=False)
    doc_sha = man["file_hashes"].get("SKILL.md")
    if not doc_sha:
        return None, None
    return doc_sha, man["manifest_sha256"]


class ContentAddressedCache:
    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        try:
            self.conn.execute(
                "CREATE TABLE IF NOT EXISTS assessment_cache (cache_key TEXT PRIMARY KEY, payload_json TEXT NOT NULL)"
            )
            self.conn.commit()
        except BaseException:
            self.conn.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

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

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def ingest_catalog(
        self,
        target: Path | str,
        *,
        empirical_by_name: dict[str, dict] | None = None,
        root_id: str | None = None,
        provenance_by_rel: dict[str, dict] | None = None,
    ) -> dict:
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
            prov_entry = None
            prov_owner = None
            prov_logical = None
            prov_url = None
            pre_man = None
            try:
                if surface == "standalone_document":
                    doc_sha = hashlib.sha256(item_path.read_bytes()).hexdigest() if self.cache is not None else None
                    man_sha = None
                    eff_logical = item_path.stem
                else:
                    if self.cache is not None or provenance_by_rel:
                        pre_man = build_package_manifest(
                            item_path,
                            excluded_subdirs=excluded,
                            strict=False,
                            include_bytes_snapshot=True,
                        )
                        doc_sha = pre_man["file_hashes"].get("SKILL.md")
                        man_sha = pre_man["manifest_sha256"]
                    else:
                        doc_sha, man_sha = (None, None)
                    eff_logical = (
                        extract_logical_skill_name(item_path.name, managed_slug=True)
                        if root_id == "quarantine"
                        else item_path.name
                    )
                if provenance_by_rel and rel_path in provenance_by_rel and is_valid_sha256_hex(man_sha):
                    cand_prov = provenance_by_rel[rel_path]
                    if cand_prov.get("verified_manifest_sha256") == man_sha:
                        prov_entry = cand_prov
                        prov_owner = cand_prov.get("source_owner")
                        prov_logical = cand_prov.get("logical_name")
                        prov_url = cand_prov.get("source_url")
                        if prov_logical:
                            eff_logical = str(prov_logical)
                if self.cache is not None and surface != "standalone_document" and is_valid_sha256_hex(doc_sha) and is_valid_sha256_hex(man_sha):
                    canon_root = root_id if root_id else os.path.normcase(os.path.abspath(str(root)))
                    key_obj = {
                        "cache_schema": _CACHE_SCHEMA_VERSION,
                        "quality_profile_revision": _QUALITY_PROFILE_REVISION,
                        "pipeline_version": PIPELINE_VERSION,
                        "rules_digest": _vendor_rules_digest(),
                        "root_id": canon_root,
                        "rel_path": rel_path,
                        "physical_dir_name": item_path.name,
                        "effective_logical_name": eff_logical,
                        "verified_source_owner": (prov_owner or "").casefold(),
                        "verified_source_url": prov_url or "",
                        "surface_mode": surface,
                        "document_sha256": doc_sha,
                        "manifest_sha256": man_sha,
                        "excluded_subdirs": sorted(excluded),
                        "parent_package": parent_pkg or "",
                        "enable_semantic_views": bool(self.enable_semantic_views),
                    }
                    cache_key = hashlib.sha256(
                        json.dumps(key_obj, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("utf-8")
                    ).hexdigest()
                    cached = self.cache.get(cache_key)
                    if cached is not None:
                        c_ident = cached.get("identity") or {}
                        if (
                            cached.get("logical_name") == eff_logical
                            and c_ident.get("file_manifest_sha256") == man_sha
                            and c_ident.get("document_sha256") == doc_sha
                        ):
                            report = copy.deepcopy(cached)
            except (OSError, ValueError, RecursionError) as exc:
                errors.append({"path": rel_path, "error": str(exc)})
                continue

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
                        source_url=prov_url,
                        verified_source_owner=prov_owner,
                        logical_name=prov_logical or (eff_logical if root_id == "quarantine" else None),
                        enable_semantic_views=self.enable_semantic_views,
                        precomputed_manifest=pre_man,
                    )
                except (OSError, ValueError, RecursionError) as exc:
                    errors.append({"path": rel_path, "error": str(exc)})
                    continue
                rep_ident = report.get("identity") or {}
                if (
                    self.cache is not None
                    and cache_key is not None
                    and is_valid_sha256_hex(rep_ident.get("file_manifest_sha256"))
                    and rep_ident.get("file_manifest_sha256") == man_sha
                    and report.get("logical_name") == eff_logical
                ):
                    self.cache.put(cache_key, report)
                    report = copy.deepcopy(report)

            packages.append({
                "path": rel_path,
                "root_id": root_id,
                "logical_name": prov_logical or (eff_logical if root_id == "quarantine" else (report.get("logical_name") or item_path.name)),
                "repo_slug": (prov_entry or {}).get("source_repo") or "",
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
                if root_id:
                    cand_emp = empirical_by_name.get(f"{root_id}/{item['path']}")
                else:
                    cand_emp = empirical_by_name.get(item["path"])
                if cand_emp:
                    exp_man = cand_emp.get("verified_manifest_sha256")
                    cur_man = (report.get("identity") or {}).get("file_manifest_sha256")
                    # MED-04: fail-closed — ledger entries without valid 64-hex manifest SHA-256 never apply
                    if is_valid_sha256_hex(exp_man) and cur_man and exp_man == cur_man:
                        emp = cand_emp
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
        eligible_tiers: frozenset[str] | None = None,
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
            eligible_tiers=eligible_tiers,
        )
        result["query_ms"] = round((perf_counter() - t0) * 1000, 2)
        return result
