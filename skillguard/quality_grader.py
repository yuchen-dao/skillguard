"""Task-independent intrinsic A/B/C/D anti-fluff quality grading with empirical override."""

from __future__ import annotations

from pathlib import PurePosixPath

from .knowledge_evidence import knowledge_rejection
from .technical_reference import explains_reference, reference_parts

TIER_META: dict[str, tuple[str, float, tuple[int, int]]] = {
    "A": ("verified_high_substance", 1.012, (85, 100)),
    "B": ("grounded_usable", 1.000, (65, 84)),
    "C": ("low_substance_or_fragile", 0.880, (40, 64)),
    "D": ("defective_or_high_risk", 0.0, (0, 39)),
}

_HARD_ARTIFACT_CAPS = frozenset({
    "bundled_python_scripts",
    "bundled_shell_scripts",
    "bundled_tests_or_evals",
    "structured_config_or_schema",
    "progressive_disclosure_layout",
    "documented_python_options",
    "declares_dependency_manifest",
    "local_references",
    "extended_local_references",
})

_RIGOR_PILLAR_CAPS = frozenset({
    "documented_python_options",
    "bundled_tests_or_evals",
    "structured_config_or_schema",
    "progressive_disclosure_layout",
    "declares_dependency_manifest",
})


def _clamp(value: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, value))


def is_document_only_assessment(report: dict) -> bool:
    """Recognize an audited document-only surface without inferring execution."""
    identity = report.get("identity") or {}
    if identity.get("surface_mode") == "standalone_document":
        return True
    hashes = report.get("file_hashes") or {}
    return (
        identity.get("manifest_complete") is True
        and isinstance(hashes, dict)
        and "SKILL.md" in hashes
        and all(isinstance(name, str) and PurePosixPath(name).suffix.lower() in {".md", ".mdc", ".txt", ".rst"}
                for name in hashes)
    )


def has_technical_reference_evidence(document: str) -> bool:
    _, prose, examples = reference_parts(document)
    return explains_reference(prose, examples)


def _operational(ctx, caps):
    if ctx.get("code_block_count") and ctx.get("usable_fence") is False:
        return "documents_csv_example" in caps
    actions = int(ctx.get("concrete_action_count") or 0)
    dense = (actions >= 12 and not ctx.get("hype_buzzword_count")
             and len(ctx.get("headings") or []) >= 4)
    return (
        (ctx.get("code_block_count", 0) and actions >= 2)
        or (actions >= 4 and bool((ctx.get("documented_sections") or {}).get("verification_or_examples")))
        or dense or "documents_csv_example" in caps
    )


def document_evidence(report: dict, document: str) -> dict:
    """Cache only derived evidence for the later catalog/ledger regrade."""
    caps = set(report.get("evidence_capabilities") or report.get("capability_tags") or [])
    if caps & _HARD_ARTIFACT_CAPS:
        return {}
    ctx = report["context_profile"]
    body, prose, examples = reference_parts(document)
    evidence = {"usable_fence": bool(examples)}
    if explains_reference(prose, examples):
        evidence["technical_reference_evidence"] = True
    elif not _operational({**ctx, **evidence}, caps):
        reason = knowledge_rejection(prose, full_body=body)
        if reason is None:
            evidence["substantive_knowledge_evidence"] = True
        elif reason == "guardrail_veto":
            evidence["knowledge_veto"] = True
    return evidence


def grade_intrinsic_quality(report: dict, empirical_eval: dict | None = None) -> dict:
    """Assign a task-independent intrinsic A/B/C/D quality grade grounded in verifiable evidence.

    Never reads query/task-matching fields (requested_category, discovery/relevance, route).
    Downgrades flowery pure-prose fluff, bloated monoliths, and spec-warning fragility to C,
    isolates blocking safety/integrity defects to D, and promotes cross-verified substance to A/B.
    Supports seamless override when paired sandbox execution evidence (empirical_eval) is provided.
    """
    identity = report.get("identity") or {}
    surface_mode = identity.get("surface_mode", "full_package")
    review_reasons = list(report.get("review_reasons") or [])
    spec_warnings = list(report.get("spec_warnings") or [])
    risk_abstentions = list(report.get("risk_abstentions") or [])
    impersonation_findings = list(report.get("impersonation_findings") or [])
    caps = set(report.get("evidence_capabilities") or report.get("capability_tags") or [])
    ctx = report.get("context_profile") or {}

    est_tokens = int(ctx.get("estimated_prompt_tokens") or 0)
    prog_ratio = float(ctx.get("progressive_disclosure_ratio") or 0.0)
    sections = ctx.get("documented_sections") or {}
    code_block_count = int(ctx.get("code_block_count") or 0)
    concrete_action_count = int(ctx.get("concrete_action_count") or 0)
    hype_buzzword_count = int(ctx.get("hype_buzzword_count") or 0)

    options = list(report.get("options") or []) + list(report.get("extended_options") or [])
    verified_cli_options = sum(1 for o in options if len(o) >= 3 and o[2] == "literal_declaration_found")

    has_scripts = bool(caps & {"bundled_python_scripts", "bundled_shell_scripts"})
    has_rigor_pillar = bool(caps & _RIGOR_PILLAR_CAPS)
    hard_artifacts = caps & _HARD_ARTIFACT_CAPS
    dense_cli_manual = (
        concrete_action_count >= 12
        and hype_buzzword_count == 0
        and len(ctx.get("headings") or []) >= 4
    )
    has_operational_examples = _operational(ctx, caps)
    clean = not (review_reasons or spec_warnings or risk_abstentions or impersonation_findings
                 or report.get("instruction_risk_findings") or report.get("code_risk_findings")
                 or report.get("blocking_spec_findings") or identity.get("manifest_complete") is False)
    technical = clean and not hard_artifacts and ctx.get("technical_reference_evidence") is True
    knowledge = (clean and not hard_artifacts and not has_operational_examples and not technical
                 and ctx.get("substantive_knowledge_evidence") is True)

    if knowledge:
        hype_buzzword_count = int(ctx.get("affirmative_hype_count", hype_buzzword_count))

    promotion_signals: list[str] = []
    demotion_reasons: list[str] = []

    if has_scripts:
        promotion_signals.append("verified_executable_scripts")
    if verified_cli_options > 0:
        promotion_signals.append("ast_verified_cli_options")
    if "bundled_tests_or_evals" in caps:
        promotion_signals.append("bundled_tests_or_evals")
    if "structured_config_or_schema" in caps:
        promotion_signals.append("structured_config_or_schema")
    if "progressive_disclosure_layout" in caps:
        promotion_signals.append("verified_progressive_disclosure")
    if "declares_dependency_manifest" in caps:
        promotion_signals.append("declares_dependency_manifest")
    if has_operational_examples:
        promotion_signals.append("concrete_executable_code_examples")
    if sections.get("verification_or_examples"):
        promotion_signals.append("explicit_verification_section")
    if 80 <= est_tokens <= 2200:
        promotion_signals.append("compact_token_footprint")

    # For a documentation-only assessment, a reported successful task is not
    # evidence of executable verification. This also applies to older ledger
    # entries when the same audited manifest is loaded on a later scan.
    if (
        is_document_only_assessment(report)
        and (empirical_eval or {}).get("verdict") == "PASS"
        and (empirical_eval or {}).get("task_gain_delta") is not None
        and (empirical_eval or {}).get("task_gain_delta") > 0
    ):
        empirical_eval = None

    emp_verdict = (empirical_eval or {}).get("verdict")
    emp_delta = (empirical_eval or {}).get("task_gain_delta")
    emp_positive = bool(empirical_eval and emp_verdict == "PASS" and (emp_delta is not None and emp_delta > 0))
    if emp_positive:
        promotion_signals.append("positive_empirical_task_gain")

    # Rule 1: Red-light blocking defects or severe empirical regression -> D
    severe_emp_fail = bool(empirical_eval and emp_verdict == "FAIL" and emp_delta is not None and emp_delta < -2.0)
    non_blocking_budget_reasons = [r for r in review_reasons if r.startswith("ast_budget_truncated:")]
    blocking_review_reasons = [r for r in review_reasons if not r.startswith("ast_budget_truncated:")]
    if blocking_review_reasons or severe_emp_fail:
        tier = "D"
        if blocking_review_reasons:
            demotion_reasons.append("blocking_static_or_security_defect")
            for r in blocking_review_reasons[:4]:
                if r not in demotion_reasons:
                    demotion_reasons.append(r)
        if severe_emp_fail:
            demotion_reasons.append("severe_empirical_regression")
    else:
        for r in non_blocking_budget_reasons:
            if r not in demotion_reasons:
                demotion_reasons.append(r)
        # Rule 2: Empirical FAIL or non-positive task gain -> downgrade to C
        emp_no_gain = bool(
            empirical_eval
            and (emp_verdict == "FAIL" or (emp_delta is not None and emp_delta <= 0.0))
        )
        if emp_no_gain:
            demotion_reasons.append("empirical_no_positive_task_gain")

        # Rule 3: Yellow-light fragility & anti-fluff checks -> C
        code_risk_findings = list(report.get("code_risk_findings") or [])
        has_malformed_punycode = any(
            f.get("rule") == "url_hostname_malformed_punycode" and not f.get("blocking", False)
            for f in code_risk_findings
        )
        has_dynamic_compile = any(
            f.get("rule") == "python_dynamic_compile_exec" and not f.get("blocking", False)
            for f in code_risk_findings
        )
        has_shell_recon = any(
            f.get("rule") == "python_os_shell_recon" and not f.get("blocking", False)
            for f in code_risk_findings
        )
        has_ast_budget_truncated = any(
            f.get("rule") == "ast_analysis_budget_truncated" and not f.get("blocking", False)
            for f in code_risk_findings
        )
        if spec_warnings:
            demotion_reasons.append("spec_warnings_fragility")
        if has_malformed_punycode:
            demotion_reasons.append("url_hostname_malformed_punycode")
        if has_dynamic_compile:
            demotion_reasons.append("python_dynamic_compile_exec")
        if has_shell_recon:
            demotion_reasons.append("python_os_shell_recon")
        if has_ast_budget_truncated:
            demotion_reasons.append("ast_analysis_budget_truncated")
        if risk_abstentions:
            demotion_reasons.append("ambiguous_authority_boundary")
        if any(not f.get("blocking", False) for f in impersonation_findings):
            demotion_reasons.append("suspected_brand_impersonation")
        if not hard_artifacts and not has_operational_examples and not (technical or knowledge):
            demotion_reasons.append("ungrounded_pure_prose_no_code_or_artifacts")
        if not hard_artifacts and est_tokens < 45:
            demotion_reasons.append("minimal_stub_without_workflow_or_artifacts")
        if not hard_artifacts and est_tokens > 2600 and prog_ratio == 0.0 and not dense_cli_manual:
            demotion_reasons.append("context_bloat_without_progressive_disclosure")
        if not hard_artifacts and hype_buzzword_count >= 3 and not sections.get("verification_or_examples"):
            demotion_reasons.append("buzzword_heavy_without_verification")

        if demotion_reasons:
            tier = "C"
        else:
            # Rule 4: A (verified high substance) vs B (grounded usable)
            path_a1 = (
                has_scripts
                and ("bundled_tests_or_evals" in caps or verified_cli_options > 0)
                and est_tokens <= 6000
            )
            path_a2 = (
                "progressive_disclosure_layout" in caps
                and (
                    "bundled_tests_or_evals" in caps
                    or (
                        code_block_count >= 1
                        and concrete_action_count >= 2
                        and (bool(sections.get("verification_or_examples")) or bool(sections.get("limitations")))
                    )
                )
                and est_tokens <= 6000
            )
            if knowledge or technical:
                tier = "B"
                promotion_signals.append("substantive_knowledge_evidence" if knowledge
                                         else "technical_reference_evidence")
            elif surface_mode == "standalone_document" and not emp_positive:
                tier = "B"
                if path_a1 or path_a2:
                    demotion_reasons.append("standalone_document_unbundled_cap")
            elif path_a1 or path_a2 or emp_positive:
                tier = "A"
            else:
                tier = "B"

    # Compute transparent diagnostic sub-scores and clamp to tier band
    exec_score = (
        (28 if has_scripts else 0)
        + (12 if verified_cli_options > 0 else 0)
        + (10 if has_operational_examples else 0)
    )
    contract_score = (
        (16 if "bundled_tests_or_evals" in caps else 0)
        + (12 if "structured_config_or_schema" in caps else 0)
        + (12 if "progressive_disclosure_layout" in caps else 0)
        + (6 if "declares_dependency_manifest" in caps else 0)
        + (6 if sections.get("verification_or_examples") else 0)
        + (4 if sections.get("limitations") else 0)
    )
    if 80 <= est_tokens <= 2200:
        ctx_score = 10
    elif 45 <= est_tokens <= 3500:
        ctx_score = 6
    else:
        ctx_score = 2

    penalty = (
        18 * len(review_reasons)
        + 8 * len(spec_warnings)
        + 8 * len(risk_abstentions)
        + (10 if (not hard_artifacts and hype_buzzword_count >= 3) else 0)
        + (10 if (not hard_artifacts and est_tokens > 2600 and prog_ratio == 0.0) else 0)
    )
    raw_score = 45 + exec_score + contract_score + ctx_score - penalty
    tier_label, retrieval_weight, (lo, hi) = TIER_META[tier]
    substance_score = _clamp(raw_score, lo, hi)
    if tier == "D":
        sub_tier = "D_blocked"
    elif tier == "C":
        sub_tier = (
            "C_fragile"
            if (
                spec_warnings
                or risk_abstentions
                or impersonation_findings
                or "url_hostname_malformed_punycode" in demotion_reasons
                or "python_dynamic_compile_exec" in demotion_reasons
                or "python_os_shell_recon" in demotion_reasons
                or "ast_analysis_budget_truncated" in demotion_reasons
                or "empirical_no_positive_task_gain" in demotion_reasons
            )
            else "C_fluff"
        )
    elif tier == "A":
        sub_tier = "A_verified"
    elif knowledge:
        sub_tier = "B_knowledge"
        retrieval_weight = 0.95
        substance_score = min(79, substance_score)
    else:
        sub_tier = "B_grounded"

    return {
        "tier": tier,
        "sub_tier": sub_tier,
        "tier_label": tier_label,
        "substance_score": substance_score,
        "retrieval_weight": retrieval_weight,
        "evaluation_basis": "static_plus_empirical" if empirical_eval else "static_intrinsic_only",
        "promotion_signals": promotion_signals,
        "demotion_reasons": demotion_reasons,
    }
