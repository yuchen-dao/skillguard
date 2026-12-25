"""Versioned, closed-vocabulary diagnostics. These describe decisions; they never authorize them."""

from .quality_grader import is_document_only_assessment


DOCUMENTATION_FORMS = frozenset({"knowledge_reference", "example_reference", "bundled_implementation", "not_determined"})
QUALITY_STATES = frozenset({"higher_substance", "grounded", "fragile", "low_substance", "not_determined"})
CANDIDATE_STATES = frozenset({"assessed", "review_pending", "below_minimum_tier", "withheld_by_policy"})
TASK_STATES = frozenset({"not_recorded", "reported_pass", "reported_fail"})
DIAGNOSTIC_CODES = frozenset({"invalid_root_reference", "reference_unavailable", "integrity_unconfirmed",
                              "fetch_coverage_unconfirmed", "section_integrity_unconfirmed"})
LEAF_ENUMS = {
    "sub_tier": frozenset({"A_verified", "B_grounded", "B_knowledge", "C_fluff", "C_fragile", "D_blocked"}),
    "recall_source": frozenset({"hint_only"}),
    "quality_status": QUALITY_STATES,
    "documentation_form": DOCUMENTATION_FORMS,
    "candidate_state": CANDIDATE_STATES,
    "task_outcome_evidence": TASK_STATES,
    "execution_evidence": frozenset({"not_observed"}),
    "diagnostic_code": DIAGNOSTIC_CODES,
    "utility_evidence": frozenset({"operational_signals", "not_established"}),
    "publisher_attestation": frozenset({"not_asserted"}),
}
DECISION_ENUMS = {
    "resolution": frozenset({"selected", "candidate_only", "abstained"}),
    "substance": QUALITY_STATES,
    "content": frozenset({"audited_brief", "not_returned"}),
    "source": frozenset({"registered_local", "online_reviewed", "snapshot_metadata", "none_selected"}),
    "availability": frozenset({"local_only", "online_search", "rate_limited", "budget_exhausted",
                               "fetch_incomplete", "review_incomplete"}),
    "review": frozenset({"eligible_brief", "review_pending", "withheld_by_policy", "below_minimum_tier",
                         "no_eligible_match"}),
    "publisher_attestation": frozenset({"not_asserted"}),
    "task_outcome": frozenset({"not_measured"}),
    "execution": frozenset({"not_performed"}),
}


def candidate_quality(report: dict) -> str:
    """Quality is evidence about substance, not permissions, safety or functional success."""
    if report.get("review_reasons") or report.get("quality_tier") == "D":
        return "not_determined"
    tag = (report.get("quality_grade") or {}).get("sub_tier")
    return {"C_fluff": "low_substance", "C_fragile": "fragile", "B_grounded": "grounded", "B_knowledge": "grounded",
            "A_verified": "higher_substance"}.get(tag, "not_determined")


def documentation_form(report: dict) -> str:
    """Describe an assessed package's form; never infer authorization or execution."""
    if (report.get("quality_tier") not in {"A", "B"}
            or candidate_quality(report) not in {"grounded", "higher_substance"}
            or (report.get("identity") or {}).get("manifest_complete") is not True):
        return "not_determined"
    if is_document_only_assessment(report):
        count = (report.get("context_profile") or {}).get("code_block_count")
        if type(count) is not int or count < 0:
            return "not_determined"
        return "example_reference" if count else "knowledge_reference"
    evidence = set(report.get("evidence_capabilities") or [])
    if evidence.intersection({"bundled_python_scripts", "bundled_shell_scripts"}):
        return "bundled_implementation"
    return "not_determined"


def quality_details(report: dict) -> dict:
    tag = (report.get("quality_grade") or {}).get("sub_tier")
    if not isinstance(tag, str) or tag not in LEAF_ENUMS["sub_tier"]:
        return {}
    return {"sub_tier": tag, "execution_grounded": bool(
        tag in {"A_verified", "B_grounded"} and not report.get("review_reasons")
        and not is_document_only_assessment(report)
        and "verified_executable_scripts" in (report["quality_grade"].get("promotion_signals") or [])
    )}


def inspection_facts(report: dict) -> dict:
    reasons = report.get("review_reasons") or []
    signals = (report.get("quality_grade") or {}).get("promotion_signals") or []
    concrete = {"verified_executable_scripts", "ast_verified_cli_options", "bundled_tests_or_evals",
                "structured_config_or_schema", "concrete_executable_code_examples"}
    return {
        **quality_details(report),
        "quality_status": candidate_quality(report),
        "documentation_form": documentation_form(report),
        "utility_evidence": "operational_signals" if concrete.intersection(signals) else "not_established",
        "candidate_state": review_state(reasons) if reasons or report.get("quality_tier") == "D" else "assessed",
        "execution_evidence": "not_observed", "publisher_attestation": "not_asserted",
    }


def review_state(reasons) -> str:
    """A missing description or unfinished audit alone does not establish harmful content."""
    return ("review_pending" if reasons and all(reason in ("missing_description", "incomplete_scan",
            "incomplete_fetch", "incomplete_inventory", "transitive_reference_budget_exceeded")
            for reason in reasons) else "withheld_by_policy")


def resolution_decision(result: dict) -> dict:
    """Augment the four legacy resolver exits with a typed summary; do not change any gate."""
    selected = result.get("selected") or {}
    meta = result.get("offline_snapshot_hit") is True
    skipped = result.get("skipped_incomplete_fetch") or []
    withheld = result.get("quarantined_blocked") or []
    low = result.get("skipped_low_tier_fluff") or []
    local = result.get("local_rejected_reasons") or {}
    remote = result.get("online_searched") is True
    quality = selected.get("quality_status", "not_determined")
    availability = "online_search" if remote else "local_only"
    if result.get("rate_limited") or result.get("degraded_reason") == "github_rate_limited":
        availability = "rate_limited"
    elif result.get("budget_exhausted") or result.get("degraded_reason") == "online_budget_exhausted":
        availability = "budget_exhausted"
    elif skipped or result.get("degraded_reason") == "online_fetch_incomplete" or result.get("errors"):
        availability = "fetch_incomplete"
    elif local.get("manifest_mismatch") or local.get("brief_not_allowed"):
        availability = "review_incomplete"
    if selected:
        resolution, review = "selected", "eligible_brief"
    elif meta or skipped or any(row.get("candidate_state") == "review_pending" for row in withheld):
        resolution, review = "candidate_only", "review_pending"
    elif withheld:
        resolution, review = "abstained", "withheld_by_policy"
    elif low:
        resolution, review = "abstained", "below_minimum_tier"
    elif availability in {"rate_limited", "budget_exhausted", "fetch_incomplete", "review_incomplete"}:
        resolution, review = "abstained", "review_pending"
    else:
        resolution, review = "abstained", "no_eligible_match"
    decision = {
        "resolution": resolution, "review": review, "availability": availability,
        "substance": quality if quality in QUALITY_STATES else "not_determined",
        "source": ("online_reviewed" if remote else "registered_local") if selected
                  else ("snapshot_metadata" if meta else "none_selected"),
        "content": "audited_brief" if selected else "not_returned",
        "task_outcome": "not_measured", "execution": "not_performed", "publisher_attestation": "not_asserted",
    }
    return {**result, "decision_contract_version": 1, "decision": decision}
