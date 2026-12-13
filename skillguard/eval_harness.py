"""Tier-3 sandbox evaluation harness skeleton generator for shortlisted skills."""

from __future__ import annotations


def build_sandbox_eval_skeleton(package_name: str, assessment: dict) -> dict:
    """Generate a reproducible paired baseline-vs-skill evaluation manifest skeleton.

    Static analysis cannot certify runtime task gain or domain-math correctness; this skeleton
    binds exact document/manifest hashes and discovered entrypoints for isolated Tier-3 testing.
    """
    identity = assessment["identity"]
    entrypoints = sorted(
        path for path in assessment.get("file_hashes", {}) if path.lower().endswith((".py", ".sh", ".bash"))
    )
    required_env = sorted(
        {w["env_var"] for w in assessment.get("spec_warnings", []) if w.get("rule") == "undocumented_required_env_var" and w.get("env_var")}
    )
    return {
        "schema": "tier3-sandbox-eval-skeleton-v1",
        "package": package_name,
        "document_sha256": identity.get("document_sha256"),
        "file_manifest_sha256": identity.get("file_manifest_sha256"),
        "intrinsic_quality_tier": assessment.get("quality_tier"),
        "hierarchy_path": (assessment.get("purpose_profile") or {}).get("hierarchy_path"),
        "static_gate_status": assessment.get("decisions", {}).get("static_review"),
        "discovered_entrypoints": entrypoints,
        "required_env_vars": required_env,
        "arms": ["baseline_no_skill", "candidate_with_skill"],
        "required_assertions": [
            "deterministic_output_oracle_pass",
            "no_unexpected_filesystem_mutation",
            "no_unexpected_network_egress",
            "bounded_token_and_wallclock_budget",
        ],
        "status": "not_executed_offline",
    }
