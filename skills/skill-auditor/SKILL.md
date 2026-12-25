---
name: skill-auditor
description: Audit local skill directories, standalone SKILL.md files, or remote GitHub skill repositories with SkillGuard anti-fluff A/B/C/D grading, multi-language CWE/Unicode security checks, and L1/L2 discipline tagging, then import clean skills into the local curated library.
license: Apache-2.0
---

# SkillGuard Auditor & Local Library Curator

Use this workflow when auditing third-party Agent Skills, cleaning up a local skill repository, running Tier-3 sandbox verification, or importing high-substance (`A`/`B`) skills from GitHub into `~/.skillguard/library/`.

## Prerequisites

- Requires Python 3.10+ and `PyYAML` (already active in the `skillguard_engine` MCP server).
- Optional: Docker Desktop (`docker`) enables `--network=none --read-only` container isolation during Tier-3 sandbox probes. Without Docker, `verify_skill_sandbox` fails closed (`STATIC_ONLY_NO_DOCKER`, `executed=false`); unsandboxed host subprocess execution only runs on trusted skills when explicitly requested via CLI `--allow-host-subprocess` (never via MCP).

## MCP & CLI Usage Examples

1. **Audit a single local skill or remote GitHub repository**:

```json
{
  "tool": "inspect_skill",
  "arguments": {
    "path_or_url": "expo/skills",
    "enable_semantic_views": true
  }
}
```

```bash
python -m skillguard.cli inspect ./skills/skill-discovery
python -m skillguard.cli verify-sandbox ./skills/skill-discovery --mode auto --json
# Only for trusted skills when Docker is unavailable (runs unsandboxed on host):
# python -m skillguard.cli verify-sandbox ./skills/skill-discovery --mode subprocess --allow-host-subprocess --json
```

2. **Batch-vet and import only clean `A`/`B`-tier skills into the curated library**:

```bash
python -m skillguard.cli import https://github.com/anthropics/skills --min-tier B --json
python -m skillguard.cli status
```

## Verification

- Verify `inspect_skill` outputs `quality_tier` (`A` / `B` / `C` / `D`), `sub_tier` (`A_verified`, `B_grounded`, `B_knowledge`, `C_fluff`, `C_fragile`, `D_blocked`), `purpose_profile.hierarchy_path`, and empty `review_reasons` before approving adoption.
- Online-origin packages require bound immutable provenance (`inventory_complete`, `enumeration_complete`, `commit_bound`, and 40-hex `commit_sha`) consistently across selection, import, promotion, and `read_skill_section`.
- Run `verify_skill_sandbox` on shortlisted Python/CLI skills to confirm syntax compilation, `--help` contract checks, and unit test execution pass without filesystem mutations.

## Limitations & Error Handling

- `D_blocked` skills are hard-quarantined and refused by `verify_skill_sandbox` (`verdict: "REFUSED_D_TIER"`).
- Static AST/regex checks catch known obfuscated JS/Shell/Python patterns and unpinned `npx -y` advisories, but cannot prove semantic correctness for non-Python external APIs without runtime tests.
