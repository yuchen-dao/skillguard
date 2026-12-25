---
name: skill-discovery
description: Discover, vet, and progressively load task-relevant Agent Skills from the local curated library or live GitHub repositories to improve task quality and reduce prompt token burn. Use when tackling an unfamiliar domain, library, or workflow where a vetted Skill can prevent trial-and-error.
license: Apache-2.0
---

# SkillGuard Runtime Skill Discovery

Use the `skillguard_engine` MCP tools or `skillguard` CLI whenever a task involves an unfamiliar framework, scientific toolkit, spreadsheet/document workflow, or specialized engineering procedure where a vetted Skill will save trial-and-error tokens and prevent supply-chain risks.

## Prerequisites

- Ensure `skillguard` plugin MCP server (`skillguard_engine`) is active, or run via `python -m skillguard.cli`.
- `v1.5.0` bundles the Ed25519 publisher public key (syncing signed `index-latest` shards without hitting 60/hr anonymous Core limits for indexed hubs) and 125,640 CC-CEDICT entries for offline Chinese-English bridging.
- Optional: set `GITHUB_TOKEN` or `SKILLGUARD_GITHUB_TOKEN` to raise GitHub REST search rate limits for out-of-index live repo discovery.
- Optional: run `skillguard doctor` to verify bundled CC-CEDICT and `signed_index` status without network calls.

## MCP & CLI Usage Examples

1. **Resolve a vetted Skill for the current task (English or Chinese)**:

```json
{
  "tool": "resolve_skill_for_task",
  "arguments": {
    "task": "生成并编辑带公式格式的 Excel 财务报表",
    "enable_online_search": true,
    "min_tier": "B",
    "token_budget": 900
  }
}
```

```bash
python -m skillguard.cli resolve "Next.js React performance optimization" --online --min-tier B --budget 900
```

2. **Record real task feedback after completion (`PASS` promotes to `~/.skillguard/library/`)**:

```json
{
  "tool": "record_skill_outcome",
  "arguments": {
    "skill_name": "anthropics__skills__xlsx",
    "verdict": "PASS",
    "task_gain_delta": 12.0,
    "notes": "Solved workbook formula formatting cleanly"
  }
}
```

## Verification

- Confirm the returned brief has `allowed: true`, `quality_tier` in `{"A", "B"}`, and `savings_pct > 0`.
- Follow only `brief_markdown` and load listed `verified_references` or execute `verified_scripts` on demand.
- Confirm `D`-tier blocked candidates appear only in `quarantined_blocked` and are never injected into the prompt.

## Limitations & Error Handling

- If `resolve_skill_for_task` returns `status: "abstained_no_vetted_match"`, do **not** force an unrelated skill—proceed with standard tools.
- Never load or execute unvetted third-party `SKILL.md` scripts prior to `A/B/C/D` screening.
