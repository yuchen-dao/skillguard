# PLAN_V1_4_2.md — SkillGuard v1.4.2 Black-Box Re-Test Remediation Blueprint

> Baseline: `v1.4.1` (PyPI + GitHub live, `63/63` offline tests green; base64 pipe blocking, fail-closed dockerless sandbox, `~12 MB` disk cache cap, Playwright/Stripe fixes verified in two independent black-box evaluations).

| Priority | Problem | Root Cause | Remediation |
| :--- | :--- | :--- | :--- |
| **P0** | Local short-query morphological false negative (`count words in a text file` -> `no_local_match` on `clean-skill`) | Pure-BM25 `n_docs < 20` requires `>= 2` literal hits on `>= 3` salient terms without inflection normalization (`words != word`) while generic container nouns (`file`, `text`) inflate salient count | Add zero-dependency symmetric `_light_en_stem()`, dual-key (`word` + `stem`) matching in `retriever.py`, and exclude `_GENERIC_CONTAINER_NOUNS` from inflating `len(salient_en_terms)` while preserving OOV/entity vetoes |
| **P0** | `scanpy` (69% snapshot monorepo `K-Dense-AI/claude-scientific-skills`) still abstains live | `online_discovery.py` raw fallback aborts the entire folder if *any* auxiliary file returns `None`; bundled `data/public_skill_index.json.gz` is from 2026-12-14 | Adopt `SKILL.md`-first partial-success policy (`SKILL.md` required, auxiliary 404/oversized skipped with `partial_fetch=True` metadata) + rebuild `data/public_skill_index.json.gz` |
| **P1** | `supabase` live query unstable (abstains on RLS or false-matches `pyzotero` via `auth`) | Generic tech facets (`auth`, `authentication`, `security`, `row`) matched `pyzotero` when primary entity `supabase` had 0 hits; 6-word natural queries sent too narrowly to GitHub Search | Separate `_GENERIC_TECH_FACETS` from `primary_entity_anchors` with mandatory entity veto (0 entity hits -> reject) + two-stage distilled GitHub queries (`rls` alias + fallback to entity alone) |
| **P2** | Multiline/variable shell obfuscation & security boundary clarity | Line continuations (`\`), pipe newlines, and simple variable assignments bypass single-line regexes; README boundary needs explicit scoping | Normalize continuations/pipe-breaks and expand bounded literal shell vars (`<= 32` vars / `64 KB`) before `_scan_shell_lines`; verify bundle `worst(skill_md, *scripts)` grading; add `Security Model & Boundaries` to READMEs |

## Acceptance Suite (`tests/test_v142_blackbox_regressions.py`, 11 Tests -> `74/74` Total)
- `T1-1`..`T1-3`: Morph inflection (`count words in a text file` -> `clean-skill`), Playwright veto preserved, stemmer protected-token edge cases (`pandas`, `redis`, `css`, `postgres`).
- `T2-1`..`T2-3`: Raw fallback partial-success when aux files fail (`partial_fetch=True`), hard abort when `SKILL.md` fails, refreshed snapshot contains `scanpy`/`anndata`/`rdkit`.
- `T3-1`..`T3-2`: Entity veto blocks `pyzotero` for Supabase queries; distilled two-stage online search resolves Supabase RLS cleanly.
- `T4-1`..`T4-3`: Multiline backslash + pipe newlines + variable-expanded `base64 -d | bash` blocked as Grade `D`; cross-file script infection escalates bundle to Grade `D`; benign multiline pipes produce 0 false positives.
