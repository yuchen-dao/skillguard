# SkillGuard v1.4.2 — Morphological Recall, Partial-Success Raw Fetch, Entity Veto & Multiline Scanner Hardening

> *Follow-up patch release resolving four issues uncovered across two independent external black-box evaluations under `uvx` minimal (`PyYAML`-only, zero local BGE model, no `GITHUB_TOKEN`, no Docker) conditions.*

---

## Key Improvements

### 1. [P0] Zero-Dependency English Inflection Normalization (`retriever.py`)
- Fixed false negatives where concise local queries such as `"count words in a text file"` failed with `no_local_match` against a word-count skill containing singular `"word"` / `"count"`.
- Added `_light_en_stem()` with a protected identifier list (`pandas`, `redis`, `css`, `postgres`, `aws`, `k8s`, `rls`, `kubernetes`, etc.) applied symmetrically across queries and documents, separated `_GENERIC_CONTAINER_NOUNS` (`file`, `text`, `data`, ...) from inflating small-pool salience counts, and preserved strict OOV entity vetoes (so `"write end-to-end browser tests with playwright"` still rejects unrelated local skills).

### 2. [P0] `SKILL.md`-First Partial-Success Raw Fetch & Snapshot Rebuild (`online_discovery.py`, `data/public_skill_index.json.gz`, `cli.py`)
- Fixed `scanpy` (and the 177-skill `K-Dense-AI/claude-scientific-skills` oversized snapshot slice) abstaining live when any single stale or oversized auxiliary file returned `404` / `None`.
- Replaced all-or-nothing raw directory abort with `SKILL.md`-first partial-success retention (`partial_fetch=True` + `skipped_files` recorded in `.skillguard_provenance.json`, aborting only if `SKILL.md` itself fails).
- Rebuilt `data/public_skill_index.json.gz` (`2026-12-16`, `254` skills across `5` hubs, `63.03 KB`) and surfaced `snapshot_generated_at_utc` in `skillguard doctor`.

### 3. [P1] Mandatory Entity Anchor Veto & Multi-Repo Diversity (`retriever.py`, `online_discovery.py`, `library_manager.py`)
- Separated `_GENERIC_TECH_FACETS` (`auth`, `authentication`, `security`, `row`, `level`, `sql`, `api`, ...) from `primary_entity_anchors` (`supabase`, `playwright`, `scanpy`, ...), enforcing a hard veto in both small and snapshot/large pools whenever candidates have zero matches on `primary_entity_anchors` (eliminating `supabase auth` -> `pyzotero`).
- Guarded low-cosine dense check `d_cos < 0.56` in `retriever.py` with `if dense_scores` so minimal `PyYAML`-only (`no BGE`) runs do not drop valid single-entity matches when embeddings are absent.
- Added `row level security <-> rls` query alias, two-pass per-repo candidate diversity capping (`<= 2` per repo in Pass 1 before backfill) in `_dedupe_and_rank`, and `max_candidates=8` with progressive early-stop in `resolve_for_task` + Round 2 slice expansion so single C/D-tier repos do not crowd out clean repos such as `supabase/agent-skills` or Playwright replacements.

### 4. [P2] Multiline / Bounded-Variable Shell Normalization & Security Boundary Docs (`static_scanner.py`, `README.md`, `README_ZH.md`)
- Added `_normalize_shell_block` folding backslash continuations (`\`), pipe/chain newlines (`|`, `&&`, `;`), and bounded single-pass shell variable expansions (`<= 32` vars / `64 KB`) while preserving benign multiline pipelines with zero false positives.
- Documented **Security Model & Boundaries** in both READMEs, explicitly distinguishing static pre-prompt heuristics from Docker OS container isolation.

---

## Verification (`v1.4.2`)
- **Offline Unit Tests**: **74 / 74** passing across full semantic env and clean `PyYAML`-only venv, including 11 new black-box regression cases (`T1-1`–`T4-3`) in `tests/test_v142_blackbox_regressions.py`.
- **Clean `PyYAML`-Only Live Verification (`8.78 MB` disk total, 0 BGE, 0 Docker, 0 `GITHUB_TOKEN`)**:
  - `"count words in a text file"` -> `clean-skill` (local Tier `A`)
  - `"write end-to-end browser tests with playwright"` -> `testdino-hq__playwright-skill__playwright-cli` (online Tier `A`)
  - `"scanpy single cell clustering"` -> `K-Dense-AI__claude-scientific-skills__scanpy` (online Tier `A`)
  - `"supabase auth with row level security"` & `"supabase authentication"` -> `supabase__agent-skills__supabase` (online Tier `B`, `0` `pyzotero` false matches)

**Full Changelog**: https://github.com/yuchen-dao/skillguard/compare/v1.4.1...v1.4.2
