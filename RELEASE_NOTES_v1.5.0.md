# SkillGuard v1.5.0 Release Notes

**Release date:** 2026-12-25  
**Status:** Ready for push & release (rolls all `v1.4.4` local pre-release security and integrity hardening directly into `v1.5.0`)  
**Runtime dependencies:** `PyYAML>=6.0` only (zero mandatory API keys)

---

## Highlights

### 1. Native Chinese Retrieval & Real FTS5 Routing (P7-A)
- Pure-Chinese `B_knowledge` SOPs and dense field-specification tables now resolve directly through `resolve_skill_for_task` and MCP with **0 LLM tokens** and no requirement for English identifiers or CC-CEDICT round-trips.
- `LocalRouteIndex` executes real short-lived read-only SQLite FTS5 `MATCH` queries (bumped to `local-route-v2`), verified for exact 3-way parity against Python fallback and non-indexed `select_candidates()`.
- Aligned Chinese stop/filler bigrams and no-dictionary abstention keep generic/unrelated Chinese queries (`处理`, `处理物流异常`, `翻译法语合同`, `做一份巧克力蛋糕`) cleanly abstaining across no-dict, phrase-only, and full-dict environments.

### 2. `B_knowledge` & Multi-Ecosystem `B_grounded` Admission
- Structured operational SOPs, dense specification tables (including concise 4+-row high-density field tables), and multi-ecosystem technical references (SQL, YAML, Dockerfile, HTTP, etc.) qualify for Grade `B` without fake scripts.
- Pure buzzword fluff (`C_fluff`) and soft social engineering remain blocked; `B_knowledge` is clearly labeled `execution_grounded=false` and capped below `A_verified` on `PASS` feedback.

### 3. Ed25519 Signed Sharded Discovery Index & Pinned-SHA Fetch (P8)
- Bundles the publisher OpenSSH Ed25519 **public** key (`skillguard/_assets/keys/index_signing.pub`) to verify static rolling shards built by `.github/workflows/build-skill-index.yml` (`index-latest` Release: `manifest.json`, `manifest.json.sig`, `*.json.gz`). The private key is never stored in the repository.
- Online searches automatically sync verified signed shards (without hitting `api.github.com` 60/hr anonymous Core limits for indexed skills) and fail closed back to the bundled 254-skill snapshot when unavailable or unverified. Set `SKILLGUARD_INDEX_SYNC_ENABLED=0` to disable remote sync.
- `skillguard doctor` now reports offline `signed_index` diagnostics without triggering network calls or leaking key material.
- Unified online wall-time deadlines apply across manifest, signature, shard fetches, local/remote verification, and per-shard projection; standalone offline verification preserves its 5s timeout.
- Local full inventory via `codeload` zip (with `lzma.LZMAError` / `NotImplementedError` guards) and Git sparse checkout (checking every Git command exit code and verifying `HEAD`) uses structured `LocalInventoryResult` evidence requiring `enumeration_complete + commit_bound + 40-hex commit_sha`. Branch resolution cache (`_resolved_commits`) enforces a 3600s TTL.

### 4. Bounded `search_hints` & Bundled 125,640-entry CC-CEDICT
- Bundles **125,640 CC-CEDICT entries** (`CC-BY-SA-4.0`, dated `2026-12-24T09:06:28Z`) under `skillguard/_assets/data/`, strictly isolated when `SKILLGUARD_HOME` or `SKILLGUARD_MODEL_DIR` is set.
- `search_hints` enables bounded near-tie reordering across both managed `library` and `extra:` roots without altering scores, weak-gloss Chinese anchor gating against unrelated hints, and strict MCP `-32602` validation on non-array/non-string arguments.

### 5. Security, Provenance Consistency & Windows Fixes (incl. v1.4.4 Roll-Up)
- URL hostname Unicode homoglyph & Punycode spoofing detection (hostname-only), low-FP typosquatting & unofficial authority-claim gating, lowercase secret-env and loop-built string exfiltration detection, fenced-code comment scanning, and all v1.4.4 AST/integrity/sandbox hardening.
- Unified `is_online_provenance()` + `fetch_admissible()` across local `selected`/`alternatives`/hot-cache/rescan, import, promotion, and `read_skill_section`.
- Windows hot-cache (`st_file_attributes & 0x410` mask) and lock-free SQLite lifecycle fixes (zero `WinError 32`).
- `read_skill_section` preserves `status="ambiguous"` on multi-root/bare-leaf collisions.

---

## Known Boundaries
- Signed sharded index verification authenticates publisher metadata provenance only; it does not claim cryptographic rollback resistance or external transparency-log freshness.
- Unindexed live repository searches still rely on GitHub Search API (anonymous 60/hr Core / 10/min Search unless the user supplies their own `GITHUB_TOKEN`). Resolving an unknown default branch under default `max_core_requests=3` fails closed at 4 required Core requests.
- `verify_skill_sandbox` requires Docker for OS isolation and fails closed (`STATIC_ONLY_NO_DOCKER`) otherwise.

---

## Maintainer Activation Checklist (Cloud Sharded Index)
1. Configure GitHub repository secret `SKILLGUARD_INDEX_SIGN_KEY` with the offline-generated Ed25519 private key matching `skillguard/_assets/keys/index_signing.pub`.
2. Run `.github/workflows/build-skill-index.yml` (`workflow_dispatch`) to publish the first signed `index-latest` Release.
3. Publish the `v1.5.0` GitHub Release to trigger `.github/workflows/publish.yml` (OIDC PyPI publish with PEP 740 attestations).

---

## Verification
- **Offline unit tests**: `574/574 OK` (source & unpacked sdist parity check before tagging; zero skips, zero `WinError 32`).
- **Codex High (`gpt-6.3-astra`) independent read-only audit**: 4 rounds culminating in **`GO`** (`P0=0 / P1=0 / P2=0`).
