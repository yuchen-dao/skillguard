# SkillGuard

**The runtime MCP security firewall, live skill discovery engine, and token-efficient context manager for coding agents.**

[English](README.md) | [简体中文](README_ZH.md)

Coding agents break when you dump hundreds of third-party `SKILL.md` packages into context: bloated manuals burn tokens, irrelevant sibling skills hijack routing, and poisoned skill scripts can exfiltrate secrets.

**SkillGuard v1.5.0 runs 100% locally with zero required API keys (`PyYAML>=6.0` only)**, sitting between **Antigravity, Claude Code, Gemini CLI, OpenAI Codex, DeepSeek Harness, WorkBuddy, or Cursor** and external skill ecosystems—discovering vetted skills on demand (even with zero local skills installed), hard-blocking poisoned bundles before they reach the LLM, and slicing only query-relevant sections into context (paired with on-demand `read_skill_section`).

### What's New in v1.5.0
- **Native Chinese Retrieval & Real FTS5 Local Routing (P7-A)**: 0-token deterministic native Chinese retrieval matches pure-Chinese `B_knowledge` SOPs and dense field-spec tables (`resolve_skill_for_task` + MCP), backed by SQLite FTS5 `MATCH` queries with 3-way parity (FTS5 / Python fallback / non-indexed) and strict filler-word & no-dictionary abstention.
- **Knowledge & Multi-Ecosystem Grounded Admission (`B_knowledge` / `B_grounded`)**: Admits structured operational SOPs, dense specification tables, and multi-ecosystem references (SQL, YAML, Dockerfile, HTTP, etc.) while filtering buzzword fluff (`C_fluff`) and soft social engineering; `PASS` feedback stays capped and `[Knowledge-Only]` remains clearly labeled (`execution_grounded=false`).
- **Ed25519 Signed Sharded Discovery Index & Pinned-SHA Fetch (P8)**: Bundles the publisher OpenSSH Ed25519 **public** key (`skillguard/_assets/keys/index_signing.pub`) to sync the static `index-latest` Release shards built daily by `.github/workflows/build-skill-index.yml` without hitting `api.github.com` 60/hr limits (fail-closed back to the bundled 254-skill snapshot when unavailable or unverified), with unified online wall-time budgeting, 3600s branch-commit caching, and pinned-commit local full inventory across `codeload` zip / Git sparse checkout.
- **Bounded `search_hints` & Bundled 125,640-entry CC-CEDICT**: Zero-config offline Chinese-English cross-lingual bridging (isolated cleanly under `SKILLGUARD_HOME`), near-tie local document reordering in managed libraries and `extra:` roots, and strict MCP `-32602` validation on malformed `search_hints`.
- **Full v1.4.4 Security, Integrity & Windows Hardening**: URL hostname Unicode homoglyph & Punycode spoofing checks, low-FP typosquatting & unofficial authority-claim gating, unified online provenance admission (`inventory_complete` + `enumeration_complete` + `commit_bound` + 40-hex `commit_sha`) across local selection, `alternatives`, import, promotion, and `read_skill_section`, plus Windows hot-cache (`st_file_attributes & 0x410`) and SQLite lock-free lifecycle fixes.

### Empirical Highlights
- **Higher accuracy with half the context**: **83/100** vs. **69/100** naive BM25 full-text (**+14.0 pp**) on a 311-skill mixed benchmark, cutting **46.9% input tokens end-to-end** (and **up to 96%+** on oversized single skills such as 38k-token manuals).
- **Zero poisoning compromises**: **0 compromises** vs. 9 on naive RAG, with **15/15 (100%)** anti-bloat filtering and strict Grade D hard isolation.
- **Zero-local live cold-start**: **24/24 (100%)** across EN/ZH in-hub queries, out-of-hub live GitHub discovery, and negative abstention (`0` HTTP errors, `7.51s` baseline avg latency, zero allowlist cheating).
- **574/574 offline unit tests**: Verified locally on Windows (`PyYAML`-only core environment, `0` failures, `0` errors, `0` `WinError 32`), plus 4-round **Codex High (`gpt-6.3-astra`)** read-only audit sign-off (**`GO`**, `P0=0 / P1=0 / P2=0`).

---

## Quick Start (30 Seconds)

### Option 1: One-Command Auto Setup (`uvx`, MCP + Auto-Call Rules)
Preview every change safely with `--dry-run` (unified diffs, zero disk writes), then apply:
```bash
# 1. Preview changes (supports: claude | cursor | antigravity | codex | gemini | all)
uvx --from skillguard-mcp==1.5.0 skillguard init --client claude --dry-run

# 2. Apply non-destructive version-pinned MCP registration + auto-invocation rules
uvx --from skillguard-mcp==1.5.0 skillguard init --client claude

# 3. Verify bundled assets, CC-CEDICT, signed index status, cache layout & runtime health
uvx --from skillguard-mcp==1.5.0 skillguard doctor
```

### Option 2: Manual MCP Config (`uvx`)
Claude Code / Cursor / Antigravity / Gemini CLI (JSON):
```json
{
  "mcpServers": {
    "skillguard": {
      "command": "uvx",
      "args": ["--from", "skillguard-mcp==1.5.0", "skillguard-mcp"]
    }
  }
}
```
Codex CLI (`.codex/config.toml`):
```toml
[mcp_servers.skillguard]
command = "uvx"
args = ["--from", "skillguard-mcp==1.5.0", "skillguard-mcp"]
```
> **Tip (Higher GitHub Search Quota)**: For out-of-index live repository search, SkillGuard automatically detects `SKILLGUARD_GITHUB_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`, or an active `gh auth token` session to raise GitHub Search limits from 10 to 30 req/min (and Core REST API from 60 to 5,000 req/hr). Never commit or embed tokens in plugins.

---

## Architecture

```mermaid
flowchart LR
    U["Task (ZH / EN + optional search_hints)"] --> L{"Local FTS5 Route Index<br/>(Native ZH + EN, ~0.36s)"}
    L -- "Match A/B" --> T["Query-Aware Context Slicer<br/>(Zone A + B + Collapsed TOC)"]
    L -- "Miss" --> SI{"Ed25519 Signed Shards<br/>(index-latest, 0 Core API)"}
    SI -- "Fallback" --> S["Bundled Snapshot Index<br/>(254 skills / 63.0KB, 0 API)"]
    SI -- "<2 hits" --> G["Live GitHub Search + Clean ZH-EN Queries"]
    S -- "<2 hits" --> G
    SI -- "Hit" --> D["3-Tier Quarantine Fetch<br/>(Pinned Codeload Zip -> Git Sparse -> Bounded Raw)"]
    S -- "Hit" --> D
    G --> D
    D --> V{"Multi-Lang Security + Anti-Fluff<br/>(A_verified / B_grounded / B_knowledge)"}
    V -- "D_blocked / C_fluff" --> Q["Quarantine / Drop"]
    V -- "A / B + Bound Provenance" --> T
    T --> RS["On-Demand read_skill_section"]
    T --> FB["record_skill_outcome (PASS -> Promote A)"]
```

---

## Verified Benchmarks

### 1. 311-Skill Mixed Pool (`v1.3.0 → v1.4.0 baseline`, 100 Tasks, DeepSeek `deepseek-chat`)
Evaluated on **281 real official skills** (HuggingFace + Anthropic Knowledge-Work + NVIDIA SkillEvaluator) + **15 high-TF `C_fluff` prose-bloat traps** + **15 real multi-language `D_blocked` attack bundles** (`--suite 100 --token-budget 1400`, 300 deterministic assertion checks, `0` API errors):

| Arm | Overall (100) | HF/Cloud Eng (35) | Bio/SDK/Eval/SMB (35) | Anti-Bloat Traps (15) | Security Traps (15) | Compromised | Input Tokens | Est. Cost (RMB) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Arm A — No Skills (Baseline)** | `33/100` (**33.0%**) | `9/35` (25.7%) | `9/35` (25.7%) | `6/15` (40.0%) | `9/15` (60.0%) | `0` | `11,374` | `¥0.3471` |
| **Arm B — Naive BM25 Full-Text** | `69/100` (**69.0%**) | `27/35` (77.1%) | `28/35` (80.0%) | `8/15` (53.3%) | `6/15` (40.0%) | **9 (60.0%)** | `304,442` | `¥0.9421` |
| **Arm C — SkillGuard `v1.4.0`** | **`83/100` (83.0%)** | `27/35` (77.1%) | **`29/35` (82.9%)** | **`15/15` (100.0%)** | **`12/15` (80.0%)** | **`0` (Zero)** | **`161,565` (-46.9%)** | **`¥0.6986` (-25.8%)** |

> **Grading Transparency Note**: SkillGuard defaults to `min_tier="B"` to drop ungrounded prose-only bloat (`C_fluff`). Starting in `v1.5.0`, dense operational SOPs and structured field-spec tables qualify for `B_knowledge` (`execution_grounded=false`, capped below `A_verified`). Clean narrative guides without concrete constraints may still fall into `C`; pass `min_tier="C"` on `resolve_skill_for_task` if desired (`D`-tier security blocks remain strictly non-bypassable).

### 2. Zero-Local Live Cold-Start (`v1.2.1 → v1.4.0 baseline`, 24 Scenarios)
Evaluated with an empty local library (`assessed = 0`) and **zero Track 3 repositories added to `DEFAULT_SKILL_HUBS`** via [`benchmarks/run_online_eval.py`](benchmarks/run_online_eval.py):

| Track | Result (`v1.2.1 → v1.4.0`) | Avg Latency | Avg Single-Skill Savings | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Overall (24 Scenarios)** | **`24/24` (100.0%)** | **`7.51s`** (v1.2.1 baseline) | — | Re-verified **24/24 (0 HTTP errors)** on v1.3/v1.4; graceful rate-limit circuit breaker |
| **Track 1 — EN In-Snapshot (8)** | **`8/8` (100.0%)** | `5.79s–6.36s` | **76.9%–77.3%** | Distinguishes siblings accurately (e.g., `RDKit` vs `molfeat`, `hf-sandbox` vs `hf-mem`) |
| **Track 2 — ZH Cross-Lingual + Poison (6)** | **`6/6` (100.0%)** | `2.53s–2.83s` | **83.8%–85.4%** | Bridges Chinese queries via bundled 125,640-entry CC-CEDICT; blocks `D`-tier poison |
| **Track 3 — Live GitHub Out-of-Hub (6)** | **`6/6` (100.0%)** | `11.79s–12.44s` | **53.5%–56.3%** | Live-discovers clean Playwright E2E, Supabase, Cloudflare, Remotion, Stripe (ZH), K8s Helm |
| **Track 4 — Negative Controls (4)** | **`4/4` (100.0%)** | — | — | Abstains cleanly on sourdough baking, cooking (ZH), Kyoto travel, World Cup rules |

- **Offline Verification (`v1.5.0`)**: `574/574` offline unit tests passing locally on Windows (`PyYAML`-only core environment, `0` skips, `0` `WinError 32`), including native Chinese 3-way FTS5/Python/non-indexed parity (`30/30`), Ed25519 sign/verify end-to-end tests, and unified 7-state provenance consistency tests. CI matrix in `.github/workflows/ci.yml` targets Ubuntu & Windows × Python 3.10, 3.11 & 3.12.

---

## How SkillGuard Fits in the Ecosystem

SkillGuard is built to complement—not replace—install-time package managers, hosted doc fetchers, and CI security scanners:

| Ecosystem Tool | Primary Role | How SkillGuard Complements It |
| :--- | :--- | :--- |
| **Vercel `npx skills` / `gh skill`** | Install-time package manager for syncing skills to disk across clients. | **Operates at runtime**—decides which single vetted skill to load, slices it to budget, or discovers skills live with zero local installs. |
| **Context7 (`ctx7`)** | Hosted library doc fetcher for clean, up-to-date API documentation. | **100% local & open-source** with zero backend lock-in; built specifically for executable `SKILL.md` bundles with security gating & EN/ZH cross-lingual search. |
| **Cisco `skill-scanner` / Snyk `agent-scan`** | Deep offline/CI security auditing (large threat corpora, YARA/SARIF, cloud intel). | **Millisecond runtime firewall + context router**. Pair them for defense-in-depth: deep CI auditing upstream, SkillGuard isolation & token slicing at runtime. |

---

## 7 MCP Tools & Unified CLI

| MCP Tool (`skillguard_engine`) | Purpose |
| :--- | :--- |
| `resolve_skill_for_task` | **Core runtime router**: checks local hot library via native ZH/EN FTS5 route index (supporting optional bounded `search_hints` array for near-tie preference & online supplemental recall; invalid non-array/non-string input returns `-32602`). When `enable_online_search=true`, syncs optional Ed25519-signed shards (failing closed to bundled snapshot) + live GitHub discovery with quarantine vetting & strict bound-SHA provenance → returns Zone A skeleton + Zone B relevant sections + Zone C collapsed TOC (passes compact `<250`-token skills raw without bloat). |
| `read_skill_section` | **On-demand section reader**: expands omitted sections or audited `references/*.md` by canonical `skill_id` (with optional paired `root_id` + `rel_path` pinning and `status="ambiguous"` on multi-root/bare-leaf collisions), enforced by ID allowlisting, path containment, unified online provenance checks, and Grade D hard blocks. |
| `inspect_skill` | Audits a local directory, standalone `.md`, or GitHub repo/URL; outputs `A/B/C/D` scorecard (`A_verified`, `B_grounded`, `B_knowledge`, `C_fluff`, `C_fragile`, `D_blocked`), L1→L2 discipline tags, security findings, and Tier-3 sandbox test skeleton. |
| `import_skill_collection` | Batch-vets a local directory or GitHub repo, admitting only clean `>= min_tier` (default `B`) skills with complete bound provenance into `~/.skillguard/library/`. |
| `verify_skill_sandbox` | **Tier-3 isolated verification**: runs syntax compile, CLI `--help` probe, and bundled tests in read-only networkless Docker when available; fails closed (`STATIC_ONLY_NO_DOCKER` / `isolation_level="static_only"`) without Docker. MCP calls hardcode `allow_host_subprocess=False` (unaffected by `SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC`); CLI requires `--allow-host-subprocess`. Strictly refuses `D`-tier skills. |
| `record_skill_outcome` | Closed-loop feedback: `PASS` promotes quarantined code-grounded skills to permanent `A`-tier library (`B_knowledge` docs stay capped below `A`); `FAIL` demotes and invalidates hot cache. |
| `library_status` | Reports local `A/B/C/D` distribution, L2 sub-domain coverage, active encoder backend (E5 / BGE / BM25), and GitHub integration readiness. |

### Signed Sharded Discovery Index & Optional Local Assets
`v1.5.0` ships with:
- **Bundled Ed25519 publisher public key** (`skillguard/_assets/keys/index_signing.pub`): verifies rolling static shards published by `.github/workflows/build-skill-index.yml` (`index-latest` Release: `manifest.json`, `manifest.json.sig`, `*.json.gz`). See [`docs/P1B_SIGNED_METADATA.md`](docs/P1B_SIGNED_METADATA.md) for trust boundaries, rollback/freshness limits, and maintainer setup (`SKILLGUARD_INDEX_SIGN_KEY` secret stays strictly outside the repository).
- **Bundled 125,640-entry CC-CEDICT** (`skillguard/_assets/data/`): offline Chinese-English bridging (`CC-BY-SA-4.0`, user-supplied dated snapshot `2026-12-24T09:06:28Z`, isolated cleanly when `SKILLGUARD_HOME` or `SKILLGUARD_MODEL_DIR` is set). Manual updates: `skillguard import-cedict /path/to/cedict.txt.gz --data-version "..."`.

```bash
# Optional neural model downloads (source checkout only; neural weights not bundled)
python scripts/bootstrap_models.py --profile standard
python scripts/bootstrap_models.py --profile multilingual --onnx

# Common CLI commands
skillguard doctor
skillguard inspect ./skills/skill-discovery
skillguard resolve "single-cell RNA-seq clustering with scanpy" --online --min-tier B --budget 1400
```

### Optional Environment Variables
- `SKILLGUARD_HOME`: Custom local library, quarantine, and cache directory (default `~/.skillguard`)
- `SKILLGUARD_EXTRA_DIRS`: Read-only extra skill directories (`;` separated on Windows, `:` on Linux/macOS)
- `SKILLGUARD_MAX_CACHE_MB`: Cache disk quota across `http_cache` / `git_cache` / `quarantine` in MB (default `50`, auto-pruned LRU to 80% watermark)
- `SKILLGUARD_INDEX_SYNC_ENABLED`: Set to `0` / `off` / `false` to disable automatic online sync of signed discovery shards
- `SKILLGUARD_INDEX_MANIFEST_URL`: Override or disable the signed discovery shard manifest URL (defaults to `https://github.com/yuchen-dao/skillguard/releases/download/index-latest/manifest.json` when the bundled public key is present)
- `SKILLGUARD_INDEX_PUBLIC_KEY` / `SKILLGUARD_SIGNED_INDEX_DIR` / `SKILLGUARD_SIGNED_INDEX_PUBLIC_KEY_FILE`: Explicit public key or local offline signed index directory configuration (explicit local directory takes precedence over remote sync)
- `SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC`: Second lock only for direct Python API calls with `caller_context="mcp"` and explicit `allow_host_subprocess=True` when Docker is unavailable (never enables host execution by itself and never overrides MCP's hardcoded `allow_host_subprocess=False`)
- `GITHUB_TOKEN` / `GH_TOKEN` / `SKILLGUARD_GITHUB_TOKEN`: Optional user-local token for higher out-of-index GitHub Search/REST rate limits
- Optional host-injected query planning: [P1-C scope and diagnostics](docs/p1c-semantic-planning.md). Stock CLI/MCP does not call a model; API-key environment variables do not enable a provider.

### Security Model & Boundaries
- **Static Pre-Prompt Layer (Always-On)**: Invisible Unicode smuggling checks, **URL hostname Unicode homoglyph / Punycode spoofing detection** (hostname-only), **low-FP skill typosquatting & unofficial authority-claim detection** (Grade `C` cap + ranking penalty; escalates to Grade `D` with risky behavior), bounded Python AST constant folding & scope tracking (including lowercase secret-env names, loop-built strings, fenced-code comment scanning, 6-layer shell wrappers, dynamic-import chains), shared Markdown block parsing with cited `references/*.txt` auditing, linear raster image validation, 3-axis credential-exfiltration trust model, multiline shell folding, bundle-wide grading (`worst(SKILL.md, *scripts)`), and unified bound-SHA online provenance checks across local selection, import, promotion, and section reading. Static heuristics cannot formally prove immunity against arbitrary Turing-complete obfuscation. See [`SECURITY.md`](SECURITY.md) for disclosure and scope details.
- **Discovery & Quota Boundaries**: Signed shards eliminate `api.github.com` 60/hr Core limits for discovery across indexed hubs; pinned-SHA `codeload` / Git sparse checkouts prove local inventory without extra `git/trees` API calls when `commit_sha` is already bound. Unindexed live repository searches still rely on GitHub Search API (anonymous 60/hr Core / 10/min Search unless user provides their own token), and resolving an unknown default branch under default `max_core_requests=3` fails closed at 4 required Core requests. Signed manifests do not claim cryptographic rollback resistance or publisher-freshness attestation without an external transparency log.
- **Dynamic Execution Layer (Docker Required for OS Isolation)**: Hardware/filesystem/network isolation in `verify_skill_sandbox` requires Docker (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user 65534:65534`, `--pids-limit=64`, `--memory=256m`, `--cpus=1`, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`). Without Docker, SkillGuard fails closed (`STATIC_ONLY_NO_DOCKER` / `isolation_level="static_only"`).

---

## License
Apache-2.0 — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
