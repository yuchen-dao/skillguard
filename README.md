# SkillGuard

**The runtime MCP security firewall, live skill discovery engine, and token-efficient context manager for coding agents.**

[English](README.md) | [简体中文](README_ZH.md)

Coding agents break when you dump hundreds of third-party `SKILL.md` packages into context: bloated manuals burn tokens, irrelevant sibling skills hijack routing, and poisoned skill scripts can exfiltrate secrets.

**SkillGuard v1.4.4 runs 100% locally with zero required API keys**, sitting between **Antigravity, Claude Code, Gemini CLI, OpenAI Codex, DeepSeek Harness, WorkBuddy, or Cursor** and external skill ecosystems—discovering vetted skills on demand (even with zero local skills installed), hard-blocking poisoned bundles before they reach the LLM, and slicing only query-relevant sections into context (paired with on-demand `read_skill_section`).

### Why SkillGuard (v1.4.4 Empirical Highlights)
- **Higher accuracy with half the context**: **83/100** vs. **69/100** naive BM25 full-text (**+14.0 pp**) on a 311-skill mixed benchmark, cutting **46.9% input tokens end-to-end** (and **up to 96%+** on oversized single skills such as 38k-token manuals).
- **Zero poisoning compromises**: **0 compromises** vs. 9 on naive RAG, with **15/15 (100%)** anti-bloat filtering and strict Grade D hard isolation.
- **Zero-local live cold-start**: **24/24 (100%)** across EN/ZH in-hub queries, out-of-hub live GitHub discovery, and negative abstention (`0` HTTP errors, `7.51s` baseline avg latency, zero allowlist cheating).
- **30-second zero-clone setup**: Ships as a standalone PyPI wheel via `uvx` with non-destructive `skillguard init` for **Claude Code, Cursor, Antigravity, Codex CLI, and Gemini CLI**.

---

## Quick Start (30 Seconds)

### Option 1: One-Command Auto Setup (`uvx`, MCP + Auto-Call Rules)
Preview every change safely with `--dry-run` (unified diffs, zero disk writes), then apply:
```bash
# 1. Preview changes (supports: claude | cursor | antigravity | codex | gemini | all)
uvx --from skillguard-mcp==1.4.3 skillguard init --client claude --dry-run

# 2. Apply non-destructive version-pinned MCP registration + auto-invocation rules
uvx --from skillguard-mcp==1.4.3 skillguard init --client claude

# 3. Verify bundled assets, unified cache layout & quota breakdown, and runtime health
uvx --from skillguard-mcp==1.4.3 skillguard doctor
```

### Option 2: Manual MCP Config (`uvx`)
Claude Code / Cursor / Antigravity / Gemini CLI (JSON):
```json
{
  "mcpServers": {
    "skillguard": {
      "command": "uvx",
      "args": ["--from", "skillguard-mcp==1.4.3", "skillguard-mcp"]
    }
  }
}
```
Codex CLI (`.codex/config.toml`):
```toml
[mcp_servers.skillguard]
command = "uvx"
args = ["--from", "skillguard-mcp==1.4.3", "skillguard-mcp"]
```
> **Tip (Higher GitHub Search Quota)**: SkillGuard automatically detects `GITHUB_TOKEN`, `GH_TOKEN`, or an active `gh auth token` session to raise GitHub Search limits from 10 to 30 req/min (and Core REST API from 60 to 5,000 req/hr).

---

## Architecture

```mermaid
flowchart LR
    U["Task (ZH / EN)"] --> L{"Local Hot Library Cache<br/>(~0.55s)"}
    L -- "Match A/B" --> T["Query-Aware Context Slicer<br/>(Zone A + B + Collapsed TOC)"]
    L -- "Miss" --> S["Public Snapshot Index<br/>(254 skills / 63.0KB, 0 API)"]
    S -- "<2 hits" --> G["Live GitHub Search + Clean ZH-EN Queries"]
    S -- "Hit" --> D["3-Tier Quarantine Fetch<br/>(Codeload Zip -> Git Sparse -> Bounded Raw)"]
    G --> D
    D --> V{"Multi-Lang Security + Anti-Fluff"}
    V -- "D_blocked / C_fluff" --> Q["Quarantine / Drop"]
    V -- "A_verified / B_grounded" --> T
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

> **Grading Transparency Note**: SkillGuard defaults to `min_tier="B"` to drop ungrounded prose-only bloat (`C_fluff`). Clean official guides without executable scripts or concrete examples may also fall into `C`; if you want prose guides allowed for a workflow, pass `min_tier="C"` on `resolve_skill_for_task` (`D`-tier security blocks remain strictly non-bypassable).

### 2. Zero-Local Live Cold-Start (`v1.2.1 → v1.4.0 baseline`, 24 Scenarios)
Evaluated with an empty local library (`assessed = 0`) and **zero Track 3 repositories added to `DEFAULT_SKILL_HUBS`** via [`benchmarks/run_online_eval.py`](benchmarks/run_online_eval.py):

| Track | Result (`v1.2.1 → v1.4.0`) | Avg Latency | Avg Single-Skill Savings | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Overall (24 Scenarios)** | **`24/24` (100.0%)** | **`7.51s`** (v1.2.1 baseline) | — | Re-verified **24/24 (0 HTTP errors)** on v1.3/v1.4; graceful rate-limit circuit breaker |
| **Track 1 — EN In-Snapshot (8)** | **`8/8` (100.0%)** | `5.79s–6.36s` | **76.9%–77.3%** | Distinguishes siblings accurately (e.g., `RDKit` vs `molfeat`, `hf-sandbox` vs `hf-mem`) |
| **Track 2 — ZH Cross-Lingual + Poison (6)** | **`6/6` (100.0%)** | `2.53s–2.83s` | **83.8%–85.4%** | Bridges Chinese queries via 125k CC-CEDICT; blocks `D`-tier poison |
| **Track 3 — Live GitHub Out-of-Hub (6)** | **`6/6` (100.0%)** | `11.79s–12.44s` | **53.5%–56.3%** | Live-discovers clean Playwright E2E, Supabase, Cloudflare, Remotion, Stripe (ZH), K8s Helm |
| **Track 4 — Negative Controls (4)** | **`4/4` (100.0%)** | — | — | Abstains cleanly on sourdough baking, cooking (ZH), Kyoto travel, World Cup rules |

- **Offline Verification (`v1.4.4` local pre-release)**: `292/292` offline unit tests passing locally on Windows (`PyYAML`-only core environment); CI matrix in `.github/workflows/ci.yml` targets Ubuntu & Windows × Python 3.10, 3.11 & 3.12 (including explicit UTF-8 decoding and `tier in ("A", "B")` self-audit assertions) and runs on pushes and pull requests targeting `main` (not yet executed remotely for uncommitted local edits). Latest published PyPI release: `skillguard-mcp==1.4.3` (`1.4.4` pending review).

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
| `resolve_skill_for_task` | **Core runtime router**: checks local hot library (`~0.55s`), and when `enable_online_search=true`, falls back to compressed snapshot + live GitHub discovery with quarantine vetting & primary-entity post-veto → returns Zone A skeleton + Zone B relevant sections + Zone C collapsed TOC (passes compact `<250`-token skills raw without bloat; `enable_online_search=false` queries only local and cached skills without fetching remote snapshot bodies). |
| `read_skill_section` | **On-demand section reader**: expands omitted sections or audited `references/*.md` by canonical `skill_id` (with optional paired `root_id` + `rel_path` pinning and `status="ambiguous"` on multi-root/bare-leaf collisions), enforced by ID allowlisting, path containment, and Grade D hard blocks. |
| `inspect_skill` | Audits a local directory, standalone `.md`, or GitHub repo/URL; outputs `A/B/C/D` scorecard, L1→L2 discipline tags, security findings, and Tier-3 sandbox test skeleton. |
| `import_skill_collection` | Batch-vets a local directory or GitHub repo, admitting only clean `>= min_tier` (default `B`) skills into `~/.skillguard/library/`. |
| `verify_skill_sandbox` | **Tier-3 isolated verification**: runs syntax compile, CLI `--help` probe, and bundled tests in read-only networkless Docker when available; fails closed (`STATIC_ONLY_NO_DOCKER` / `isolation_level="static_only"`) without Docker. MCP calls hardcode `allow_host_subprocess=False` (unaffected by `SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC`); CLI requires `--allow-host-subprocess`. Strictly refuses `D`-tier skills. |
| `record_skill_outcome` | Closed-loop feedback: `PASS` promotes quarantined skills to permanent `A`-tier library; `FAIL` demotes and invalidates hot cache. |
| `library_status` | Reports local `A/B/C/D` distribution, L2 sub-domain coverage, active encoder backend (E5 / BGE / BM25), and GitHub integration readiness. |

### Optional Local Semantic Models & Scripts
```bash
# Install optional offline bilingual dictionary + neural semantic models (source checkout only; not bundled in the wheel)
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
- `SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC`: Second lock only for direct Python API calls with `caller_context="mcp"` and explicit `allow_host_subprocess=True` when Docker is unavailable (setting this env var alone **never** enables host execution and never overrides MCP's hardcoded `allow_host_subprocess=False`)
- `GITHUB_TOKEN` / `GH_TOKEN` / `SKILLGUARD_GITHUB_TOKEN`: Higher GitHub Search/REST rate limits
- `SKILLGUARD_LLM_API_KEY` (or `OPENAI_API_KEY`) + `SKILLGUARD_LLM_BASE_URL` + `SKILLGUARD_LLM_MODEL`: Optional LLM query expansion

### Security Model & Boundaries
- **Static Pre-Prompt Layer (Always-On)**: Combines structural checks, invisible Unicode smuggling scanners, **URL hostname Unicode homoglyph / Punycode spoofing detection** (hostname-only; never flags prose/math Greek symbols), **low-FP skill typosquatting & unofficial authority-claim detection** (Grade `C` cap + ranking penalty; escalates to Grade `D` with risky behavior), bounded Python AST constant folding (bounded alias/scope tracking, 6-layer shell-wrapper stripping, shared-budget `python -c` inspection, static `python_os_shell_recon` capped at `C`, concat/f-string/`join`/`[::-1]`/base64/string methods/bounded containers + dynamic-import chain / decoded-payload / dynamic-env outbound fallback), shared Markdown block parsing with cited `references/*.txt` auditing, linear zero-dependency raster image validation (active `.svg` blocked Grade `D` with `manifest_complete=True`; static `.svg` allowed), a 3-axis credential-exfiltration trust model (Tier 1 infra secrets non-exemptible; Tier 2 keys verified against official domains & `SKILL.md` documentation), multiline shell continuation/variable folding, and bundle-wide grading (`worst(SKILL.md, *scripts)`) before injecting any skill text into LLM context. Static heuristics catch common attack and obfuscation patterns at sub-millisecond cost, but cannot formally guarantee against arbitrary Turing-complete obfuscation. See [`SECURITY.md`](SECURITY.md) for disclosure and scope details.
- **Dynamic Execution Layer (Docker Required for OS Isolation)**: Hardware/filesystem/network isolation in `verify_skill_sandbox` requires a running Docker daemon (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user 65534:65534`, `--pids-limit=64`, `--memory=256m`, `--cpus=1`, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`). When Docker is unavailable, SkillGuard fails closed (`STATIC_ONLY_NO_DOCKER` / `isolation_level="static_only"`). MCP calls hardcode `allow_host_subprocess=False`; CLI requires `--allow-host-subprocess`; direct Python API requires explicit `allow_host_subprocess=True` (plus `SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC=1` when `caller_context="mcp"`; the env var alone never enables host execution). Host runs are explicitly labeled `unsandboxed_host_subprocess`.

---

## License
Apache-2.0 — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
