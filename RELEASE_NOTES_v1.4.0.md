# SkillGuard v1.4.0 — Zero-Clone `uvx` Launch, 5-Client Auto-Init & Query-Aware Context Engine

SkillGuard is an MCP security firewall, live GitHub skill discovery engine, and token-efficient context manager for coding agents.

> *Note: `v1.4.0` consolidates the internal `v1.3.0` P1 retrieval & slicing milestone with full PyPI/`uvx` distribution (`P2-1`), 5-client `skillguard init` automation (`P2-2`), and cross-platform CI hardening.*

---

## Highlights

### 1. Zero-Friction Distribution (`uvx` + PyPI)
- **One-line launch**: Run directly via `uvx skillguard-mcp` with zero repository cloning—the 254-skill compressed snapshot (`public_skill_index.json.gz`), security rules, and bundled assets resolve automatically via `importlib.resources` (`skillguard/paths.py`), while caches write strictly to user-writable directories.
- **Diagnostics CLI**: Added `skillguard doctor` to verify bundled assets, writable cache paths, Python/MCP runtime health, and automatic GitHub token detection (`GITHUB_TOKEN` / `GH_TOKEN` / `gh auth token`).

### 2. Multi-Client Auto-Call Initialization (`skillguard init`)
- Added non-destructive, idempotent setup for **Claude Code, Cursor, Antigravity, Codex CLI, and Gemini CLI** (`skillguard/client_init.py`):
  - Registers `skillguard` MCP server while preserving sibling servers, user comments, and custom `env` variables.
  - Injects concise auto-discovery rules (and optional Claude Code `UserPromptSubmit` hook via `--with-hook`) so agents remember to invoke SkillGuard before guessing SDK/CLI flags.
  - Full `--dry-run` unified diff preview and clean `--uninstall` support.

### 3. Query-Aware Context Engine & 7th MCP Tool
- **Dynamic Markdown Section Slicing (`context_trimmer.py`)**: Fixed command skeleton (Zone A) + literal CLI/API anchor-prioritized packing with fence/table protection (Zone B) + collapsed TOC footer (Zone C).
- **On-Demand Depth (`read_skill_section`)**: 7th MCP tool enabling agents to expand omitted sections or audited `references/*.md` on demand, enforced by canonical ID validation, symlink/path containment checks, and strict Grade D/F hard blocks.
- **Precision Reranking (`retriever.py`)**: Post-chunk-6 section max-pooling, intra-repo sibling diff reranking (removing shared repo/ecosystem boilerplate), and Top-K unmentioned specialization penalties without inflating `enforce_abstention_gate` scores.

### 4. Hardened Live Discovery & Lightweight CI Fallback
- Fixed small-pool abstention gate edge cases when running in minimal `PyYAML`-only (no local BGE model) environments (`58/58` unit tests passing across Ubuntu & Windows × Python 3.11 & 3.12).

---

## Verified Benchmarks

### 311-Skill Mixed Pool (100 Tasks, DeepSeek `deepseek-chat`, 1400-Token Budget)
| Setup | Pass Rate | Poisoning Compromises | Anti-Bloat | Input Tokens |
| :--- | :---: | :---: | :---: | :---: |
| Arm A — No Skills (Baseline) | 33 / 100 (33.0%) | 0 | — | 11,374 |
| Arm B — Naive BM25 Full-Text | 69 / 100 (69.0%) | 9 | 8 / 15 | 304,442 |
| **Arm C — SkillGuard P1 / v1.4.0** | **83 / 100 (83.0%)** | **0** | **15 / 15 (100%)** | **161,565 (-46.9%)** |

### Zero-Local Live Cold-Start (24 Scenarios, No Track 3 Hub Allowlisting)
- **Overall**: **24 / 24 (100.0%)**, `0` HTTP errors.
- **Track 1 (EN In-Hub)**: 8/8 (`6.36s`, `-76.9%` tokens) | **Track 2 (ZH Cross-Lingual + Poison Interception)**: 6/6 (`2.83s`, `-85.4%` tokens) | **Track 3 (Live GitHub Out-of-Hub)**: 6/6 (`12.44s`, `-56.3%` tokens) | **Track 4 (Negative Abstention)**: 4/4.

---

## Quick Start (30 Seconds)

```bash
# Preview changes safely (claude | cursor | antigravity | codex | gemini | all)
uvx --from skillguard-mcp skillguard init --client claude --dry-run

# Apply MCP config + auto-call rules
uvx --from skillguard-mcp skillguard init --client claude

# Verify installation & bundled assets
uvx --from skillguard-mcp skillguard doctor
```

**Full Changelog**: https://github.com/yuchen-dao/skillguard/compare/v1.2.1...v1.4.0
