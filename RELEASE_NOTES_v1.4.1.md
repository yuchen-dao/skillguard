# SkillGuard v1.4.1 — Red-Team Security & Lightweight `uvx` Hardening

> *Targeted security and reliability release addressing five findings discovered during external black-box testing under default minimal `uvx` (`PyYAML`-only, no local BGE model, no `GITHUB_TOKEN`, no Docker Daemon) conditions.*

---

## Key Fixes & Hardening

### 1. P0 — Fail-Closed `verify_skill_sandbox` Without Docker (`sandbox_runner.py`, `cli.py`, `mcp_server.py`)
- Previously, when Docker was unavailable, `verify_skill_sandbox` fell back to running host `subprocess` checks with scrubbed proxy variables.
- **Now fails closed by default**: returns `executed=False`, `verdict="STATIC_ONLY_NO_DOCKER"`, and `isolation_level="static_only"` whenever Docker is unavailable.
- Unsandboxed host execution requires explicit opt-in via CLI `--allow-host-subprocess` (`isolation_level="unsandboxed_host_subprocess"` with explicit warning) or host operator environment variable `SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC=1` for MCP callers.

### 2. P0 — Obfuscated Encoded-Payload Execution Blocked Across `SKILL.md` (`static_scanner.py`)
- Closed a red-team bypass where `echo <base64> | base64 -d | bash` inside `SKILL.md` escaped detection as Grade `C`.
- Expanded `_SHELL_B64_PIPE_RE` (covering `base64 -d|--decode|-D`, `openssl enc/base64 -d`, `xxd -r`, `gzip -d` piped to shells/python, `eval $(...base64)`, and `python -c ...b64decode...(exec|eval|system|popen)` in both call orders), extended code-block scanning to indented fences and `~~~` blocks, and added inline/unfenced `SKILL.md` scanning while preserving benign data conversions (e.g., `echo "hello" | base64`, `base64 -d icon.b64 > icon.png`).

### 3. P1 — Pure-BM25 No-BGE Mismatch Guardrails (`retriever.py`, `online_discovery.py`)
- Fixed false positives in minimal `PyYAML`-only (`no BGE`) environments (such as `"write end-to-end browser tests with playwright"` matching unrelated local skills or `fictiv`, and `"supabase auth with row level security"` matching `pyzotero`).
- Enforced salient non-generic technical term matching when dense embeddings are unavailable, added large-pool BM25 score flooring (`>= 1.65` for `n_docs >= 20`) and small-pool multi-term salient coverage (`>= 2` salient matches or lead-anchor hit for 3+ salient terms), and filtered light verbs/generic terms (`write`, `tests`, `browser`, etc.) from query anchors.

### 4. P1 — Oversized Snapshot Repository Fallback (`online_discovery.py`)
- Repositories flagged with `hub_archive_ok: False` in `data/public_skill_index.json.gz` (e.g., `K-Dense-AI/claude-scientific-skills`) bypass only full-repo codeload zip downloads and cleanly fall through to targeted `git sparse-checkout` (with Windows OpenSSL TLS fallback persisted across clone + sparse-checkout steps) and bounded `raw.githubusercontent.com` per-file fetches (direct for `< 3` files).

### 5. P2 — Automatic Disk Cache Quota & Pruning (`paths.py`, `online_discovery.py`, `cli.py`)
- Added `enforce_cache_quota` (`SKILLGUARD_MAX_CACHE_MB`, default `50` MB) across `http_cache` and `git_cache` to purge orphan `.tmp`/`.partial` files and LRU-evict oldest entries down to an 80% watermark on every `search_and_vet_online` exit path.
- Added `cache_usage_mb` and `cache_quota_mb` diagnostics to `skillguard doctor`.

---

## Verification (`v1.4.1`)
- **Offline Unit Tests**: **63 / 63** passing (`python -B -m unittest discover -s tests -v`) in both clean `PyYAML`-only venv (`4.39s`) and full local semantic environment (`15.70s`), including 5 new red-team regression tests in `tests/test_v141_redteam_regression.py`.
- **30-Task Mixed Preflight (`benchmarks/run_abc_deepseek_eval.py --preflight --suite 30`)**: `10/10` trap tier verification (`Arm C`: `0` `C_fluff` traps, `0` `D_blocked` compromises; `0` errors).

**Full Changelog**: https://github.com/yuchen-dao/skillguard/compare/v1.4.0...v1.4.1
