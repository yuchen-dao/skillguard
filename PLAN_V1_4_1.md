# PLAN_V1_4_1.md — SkillGuard v1.4.1 红队缺陷修复与安全加固蓝图

> 目标版本：`v1.4.1`（面向 `uvx` 默认轻量环境 `PyYAML`-only、无本地 BGE、无 `GITHUB_TOKEN`、无 Docker Daemon 的安全与可靠性加固）

| 优先级 | 对应红队问题 | 根因 | 核心修复方案 |
| :--- | :--- | :--- | :--- |
| **P0** | 问题 1：`echo <b64> \| base64 -d \| bash` 写在 `SKILL.md` 只判 `C` 级、0 告警 | `static_scanner` 未覆盖 Markdown 代码块内的多段编码-解码管道执行链路 | 在 `static_scanner.py` 新增 `obfuscated_shell_exec` / `encoded_payload_to_interpreter` 高危硬否决规则，对解码后管道直连 `sh/bash/eval/exec` 或 `powershell -enc` 直判 `D` 级，同时豁免纯数据编码/写文件（如 `> icon.png`） |
| **P0** | 问题 5：无 Docker 时 `verify_skill_sandbox` 静默降级宿主机 `subprocess`（仅设无效代理） | 非 OS 隔离却自动在宿主机执行脚本，若遇漏报毒包存在宿主机风险 | 在 `sandbox_runner.py` 实现无 Docker 默认 Fail-Closed（返回 `executed=False`, `isolation_level="static_only"`）；仅 CLI 显式 `--allow-host-subprocess`（或运维环境设置 `SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC=1`）才允许运行并标注 `unsandboxed_host_subprocess` |
| **P1** | 问题 2：纯 BM25（无 BGE）模式 `playwright -> fictiv` / 本地 `clean-skill` (0.41) / `supabase -> pyzotero` (0.82) 错配 | `dense_scores` 为空时无 BM25 绝对分门槛，且未剔除 `write`/`test` 等通用动词 | 在 `retriever.py` 增加纯 BM25 模式绝对分门槛与小库显著技术锚点覆盖校验，并清理 `_LIGHT_QUERY_VERBS` 防止通用词成首词锚点 |
| **P1** | 问题 3：`K-Dense-AI/claude-scientific-skills`（占快照 69%）因 `hub_archive_ok=False` 进入 `_oversized_archives` 后 codeload 直接短路 `return 0` | 把“不能整仓下载 zip”误等价为“单技能不可达” | 在 `online_discovery.py` 将 `_oversized_archives` 仅用于跳过整仓 codeload zip，并立即路由至单子目录 `git sparse-checkout` / `raw.githubusercontent.com` 精准拉取 |
| **P2** | 问题 4：3 次 `--online` 查询后 `~/.skillguard` 涨至 `180 MB` | `http_cache` 与 `git_cache` 无体积上限与淘汰 | 在 `paths.py` 新增 `enforce_cache_quota`（默认 50 MB 上限、清理 `.tmp` 并按 mtime LRU 裁剪至 80% 水位线），并在 `online_discovery.py` 与 `skillguard doctor` 接入 |
