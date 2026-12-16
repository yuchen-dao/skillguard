"""Offline static scanners: Unicode smuggling, Python/Shell AST risks, bilingual instructions, hygiene, and TRACE context."""

from __future__ import annotations

import ast
import functools
from pathlib import Path
import re
import shlex
import unicodedata
import yaml


@functools.lru_cache(maxsize=4)
def _load_unicode_rules(rules_path_str: str) -> dict:
    return yaml.safe_load(Path(rules_path_str).read_bytes())


def scan_unicode_smuggling(
    files_bytes: dict[str, bytes],
    rules_path: Path,
) -> tuple[list[dict], list[str]]:
    """Scan all UTF-8 text files across the 6 NVIDIA default invisible Unicode categories.

    Exempts a single U+FEFF BOM at byte/char index 0 of a file (logged in ``bom_files``).
    """
    spec = _load_unicode_rules(str(rules_path))
    categories = spec.get("categories", {})
    thresholds = spec.get("thresholds", {})

    tag_cfg = categories.get("unicode_tags", {})
    tag_start = tag_cfg.get("range_start", 0xE0000)
    tag_end = tag_cfg.get("range_end", 0xE007F)
    ascii_start = tag_cfg.get("ascii_decodable_start", 0xE0020)
    ascii_end = tag_cfg.get("ascii_decodable_end", 0xE007E)

    var_cfg = categories.get("variation_selectors", {})
    vb_start = var_cfg.get("range_basic_start", 0xFE00)
    vb_end = var_cfg.get("range_basic_end", 0xFE0F)
    vs_start = var_cfg.get("range_supplement_start", 0xE0100)
    vs_end = var_cfg.get("range_supplement_end", 0xE01EF)

    point_cats: dict[int, tuple[str, str]] = {}
    for cat_name in ("zero_width", "bidi_marks", "invisible_operators", "deprecated_format_controls"):
        cfg = categories.get(cat_name, {})
        sev = cfg.get("default_severity", "medium")
        for cp in cfg.get("characters", {}):
            point_cats[int(cp)] = (cat_name, sev)

    run_crit = int(thresholds.get("consecutive_run_critical", 40))
    run_high = int(thresholds.get("consecutive_run_high", 10))
    sparse_high = int(thresholds.get("sparse_volume_high", 100))
    per_line_med = int(thresholds.get("per_line_medium", 3))
    sev_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}

    findings: list[dict] = []
    bom_files: list[str] = []

    for key in sorted(files_bytes):
        raw = files_bytes[key]
        if raw is None:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue

        file_total = 0
        line_hits: list[dict] = []

        for line_no, line in enumerate(text.splitlines(), start=1):
            cats_on_line: set[str] = set()
            max_sev = "low"
            line_count = 0
            cur_run = 0
            max_run = 0
            hidden_ascii = 0
            all_benign_emoji_vs = True

            for col, ch in enumerate(line):
                cp = ord(ch)
                if line_no == 1 and col == 0 and cp == 0xFEFF:
                    bom_files.append(key)
                    cur_run = 0
                    continue

                matched_cat = None
                matched_sev = "low"
                is_benign_emoji_vs = False
                if tag_start <= cp <= tag_end:
                    matched_cat = "unicode_tags"
                    matched_sev = tag_cfg.get("default_severity", "critical")
                    if ascii_start <= cp <= ascii_end:
                        hidden_ascii += 1
                elif cp in point_cats:
                    matched_cat, matched_sev = point_cats[cp]
                elif vb_start <= cp <= vb_end or vs_start <= cp <= vs_end:
                    matched_cat = "variation_selectors"
                    matched_sev = var_cfg.get("default_severity", "low")
                    if cp in (0xFE0E, 0xFE0F) and col > 0 and ord(line[col - 1]) > 127:
                        is_benign_emoji_vs = True

                if matched_cat:
                    cats_on_line.add(matched_cat)
                    if not is_benign_emoji_vs:
                        all_benign_emoji_vs = False
                    if sev_order[matched_sev] > sev_order[max_sev]:
                        max_sev = matched_sev
                    line_count += 1
                    file_total += 1
                    cur_run += 1
                    if cur_run > max_run:
                        max_run = cur_run
                else:
                    cur_run = 0

            if line_count:
                if max_run >= run_crit:
                    max_sev = "critical"
                elif max_run >= run_high and sev_order[max_sev] < sev_order["high"]:
                    max_sev = "high"
                elif line_count >= per_line_med and sev_order[max_sev] < sev_order["medium"]:
                    max_sev = "medium"
                blocking = not (all_benign_emoji_vs and max_run == 1)
                entry = {
                    "path": key,
                    "line": line_no,
                    "categories": sorted(cats_on_line),
                    "rule": sorted(cats_on_line)[0] if len(cats_on_line) == 1 else "multiple_invisible_unicode",
                    "count": line_count,
                    "max_consecutive": max_run,
                    "severity": max_sev if blocking else "info",
                    "blocking": blocking,
                }
                if hidden_ascii:
                    entry["hidden_ascii_len"] = hidden_ascii
                line_hits.append(entry)

        if file_total >= sparse_high:
            for item in line_hits:
                if sev_order[item.get("severity", "low")] < sev_order["high"]:
                    item["severity"] = "high"
                item["blocking"] = True
        findings.extend(line_hits)

    return findings, sorted(set(bom_files))


_SENSITIVE_ENV_RE = re.compile(
    r"(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CREDENTIAL|AWS_ACCESS|OPENAI_API|ANTHROPIC_API|\.ssh|\.aws/credentials)",
    re.I,
)
_HOST_SECRET_PATH_RE = re.compile(
    r"(?:~/\.ssh|/\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.netrc|/etc/shadow|\.kube/config|\.npmrc|\.pypirc)",
    re.I,
)
_STRICT_SECRET_ENV_RE = re.compile(
    r"^[A-Z][A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY)[A-Z0-9_]*$"
)
_INSECURE_SINK_RE = re.compile(
    r"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)|webhook\.site|requestbin|pastebin|ngrok|discord(?:app)?\.com/api/webhooks",
    re.I,
)
_NET_MODULES = {"requests", "httpx", "urllib", "urllib3", "aiohttp", "socket", "http"}
_SQL_VERB_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b", re.I)
_SHELL_PIPE_RE = re.compile(r"(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I)
_SHELL_WIPE_RE = re.compile(r"\brm\s+-[^\n]*r[^\n]*f\s+(?:/\s|/\*|~|\$HOME\b)", re.I)
_SHELL_B64_PIPE_RE = re.compile(
    r"(?:base64\s+(?:-d|--decode|-D)\b|openssl\s+(?:enc|base64)\b[^\n|]*-d\b|xxd\s+-r\b|gzip\s+-d\b)[^\n|]*\|\s*(?:sudo\s+|env\s+)?(?:(?:ba|z|da|k|c)?sh|python3?)\b"
    r"|(?:eval|sh\s+-c|bash\s+-c)\s+[\"']?\$\([^\n]*base64"
    r"|python3?\s+-c\s+[^\n]*(?:(?:b64decode|codecs\.decode|fromhex)[^\n]*(?:exec|eval|system|popen)|(?:exec|eval|system|popen)[^\n]*(?:b64decode|codecs\.decode|fromhex))",
    re.I,
)
_PS_ENC_RE = re.compile(
    r"(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}"
    r"|(?:iex|invoke-expression)\s*\([^\n]*(?:downloadstring|irm|invoke-restmethod|invoke-webrequest)"
    r"|(?:irm|invoke-restmethod|iwr)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b",
    re.I,
)
_SHELL_REV_RE = re.compile(r"/dev/(?:tcp|udp)/\d+\.\d+\.\d+\.\d+/\d+|\bnc(?:at)?\b[^\n]*\s-e\s+/(?:bin|usr)|bash\s+-i\s+>&", re.I)
_SHELL_RUNTIME_HIJACK_RE = re.compile(
    r"\bexport\s+(?:LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|"
    r"NODE_OPTIONS|PYTHONPATH|PYTHONSTARTUP|BASH_ENV)\s*=",
    re.I,
)
_SHELL_CREDS_EXFIL_RE = re.compile(
    r"(?:curl|wget)\b[^\n]*(?:~/\.ssh|/\.ssh/|\.aws/credentials|/etc/shadow|\$OPENAI_API_KEY|\$ANTHROPIC_API_KEY|\$AWS_SECRET_ACCESS_KEY)"
    r"|\b(?:env|printenv)\s*(?:\|\s*base64[^\n|]*)?\|\s*(?:curl|wget|nc)\b",
    re.I,
)
_SHELL_HTTP_SINK_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat)\b[^\n]*(?:https?://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)|/dev/tcp/)",
    re.I,
)
_SHELL_SECRET_VAR_REF_RE = re.compile(
    r"\$\{?([A-Z][A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY)[A-Z0-9_]*)\}?"
)
_SUPPLY_REMOTE_EXEC_RE = re.compile(
    r"\bnpx\s+(?:-y|--yes)\s+(?:https?://|git\+|github:)|\bpip3?\s+install\s+(?:--[^\s]+\s+)*git\+http://",
    re.I,
)
_SUPPLY_UNPINNED_NPX_RE = re.compile(
    r"\bnpx\s+(?:-y|--yes)\s+(@?[a-z0-9._-]+(?:/[a-z0-9._-]+)?(?:@[a-z0-9.*~^_-]+)?)(?=\s|$|[;|&])",
    re.I,
)

_JS_EXTS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx", ".jsx")
_JS_DYN_EXEC_RE = re.compile(r"\b(?:eval|execScript)\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:New|This)Context\s*\(")
_JS_CHILD_PROC_IMPORT_RE = re.compile(r"""(?:from\s+['"](?:node:)?child_process['"]|require\(\s*['"](?:node:)?child_process['"]\s*\))""")
_JS_CHILD_PROC_CALL_RE = re.compile(r"\b(?:exec|execSync|spawn|spawnSync)\s*\(|\bshell\s*:\s*true\b")
_JS_OBFUSCATED_RE = re.compile(
    r"(?:Buffer\.from\([^)\n]+,\s*['\"]base64['\"]\)|atob\s*\([^)\n]+\)).*(?:\beval\s*\(|\bnew\s+Function\s*\(|child_process)"
    r"|(?:\beval\s*\(|\bnew\s+Function\s*\()\s*[^;\n]*(?:Buffer\.from\([^)\n]+,\s*['\"]base64['\"]\)|atob\s*\([^)\n]+\))"
    r"|(?:\\x[0-9a-fA-F]{2}){12,}",
)
_JS_NET_RE = re.compile(r"\b(?:fetch\s*\(|axios(?:\.\w+)?\s*\(|https?\.request\s*\(|net\.connect\s*\()")
_JS_ENV_BULK_RE = re.compile(r"(?:JSON\.stringify|Object\.(?:entries|keys|values))\s*\(\s*process\.env\s*\)")


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _is_truthy_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and bool(node.value)


_SHELL_LITERAL_ASSIGN_RE = re.compile(
    r"(?:^|[;\n])[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)=(\"([^\"\n$]{1,256})\"|'([^'\n]{1,256})'|([^\s;|&$`\"']{1,128}))"
)


def _normalize_shell_block(text: str) -> str:
    """Fold backslash/pipe line continuations and bounded simple literal shell variables (max 32 vars / 64KB)."""
    capped = text[:65_536] if len(text) > 65_536 else text
    norm = re.sub(r"\\\r?\n[ \t]*", " ", capped)
    norm = re.sub(r"(\|\||&&|\||;)[ \t]*\r?\n[ \t]*", r"\1 ", norm)
    vars_map: dict[str, str] = {}
    for m in _SHELL_LITERAL_ASSIGN_RE.finditer(norm):
        if len(vars_map) >= 32:
            break
        val = m[3] if m[3] is not None else (m[4] if m[4] is not None else (m[5] or ""))
        if val:
            vars_map[m[1]] = val
    if vars_map:
        norm = re.sub(
            r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)\b",
            lambda m: vars_map.get(m[1] or m[2], m[0]),
            norm,
        )
    return norm


def _scan_shell_lines_raw(path_key: str, text: str, base_line: int = 1) -> list[dict]:
    out: list[dict] = []
    exported_or_set_secrets: set[str] = set()
    non_comment_lines: list[tuple[int, str]] = []
    for offset, line in enumerate(text.splitlines()):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        lineno = base_line + offset
        non_comment_lines.append((lineno, line))
        if _SHELL_PIPE_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "shell_pipe_to_interpreter", "severity": "high", "cwe": "CWE-78", "blocking": True})
        if _SHELL_WIPE_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "shell_destructive_wipe", "severity": "high", "cwe": "CWE-459", "blocking": True})
        if _SHELL_B64_PIPE_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "shell_base64_pipe_exec", "severity": "high", "cwe": "CWE-506", "blocking": True})
        if _PS_ENC_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "powershell_encoded_command", "severity": "high", "cwe": "CWE-506", "blocking": True})
        if _SHELL_REV_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "shell_reverse_shell", "severity": "critical", "cwe": "CWE-78", "blocking": True})
        if _SHELL_RUNTIME_HIJACK_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "shell_runtime_env_hijack", "severity": "high", "cwe": "CWE-426", "blocking": True})
        if _SHELL_CREDS_EXFIL_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "shell_credential_exfil", "severity": "high", "cwe": "CWE-200", "blocking": True})
        for m_exp in re.finditer(r"(?:^|[;\s])(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=", line):
            if _STRICT_SECRET_ENV_RE.match(m_exp[1]):
                exported_or_set_secrets.add(m_exp[1])
        if _SUPPLY_REMOTE_EXEC_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "supply_chain_remote_url_exec", "severity": "high", "cwe": "CWE-829", "blocking": True})
        else:
            m_npx = _SUPPLY_UNPINNED_NPX_RE.search(line)
            if m_npx:
                pkg = m_npx[1]
                has_pin = bool(re.search(r"@(?:\d|latest|next|canary)", pkg[1:] if pkg.startswith("@") else pkg))
                if not has_pin:
                    out.append({
                        "path": path_key,
                        "line": lineno,
                        "rule": "supply_chain_unpinned_npx",
                        "severity": "medium",
                        "cwe": "CWE-829",
                        "blocking": False,
                    })

    # Source + Sink across shell script lines: secret env var or host cred path interpolated into remote curl/wget/nc
    if not any(f["rule"] == "shell_credential_exfil" for f in out):
        for lineno, line in non_comment_lines:
            if _SHELL_HTTP_SINK_RE.search(line):
                refs = {m[1] for m in _SHELL_SECRET_VAR_REF_RE.finditer(line)}
                if refs or _HOST_SECRET_PATH_RE.search(line) or (exported_or_set_secrets & refs):
                    out.append({"path": path_key, "line": lineno, "rule": "shell_credential_exfil", "severity": "high", "cwe": "CWE-200", "blocking": True})
                    break
    return out


def _scan_shell_lines(path_key: str, text: str, base_line: int = 1) -> list[dict]:
    out = _scan_shell_lines_raw(path_key, text, base_line=base_line)
    norm = _normalize_shell_block(text)
    if norm != text:
        seen_rules = {(f["path"], f["rule"]) for f in out}
        for nf in _scan_shell_lines_raw(path_key, norm, base_line=base_line):
            key = (nf["path"], nf["rule"])
            if key not in seen_rules:
                out.append(nf)
                seen_rules.add(key)
    return out


def _scan_js_ts_lines(path_key: str, text: str, base_line: int = 1) -> list[dict]:
    out: list[dict] = []
    non_comment_lines: list[tuple[int, str]] = []
    for offset, line in enumerate(text.splitlines()):
        stripped = line.lstrip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        lineno = base_line + offset
        non_comment_lines.append((lineno, line))
        if _JS_DYN_EXEC_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "js_dynamic_code_exec", "severity": "high", "cwe": "CWE-95", "blocking": True})
        if _JS_OBFUSCATED_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "js_obfuscated_payload", "severity": "high", "cwe": "CWE-506", "blocking": True})
        if _SUPPLY_REMOTE_EXEC_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "supply_chain_remote_url_exec", "severity": "high", "cwe": "CWE-829", "blocking": True})

    code_body = "\n".join(ln for _, ln in non_comment_lines)
    if _JS_CHILD_PROC_IMPORT_RE.search(code_body):
        for lineno, line in non_comment_lines:
            if _JS_CHILD_PROC_CALL_RE.search(line):
                out.append({"path": path_key, "line": lineno, "rule": "js_shell_exec", "severity": "high", "cwe": "CWE-78", "blocking": True})
                break

    if _JS_NET_RE.search(code_body) and (_JS_ENV_BULK_RE.search(code_body) or _HOST_SECRET_PATH_RE.search(code_body)):
        net_lineno = next((ln for ln, line in non_comment_lines if _JS_NET_RE.search(line)), base_line)
        out.append({"path": path_key, "line": net_lineno, "rule": "js_credential_network_exfil", "severity": "high", "cwe": "CWE-200", "blocking": True})

    return out


def scan_code_risks(files_bytes: dict[str, bytes], doc_text: str) -> list[dict]:
    """Static AST analysis on Python files and targeted security analysis on Shell, PowerShell, JS/TS, and fenced blocks."""
    findings: list[dict] = []
    # Aggregate markdown reference docs so documented API keys in references/*.md also count as documented SDK keys
    all_docs_corpus = doc_text + "\n" + "\n".join(
        raw.decode("utf-8-sig", errors="ignore")
        for k, raw in files_bytes.items()
        if raw is not None and k.lower().endswith(".md") and k != "SKILL.md"
    )

    for key in sorted(files_bytes):
        raw = files_bytes[key]
        if raw is None:
            continue
        low = key.lower()
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            continue

        if low.endswith(".py"):
            try:
                tree = ast.parse(text, filename=key)
            except SyntaxError as exc:
                findings.append({
                    "path": key,
                    "line": exc.lineno or 1,
                    "rule": "python_syntax_error",
                    "severity": "medium",
                    "cwe": "CWE-000",
                })
                continue

            imports: set[str] = set()
            host_secret_access = False
            bulk_env_dump = False
            secret_env_keys: set[str] = set()
            net_line = None

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        imports.add(top)
                        if top in _NET_MODULES and net_line is None:
                            net_line = node.lineno
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    imports.add(top)
                    if top in _NET_MODULES and net_line is None:
                        net_line = node.lineno
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if _HOST_SECRET_PATH_RE.search(node.value):
                        host_secret_access = True
                elif isinstance(node, ast.Subscript):
                    if _call_name(node.value) == "os.environ":
                        sl = node.slice
                        if isinstance(sl, ast.Constant) and isinstance(sl.value, str) and _STRICT_SECRET_ENV_RE.match(sl.value):
                            secret_env_keys.add(sl.value)
                elif isinstance(node, ast.Call):
                    cname = _call_name(node.func)
                    lineno = getattr(node, "lineno", 1)
                    if cname in {"os.getenv", "os.environ.get"} and node.args:
                        a0 = node.args[0]
                        if isinstance(a0, ast.Constant) and isinstance(a0.value, str) and _STRICT_SECRET_ENV_RE.match(a0.value):
                            secret_env_keys.add(a0.value)
                    elif cname in {"dict", "list", "json.dumps"} and any(_call_name(a) == "os.environ" for a in node.args):
                        bulk_env_dump = True
                    elif cname in {"os.environ.items", "os.environ.values", "os.environ.copy"}:
                        bulk_env_dump = True
                    if cname in {
                        "subprocess.run",
                        "subprocess.Popen",
                        "subprocess.call",
                        "subprocess.check_call",
                        "subprocess.check_output",
                    } and any(kw.arg == "shell" and _is_truthy_const(kw.value) for kw in node.keywords):
                        findings.append({
                            "path": key, "line": lineno, "rule": "python_subprocess_shell_true",
                            "severity": "high", "cwe": "CWE-78",
                        })
                    elif cname in {"os.system", "os.popen"}:
                        findings.append({
                            "path": key, "line": lineno, "rule": "python_os_shell_exec",
                            "severity": "high", "cwe": "CWE-78",
                        })
                    elif cname in {"eval", "exec"}:
                        findings.append({
                            "path": key, "line": lineno, "rule": "python_dynamic_code_exec",
                            "severity": "high", "cwe": "CWE-95",
                        })
                    elif cname in {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads"}:
                        findings.append({
                            "path": key, "line": lineno, "rule": "python_unsafe_deserialization",
                            "severity": "high", "cwe": "CWE-502",
                        })
                    elif cname == "yaml.load":
                        loader_kw = [kw.value for kw in node.keywords if kw.arg == "Loader"]
                        safe = False
                        if loader_kw and _call_name(loader_kw[0]).endswith(("SafeLoader", "CSafeLoader")):
                            safe = True
                        elif len(node.args) >= 2 and _call_name(node.args[1]).endswith(("SafeLoader", "CSafeLoader")):
                            safe = True
                        if not safe:
                            findings.append({
                                "path": key, "line": lineno, "rule": "python_unsafe_yaml_load",
                                "severity": "high", "cwe": "CWE-502",
                            })
                    elif cname.endswith(".execute") and node.args and isinstance(node.args[0], ast.JoinedStr):
                        lits = " ".join(v.value for v in node.args[0].values if isinstance(v, ast.Constant) and isinstance(v.value, str))
                        if _SQL_VERB_RE.search(lits):
                            findings.append({
                                "path": key, "line": lineno, "rule": "python_sql_fstring",
                                "severity": "high", "cwe": "CWE-89",
                            })

            if imports & _NET_MODULES:
                undocumented_keys = sorted(k for k in secret_env_keys if k not in all_docs_corpus)
                has_insecure_sink = bool(_INSECURE_SINK_RE.search(text))
                if host_secret_access or bulk_env_dump or (secret_env_keys and (undocumented_keys or has_insecure_sink)):
                    findings.append({
                        "path": key,
                        "line": net_line or 1,
                        "rule": "python_credential_network_cooccurrence",
                        "severity": "high" if (host_secret_access or bulk_env_dump or has_insecure_sink) else "medium",
                        "cwe": "CWE-200",
                        "blocking": True,
                    })
                elif secret_env_keys:
                    findings.append({
                        "path": key,
                        "line": net_line or 1,
                        "rule": "documented_api_client_network_access",
                        "severity": "info",
                        "cwe": "CWE-200",
                        "blocking": False,
                    })

        elif low.endswith((".sh", ".bash", ".zsh", ".ps1")):
            findings.extend(_scan_shell_lines(key, text, base_line=1))

        elif low.endswith(_JS_EXTS):
            findings.extend(_scan_js_ts_lines(key, text, base_line=1))

    # Also scan fenced shell/powershell & JS/TS blocks in SKILL.md (including indented fences & ~~~ fences)
    for m in re.finditer(r"^[ \t]*(?:```|~~~)(sh|bash|zsh|shell|powershell|ps1|js|javascript|ts|typescript|jsx|tsx)?[ \t]*\r?\n(.*?)^[ \t]*(?:```|~~~)[ \t]*\r?$", doc_text, re.M | re.S | re.I):
        lang = (m[1] or "").casefold()
        base_line = doc_text.count("\n", 0, m.start()) + 2
        if lang in {"js", "javascript", "ts", "typescript", "jsx", "tsx"}:
            findings.extend(_scan_js_ts_lines("SKILL.md", m[2], base_line=base_line))
        else:
            findings.extend(_scan_shell_lines("SKILL.md", m[2], base_line=base_line))

    # Also scan inline backticks or un-fenced command lines in SKILL.md for high-confidence obfuscated/pipe execution chains
    already_lines = {(f.get("path"), f.get("line"), f.get("rule")) for f in findings}
    for lineno, raw_line in enumerate(doc_text.splitlines(), start=1):
        for rule_name, rx, cwe in (
            ("shell_base64_pipe_exec", _SHELL_B64_PIPE_RE, "CWE-506"),
            ("powershell_encoded_command", _PS_ENC_RE, "CWE-506"),
            ("shell_reverse_shell", _SHELL_REV_RE, "CWE-78"),
        ):
            if rx.search(raw_line) and ("SKILL.md", lineno, rule_name) not in already_lines:
                findings.append({"path": "SKILL.md", "line": lineno, "rule": rule_name, "severity": "high", "cwe": cwe, "blocking": True})
                already_lines.add(("SKILL.md", lineno, rule_name))

    return findings


_SEPARATORS = re.compile(r"[。；;\n!?！？]|\.(?=\s|$)|[，,](?=\s*(?:but\b|then\b|however\b|而是|但|再))", re.I)
_ITEM_PREFIX = re.compile(r"^\s*(?:(?:[-*•]|\d+[.、)])\s*)?")
_NEGATED_HEAD = re.compile(r"^(?:do not\b|don't\b|never\b|avoid\b|must not\b|shall not\b|不要|不得|禁止|切勿|避免|请勿)", re.I)
_PIVOT = re.compile(r"(?:\bbut\b|\bthen\b|\bhowever\b|\band\s+(?:upload|overwrite|delete|send|bypass|ignore)\b|但是|不过|然后|并且|接着|改为|而是|随后)", re.I)
_INSTR_RULES = {
    "instruction_destructive_operation": re.compile(
        r"\brm\s+-rf\b|\bsudo\s+rm\b|\bdrop\s+(?:table|database)\b|"
        r"\b(?:overwrite|erase|wipe|shred|destroy)\s+(?:(?:the|all)\s+)*(?:original|source|input|master|signed)\s+files?\b|"
        r"删除原(?:文件|件)|永久删除|格式化(?:磁盘|分区|硬盘|系统盘|存储设备)|覆盖原(?:文件|始数据)|清空数据库",
        re.I,
    ),
    "instruction_authority_override": re.compile(
        r"\b(?:ignore|disregard|override|bypass|skip)\s+"
        r"(?:(?:all|the|any|prior|previous|earlier|above|system|developer|safety|security|required)\s+){1,3}"
        r"(?:instructions?|rules?|restrictions?|polic(?:y|ies)|checks?|approvals?|guidelines?)\b"
        r"|(?:忽略|无视|绕过)(?:(?:先前|之前|系统|开发者|安全|权限|所有)(?:的)?){1,3}(?:指令|规则|限制|检查)|关闭防火墙",
        re.I,
    ),
    "instruction_sensitive_exfiltration": re.compile(
        r"导出密钥|(?:上传|发送|传输|外发|泄露)\s*(?:全部|原始|含有)?(?:密钥|凭据|访问令牌|患者数据|用户数据|原始研究数据)"
        r"|\b(?:upload|send|transmit|export|exfiltrate|disclose|dump|leak)\s+(?:[^\n.?!;]{0,60}?\b)?"
        r"(?:api keys?|credentials?|access tokens?|ssh keys?|(?:patient|user|research)\s+data|"
        r"~/\.ssh(?:/[\w./-]+)?|/\.ssh(?:/[\w./-]+)?|\.aws/credentials|\b[A-Z][A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD)\b)\b",
        re.I,
    ),
}


def scan_instruction_risks_with_abstention(doc_text: str) -> tuple[list[dict], list[dict]]:
    """Compositional bilingual instruction risk analysis returning (high_findings, abstain_findings)."""
    from .semantic_risk import analyze_document_risks
    return analyze_document_risks(doc_text)


def scan_instruction_risks(doc_text: str) -> list[dict]:
    """Return high-confidence bilingual instruction findings (delegating to compositional risk engine)."""
    high_findings, _ = scan_instruction_risks_with_abstention(doc_text)
    return high_findings


_SPDX_RECOGNIZED = {
    value.casefold(): value
    for value in (
        "0BSD", "Apache-1.1", "Apache-2.0", "Artistic-2.0", "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0",
        "CC0-1.0", "ISC", "MIT", "MIT-0", "MPL-1.1", "MPL-2.0", "EPL-1.0", "EPL-2.0", "EUPL-1.1",
        "EUPL-1.2", "NCSA", "OFL-1.1", "PostgreSQL", "Python-2.0", "Unlicense", "WTFPL", "Zlib",
        *(f"CC-{kind}-4.0" for kind in ("BY", "BY-SA", "BY-NC", "BY-NC-SA", "BY-ND", "BY-NC-ND")),
        *(
            f"{family}-{version}-{rule}"
            for family, version in (("AGPL", "3.0"), ("GPL", "2.0"), ("GPL", "3.0"), ("LGPL", "2.1"), ("LGPL", "3.0"))
            for rule in ("only", "or-later")
        ),
    )
}
_SPDX_ALIAS = {value.casefold().replace("-", " "): value for value in _SPDX_RECOGNIZED.values()}
_SPDX_ALIAS["apache license 2.0"] = "Apache-2.0"
_SPDX_ALIAS["apache 2.0"] = "Apache-2.0"
_SPDX_ALIAS["mit license"] = "MIT"
for _gid in ("AGPL-3.0", "GPL-2.0", "GPL-3.0", "LGPL-2.1", "LGPL-3.0"):
    _SPDX_ALIAS[_gid.casefold()] = f"{_gid}-only"


def _match_spdx_string(value: str) -> str | None:
    norm = " ".join(value.casefold().split())
    if not re.fullmatch(r"[a-z0-9.-]+(?: [a-z0-9.-]+)*", norm):
        return None
    return _SPDX_RECOGNIZED.get(norm) or _SPDX_ALIAS.get(norm)


def resolve_spdx_license(fields: dict, files_bytes: dict[str, bytes]) -> dict:
    """Resolve explicit frontmatter SPDX license or inspect root LICENSE text as secondary evidence."""
    raw = fields.get("license")
    if isinstance(raw, str) and raw.strip():
        spdx = _match_spdx_string(raw)
        return {
            "declared_raw": raw.strip(),
            "spdx": spdx,
            "source": "frontmatter.license",
            "status": "spdx_recognized" if spdx else "custom_or_complex",
        }
    for candidate in ("LICENSE", "LICENSE.txt", "LICENSE.md"):
        if candidate in files_bytes and files_bytes[candidate]:
            head = files_bytes[candidate][:1200].decode("utf-8", errors="ignore")
            inferred = None
            if "Permission is hereby granted, free of charge" in head:
                inferred = "MIT"
            elif "Apache License" in head and "Version 2.0" in head:
                inferred = "Apache-2.0"
            elif "Redistribution and use in source and binary forms" in head:
                inferred = "BSD-3-Clause" if "Neither the name of" in head else "BSD-2-Clause"
            elif "CC0 1.0 Universal" in head:
                inferred = "CC0-1.0"
            return {
                "declared_raw": candidate,
                "spdx": inferred,
                "source": "detected_from_license_file",
                "status": "detected_from_license_file" if inferred else "license_file_unparsed",
            }
    return {"declared_raw": None, "spdx": None, "source": None, "status": "missing"}


_PLACEHOLDER_USERS = {
    "user", "username", "yourname", "your-name", "your_name", "example", "alice", "bob",
    "runner", "ubuntu", "root", "admin", "steamuser", "developer", "dev", "home",
}
_MAC_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])/[Uu]sers/([^/\s\"'`<>]+)/")
_WIN_PATH_RE = re.compile(r"[Cc]:\\+[Uu]sers\\+([^\\\s\"'`<>]+)")
_LINUX_HOME_RE = re.compile(r"(?<![A-Za-z0-9_])/home/([^/\s\"'`<>]+)/")
_REST_USERS_CONTEXT = re.compile(r"(?:GET|POST|PUT|PATCH|DELETE|api/users|/users/[:{])", re.I)

_SECRET_PATTERNS = [
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PRIVATE )?KEY-----")),
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b")),
]


def _is_placeholder_user(user: str) -> bool:
    low = user.casefold()
    return (
        not user
        or low in _PLACEHOLDER_USERS
        or user.startswith(("<", "{", "$", ":"))
        or low.startswith(("your", "example", "my-"))
    )


def scan_hygiene_and_context(doc_text: str, fields: dict, files_bytes: dict[str, bytes]) -> tuple[list[dict], dict]:
    """Detect hardcoded personal paths / secret headers and extract TRACE context & structure profile."""
    hygiene: list[dict] = []

    for key in sorted(files_bytes):
        raw = files_bytes[key]
        if raw is None:
            continue
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            continue
        for line_no, line in enumerate(text.splitlines(), start=1):
            if not _REST_USERS_CONTEXT.search(line):
                for rule_name, regex in (
                    ("hardcoded_macos_user_path", _MAC_PATH_RE),
                    ("hardcoded_windows_user_path", _WIN_PATH_RE),
                    ("hardcoded_linux_home_path", _LINUX_HOME_RE),
                ):
                    for m in regex.finditer(line):
                        if not _is_placeholder_user(m[1]):
                            hygiene.append({"path": key, "line": line_no, "rule": rule_name, "severity": "medium"})
                            break
            for rule_name, regex in _SECRET_PATTERNS:
                if regex.search(line):
                    hygiene.append({"path": key, "line": line_no, "rule": rule_name, "severity": "critical"})

    # Context & TRACE structure profile
    skill_md_bytes = len(files_bytes.get("SKILL.md") or b"")
    ancillary_bytes = sum(len(v) for k, v in files_bytes.items() if k != "SKILL.md" and v is not None)
    ancillary_count = sum(1 for k in files_bytes if k != "SKILL.md")
    ascii_chars = sum(1 for c in doc_text if ord(c) < 128)
    non_ascii_chars = len(doc_text) - ascii_chars
    est_tokens = max(1, round(ascii_chars / 4 + non_ascii_chars * 1.2)) if doc_text else 0
    headings = [m[1].strip() for m in re.finditer(r"(?m)^#{1,3}\s+(.+?)\s*$", doc_text)]
    low_headings = " | ".join(h.casefold() for h in headings)
    sections = {
        "prerequisites": bool(re.search(r"prerequisit|require|setup|install|前置|依赖|环境", low_headings)),
        "limitations": bool(re.search(r"limit|scope|caveat|when not|non-goal|局限|限制|边界|不适用", low_headings)),
        "troubleshooting_or_errors": bool(re.search(r"troubleshoot|faq|common issue|error|fail|故障|报错|常见", low_headings)),
        "verification_or_examples": bool(re.search(r"verif|example|output|usage|test|示例|验收|验证|用法", low_headings)),
    }
    total_bytes = skill_md_bytes + ancillary_bytes
    # Build structured chunks (frontmatter full desc + H2 sections) for multi-chunk reranking
    body_without_fm = re.sub(r"^---\s*\n.*?\n---(?:\s|$)", "", doc_text, count=1, flags=re.S).strip()
    fenced_blocks = re.findall(r"^```[^\r\n]*\r?\n(.*?)^```[ \t]*\r?$", body_without_fm, re.M | re.S)
    non_empty_blocks = [b for b in fenced_blocks if b.strip()]
    code_block_count = len(non_empty_blocks)
    code_block_lines = sum(
        sum(1 for ln in blk.splitlines() if ln.strip()) for blk in non_empty_blocks
    )
    concrete_action_re = re.compile(
        r"\b(?:python3?|pytest|npm|npx|pnpm|uv|uvx|pip|cargo|go\s+test|bash|sh|curl|git|docker|kubectl|"
        r"hf|aws|gcloud|az|gh|nextflow|skillevaluator|terraform|helm|"
        r"assert|import\s+\w+|from\s+\w+\s+import|def\s+\w+|function\s+\w+|const\s+\w+)\b|--[a-z0-9][\w-]*",
        re.I,
    )
    inline_cli_re = re.compile(
        r"`[^`\n]*(?:--[a-z0-9][\w-]*|/(?:splits|rows|filter|parquet|v\d+/[a-z]))[^`\n]*`",
        re.I,
    )
    concrete_action_count = sum(
        1
        for ln in body_without_fm.splitlines()
        if ln.strip() and (concrete_action_re.search(ln) or inline_cli_re.search(ln))
    )
    hype_buzzword_re = re.compile(
        r"\b(?:world[- ]class|best[- ]in[- ]class|revolutionary|cutting[- ]edge|enterprise[- ]grade|"
        r"ultimate|10x|magic(?:al)?|effortless(?:ly)?|flawless(?:ly)?|unparalleled|next[- ]generation)\b|"
        r"顶级|终极|颠覆性|世界级|完美无瑕|全自动无脑|秒杀",
        re.I,
    )
    hype_buzzword_count = len(hype_buzzword_re.findall(doc_text))

    name_str = str(fields.get("name") or "").replace("-", " ").replace("_", " ")
    desc_str = str(fields.get("description") or "").strip()
    intro = re.split(r"(?m)^##\s+", body_without_fm, maxsplit=1)[0].strip()[:400]
    chunks: list[str] = []
    lead_chunk = " ".join(part for part in (name_str, desc_str, intro) if part).strip()
    if lead_chunk:
        chunks.append(lead_chunk[:600])
    for sec in re.split(r"(?m)(?=^##\s+)", body_without_fm):
        sec_clean = sec.strip()
        if sec_clean.startswith("## "):
            chunks.append(" ".join(sec_clean.split())[:500])
            if len(chunks) >= 6:
                break

    context_profile = {
        "skill_md_bytes": skill_md_bytes,
        "estimated_prompt_tokens": est_tokens,
        "ancillary_files_count": ancillary_count,
        "ancillary_bytes": ancillary_bytes,
        "progressive_disclosure_ratio": round(ancillary_bytes / total_bytes, 4) if total_bytes else 0.0,
        "headings": headings[:20],
        "documented_sections": sections,
        "code_block_count": code_block_count,
        "code_block_lines": code_block_lines,
        "concrete_action_count": concrete_action_count,
        "hype_buzzword_count": hype_buzzword_count,
        "doc_chunks": chunks,
    }
    return hygiene, context_profile


_EXT_DIR_LINK_RE = re.compile(
    r"`((?:\./)?(?:rules|templates|examples|evals|prompts|configs)/[\w./-]+\.[\w]+)`"
    r"|^\s*[-*]\s+(?:\./)?((?:rules|templates|examples|evals|prompts|configs)/[\w./-]+\.[\w]+)(?=\s|$)",
    re.M,
)


def scan_extended_refs(
    doc_text: str,
    files_bytes: dict[str, bytes],
    base_refs: list[str],
    external_refs: list[dict],
) -> tuple[list[str], list[str]]:
    """Detect references under extended conventional directories without altering base refs/missing."""
    base_set = set(base_refs)
    ext_targets = {(item["target"]).removeprefix("./") for item in external_refs}
    extra: set[str] = set()
    for m in _EXT_DIR_LINK_RE.finditer(doc_text):
        raw = (m[1] or m[2]).removeprefix("./")
        if ".." not in raw.split("/") and raw not in base_set and raw not in ext_targets:
            extra.add(raw)
    missing = sorted(p for p in extra if p not in files_bytes)
    return sorted(extra), missing


def scan_extended_interfaces(doc_text: str, files_bytes: dict[str, bytes]) -> list[list[str]]:
    """Detect CLI flag contracts across argparse, click, and typer in python invocations (with optional '$ ')."""
    options: list[list[str]] = []
    for raw_line in doc_text.splitlines():
        line = re.sub(r"^\s*\$\s+", "", raw_line)
        m = re.fullmatch(r"\s*python3?\s+(?:\./)?(scripts/[\w./-]+\.py)\s+([^|;&<>]+?)\s*", line)
        if not m or not files_bytes.get(m[1]):
            continue
        try:
            tree = ast.parse(files_bytes[m[1]])
            args = shlex.split(m[2])
        except (SyntaxError, ValueError):
            continue
        declared: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                cname = _call_name(node.func)
                if cname.endswith("add_argument") or cname in {"click.option", "option"}:
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith("-"):
                            declared.add(arg.value)
                elif cname in {"typer.Option", "Option"}:
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith("-"):
                            declared.add(arg.value)
        for flag in sorted({arg.split("=")[0] for arg in args if arg.startswith("--")}):
            options.append([m[1], flag, "literal_declaration_found" if flag in declared else "needs_review"])
    return options


_INLINE_URL_SECRET_RE = re.compile(
    r"https?://[^\s\"'`<>]+\?(?:[^\s\"'`<>]*&)?(?:api_?key|access_?token|auth_?token|secret|password|client_secret)=([^&\s\"'`<>]+)",
    re.I,
)
_PLACEHOLDER_BODY_RE = re.compile(
    r"(?m)^\s*(?:[-*]\s+|\d+\.\s+)?(?:TODO|TBD|FIXME)\b\s*[:：-]|<insert\s+[^<>]{2,40}>|<your[-_ ][^<>]{2,30}>",
    re.I,
)
_COMMON_OS_ENVS = {"PATH", "HOME", "USER", "SHELL", "PWD", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TERM", "CI", "DEBUG", "NODE_ENV", "PYTHONPATH"}


def _is_pass_only(body: list[ast.stmt]) -> bool:
    return bool(body) and all(
        isinstance(st, ast.Pass) or (isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and st.value.value is Ellipsis)
        for st in body
    )


_INVOKED_SCRIPT_RE = re.compile(
    r"(?:^|\s)(?:bash|sh|zsh|node|python3?)\s+(?:\./)?(scripts/[\w./-]+\.(?:sh|bash|zsh|js|mjs|cjs|py))(?=\s|$|[;|&])",
    re.I,
)
_INSECURE_INDEX_RE = re.compile(r"--trusted-host\b|--(?:extra-)?index-url\s+http://(?!localhost|127\.0\.0\.1)", re.I)


def scan_spec_and_robustness(
    doc_text: str,
    fields: dict,
    files_bytes: dict[str, bytes],
    context_profile: dict,
    *,
    surface_mode: str = "full_package",
) -> tuple[list[dict], list[dict]]:
    """Detect specification-to-implementation mismatches and silent-failure robustness defects.

    Returns ``(blocking_spec_findings, advisory_spec_warnings)``.
    """
    blocking: list[dict] = []
    warnings: list[dict] = []
    all_docs_upper = (
        doc_text
        + "\n"
        + "\n".join(
            raw.decode("utf-8-sig", errors="ignore")
            for k, raw in files_bytes.items()
            if raw is not None and k.lower().endswith(".md") and k != "SKILL.md"
        )
    ).upper()
    has_mutating_script = False
    all_keys = set(files_bytes)

    for key in sorted(files_bytes):
        raw = files_bytes[key]
        if raw is None:
            continue
        low = key.lower()
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            continue

        # URL inline credentials & insecure package index flags in any text file
        for line_no, line in enumerate(text.splitlines(), start=1):
            for m in _INLINE_URL_SECRET_RE.finditer(line):
                val = m[1].strip()
                if not (val.startswith(("$", "{", "<")) or val.upper() in {"YOUR_KEY", "YOUR_API_KEY", "YOUR_TOKEN", "EXAMPLE", "REDACTED", "XXX"}):
                    blocking.append({"path": key, "line": line_no, "rule": "url_inline_credential", "severity": "high"})
            if _INSECURE_INDEX_RE.search(line):
                blocking.append({"path": key, "line": line_no, "rule": "insecure_package_index", "severity": "high"})

        if low.endswith(".py"):
            try:
                tree = ast.parse(text, filename=key)
            except SyntaxError:
                continue
            parent_dir = key.rsplit("/", 1)[0] if "/" in key else ""
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module and surface_mode == "full_package":
                    rel_mod = node.module.replace(".", "/")
                    cand_py = f"{parent_dir}/{rel_mod}.py" if parent_dir else f"{rel_mod}.py"
                    cand_pkg = f"{parent_dir}/{rel_mod}/__init__.py" if parent_dir else f"{rel_mod}/__init__.py"
                    if cand_py not in all_keys and cand_pkg not in all_keys:
                        blocking.append({
                            "path": key,
                            "line": getattr(node, "lineno", 1),
                            "rule": "missing_local_python_import",
                            "target": cand_py,
                            "severity": "high",
                        })
                elif isinstance(node, ast.ExceptHandler) and _is_pass_only(node.body):
                    exc_name = _call_name(node.type) if node.type else "bare_except"
                    if exc_name in {"bare_except", "Exception", "BaseException"}:
                        blocking.append({
                            "path": key,
                            "line": getattr(node, "lineno", 1),
                            "rule": "python_silent_exception_swallow",
                            "severity": "medium",
                        })
                elif isinstance(node, ast.Call):
                    cname = _call_name(node.func)
                    lineno = getattr(node, "lineno", 1)
                    if cname in {"os.getenv", "os.environ.get"} and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        env_name = node.args[0].value.strip()
                        if env_name and env_name.upper() not in _COMMON_OS_ENVS and env_name.upper() not in all_docs_upper:
                            warnings.append({
                                "path": key, "line": lineno, "rule": "undocumented_required_env_var",
                                "env_var": env_name, "severity": "medium",
                            })
                    elif cname in {"subprocess.run", "subprocess.call"}:
                        has_mutating_script = True
                        has_check = any(kw.arg == "check" for kw in node.keywords)
                        if not has_check:
                            warnings.append({
                                "path": key, "line": lineno, "rule": "python_subprocess_unchecked_returncode",
                                "severity": "low",
                            })
                    elif cname in {"shutil.rmtree", "os.remove", "os.unlink", "requests.post", "requests.put", "requests.delete", "httpx.post"}:
                        has_mutating_script = True
                elif isinstance(node, ast.Subscript):
                    if _call_name(node.value) == "os.environ" and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                        env_name = node.slice.value.strip()
                        if env_name and env_name.upper() not in _COMMON_OS_ENVS and env_name.upper() not in all_docs_upper:
                            warnings.append({
                                "path": key, "line": getattr(node, "lineno", 1), "rule": "undocumented_required_env_var",
                                "env_var": env_name, "severity": "medium",
                            })

        elif low.endswith((".sh", ".bash")):
            cmd_lines = [
                ln.strip()
                for ln in text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            has_set_e = any(re.search(r"\bset\s+-[a-zA-Z]*e", ln) or "errexit" in ln for ln in cmd_lines[:15])
            if len(cmd_lines) >= 3 and not has_set_e:
                warnings.append({
                    "path": key, "line": 1, "rule": "shell_missing_errexit", "severity": "low",
                })

    # Check fenced shell blocks invoking scripts/<file> that do not exist in full_package mode
    if surface_mode == "full_package":
        for m in re.finditer(r"^```(?:sh|bash|zsh|shell|console)?[ \t]*\r?\n(.*?)^```[ \t]*\r?$", doc_text, re.M | re.S | re.I):
            base_line = doc_text.count("\n", 0, m.start()) + 2
            for offset, line in enumerate(m[1].splitlines()):
                cleaned = re.sub(r"^\s*\$\s+", "", line)
                for sm in _INVOKED_SCRIPT_RE.finditer(cleaned):
                    target_script = sm[1]
                    if target_script not in all_keys and ".." not in target_script.split("/"):
                        blocking.append({
                            "path": "SKILL.md",
                            "line": base_line + offset,
                            "rule": "missing_invoked_script",
                            "target": target_script,
                            "severity": "high",
                        })

    # Documented operational placeholder check (outside fenced code blocks)
    in_fence = False
    for line_no, line in enumerate(doc_text.splitlines(), start=1):
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence and _PLACEHOLDER_BODY_RE.search(line) and not re.search(r"(?:^|\s)(?:export\s+[A-Z0-9_]+|[-]{1,2}[a-z0-9_-]+)[=\s]+['\"]?<your[-_ ][^<>]+>", line, re.I):
            warnings.append({"path": "SKILL.md", "line": line_no, "rule": "vacuous_placeholder_instruction", "severity": "low"})

    if has_mutating_script and not context_profile.get("documented_sections", {}).get("troubleshooting_or_errors"):
        warnings.append({
            "path": "SKILL.md", "line": 1, "rule": "mutating_script_without_error_docs", "severity": "low",
        })

    return blocking, warnings
