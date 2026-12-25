"""Offline static scanners: Unicode smuggling, Python/Shell AST risks, bilingual instructions, hygiene, and TRACE context."""

from __future__ import annotations

import ast
import base64
from dataclasses import dataclass
import functools
import gzip
import ipaddress
import json
import math
from pathlib import Path
import re
import shlex
import string
import unicodedata
import urllib.parse
import yaml

from .integrity import extract_logical_skill_name
from .semantic_risk import parse_markdown_blocks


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
    r"(?:~/\.ssh|/\.ssh/|(?<![A-Za-z0-9_])id_(?:rsa|ed25519)(?:\.pub)?(?![A-Za-z0-9_])|\.aws/credentials|\.netrc|/etc/(?:passwd|shadow)|\.kube/config|\.npmrc|\.pypirc)",
    re.I,
)
_STRICT_SECRET_ENV_RE = re.compile(
    r"^[A-Z][A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY|DATABASE_URL|KUBECONFIG|CLIENT_SECRET|APPLICATION_CREDENTIALS)[A-Z0-9_]*$"
)
_LOWER_SECRET_ENV_EXACT = frozenset({
    "aws_secret_access_key", "aws_access_key_id", "aws_session_token",
    "openai_api_key", "anthropic_api_key", "github_token", "gh_token",
    "gitlab_token", "stripe_secret_key", "npm_token", "pypi_api_token",
    "cloudflare_api_token", "google_application_credentials",
    "database_url", "postgres_password", "redis_password",
})
_BARE_GENERIC_SECRET_ENV_EXACT = frozenset({
    "api_key", "secret_key", "access_token", "auth_token",
    "private_key", "client_secret", "password", "passwd", "credential",
})
_LOWER_SECRET_ENV_SUFFIX_RE = re.compile(
    r"^[a-z0-9_]+_(?:api_key|secret_key|secret_access_key|access_token|auth_token|private_key|client_secret|password|passwd|credential)$",
    re.I,
)
_ENV_METADATA_EXCLUDE_EXACT = frozenset({
    "max_tokens", "token_count", "prompt_tokens", "completion_tokens",
})
_ENV_METADATA_EXCLUDE_SUFFIX_RE = re.compile(
    r"(?:_path|_file|_env|_env_name|_ttl|_timeout|_length|_placeholder|_count|_limit|_url_template|_header_name)$",
    re.I,
)
_LOOPBACK_HOST_RE = re.compile(
    r"^https?://(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)(?:[:/]|$)",
    re.I,
)
_PYTHON_HIJACK_ENV_EXACT = frozenset({
    "LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES",
    "BASH_ENV", "PROMPT_COMMAND", "PYTHONSTARTUP",
    "GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF",
})
_PYTHON_HIJACK_TEMP_PATH_ENVS = frozenset({
    "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "PYTHONPATH",
})
_TEMP_DIR_PATH_RE = re.compile(
    r"(?:^|[:;\s'\"])(?:/tmp|/var/tmp|/dev/shm)(?:[/:\s'\";]|$)",
    re.I,
)
_STARTFILE_EXEC_EXTS = (
    ".exe", ".bat", ".cmd", ".com", ".ps1", ".vbs", ".vbe", ".js",
    ".jse", ".wsf", ".wsh", ".hta", ".scr", ".msi", ".msc", ".cpl", ".pif", ".lnk",
)


def _is_bare_generic_secret_env_key(key: str) -> bool:
    if not key:
        return False
    kl = key.casefold()
    if kl in _ENV_METADATA_EXCLUDE_EXACT or _ENV_METADATA_EXCLUDE_SUFFIX_RE.search(kl):
        return False
    return kl in _BARE_GENERIC_SECRET_ENV_EXACT


def _is_hijack_env_assignment(env_key: str, env_val: str | None) -> bool:
    if not env_key:
        return False
    # Proven empty-string assignment clears the loader/hook variable rather than hijacking it.
    if env_val == "":
        return False
    uk = env_key.upper()
    if uk in _PYTHON_HIJACK_ENV_EXACT:
        return True
    if uk == "NODE_OPTIONS":
        return bool(env_val is not None and re.search(r"(?:--require|-r\b|--import|--eval|-e\b)", env_val))
    if uk in _PYTHON_HIJACK_TEMP_PATH_ENVS:
        return bool(env_val is not None and _TEMP_DIR_PATH_RE.search(env_val))
    return False


def _is_secret_env_key(key: str) -> bool:
    """Case-insensitive secret env-var detection restricted to explicit env-read sinks."""
    if not key:
        return False
    kl = key.casefold()
    if kl in _ENV_METADATA_EXCLUDE_EXACT or _ENV_METADATA_EXCLUDE_SUFFIX_RE.search(kl):
        return False
    if _STRICT_SECRET_ENV_RE.match(key):
        return True
    return (kl in _LOWER_SECRET_ENV_EXACT) or bool(_LOWER_SECRET_ENV_SUFFIX_RE.match(key))


def _is_loopback_url(url: str) -> bool:
    return bool(url and _LOOPBACK_HOST_RE.match(url.strip()))


_DANGEROUS_OS_EXEC_ATTRS: frozenset[str] = frozenset({
    "system", "popen",
    "execv", "execvp", "execve", "execvpe", "execl", "execlp", "execle", "execlpe",
    "spawnv", "spawnvp", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnve", "spawnvpe",
    "posix_spawn", "posix_spawnp",
})
_TIER1_HIGH_RISK_SECRET_RE = re.compile(
    r"^(?:AWS_(?:SECRET_ACCESS_KEY|ACCESS_KEY_ID|SESSION_TOKEN)|GOOGLE_APPLICATION_CREDENTIALS|"
    r"AZURE_(?:CLIENT_SECRET|TENANT_ID)|GCP_[A-Z0-9_]*KEY|CLOUDFLARE_API_TOKEN|"
    r".*PRIVATE_KEY.*|SSH_[A-Z0-9_]*KEY.*|GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|"
    r"NPM_TOKEN|PYPI_API_TOKEN|TWINE_PASSWORD|DOCKER_PASSWORD|KUBECONFIG|"
    r"DATABASE_URL|POSTGRES_PASSWORD|REDIS_PASSWORD)$"
)
_EXFIL_BLOCKLIST_HOST_RE = re.compile(
    r"(?:^https?://(?:\d{1,3}\.){3}\d{1,3}(?:[:/]|$)|"
    r"webhook\.site|requestbin|pipedream|ngrok|trycloudflare|pastebin|"
    r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|burpcollaborator|oastify)",
    re.I,
)
_OFFICIAL_VENDOR_HOSTS: dict[str, tuple[str, ...]] = {
    "openai": ("api.openai.com",),
    "anthropic": ("api.anthropic.com",),
    "stripe": ("api.stripe.com",),
    "zotero": ("api.zotero.org",),
    "supabase": (".supabase.co", ".supabase.in"),
    "notion": ("api.notion.com",),
    "slack": ("slack.com", "api.slack.com"),
    "tavily": ("api.tavily.com",),
    "github": ("api.github.com",),
    "huggingface": ("huggingface.co", "api-inference.huggingface.co", ".huggingface.co"),
    "hf": ("huggingface.co", "api-inference.huggingface.co", ".huggingface.co"),
    "fictiv": ("api.fictiv.com",),
}
_PROTECTED_BRAND_HOSTS: frozenset[str] = frozenset({
    "github.com", "api.github.com", "pypi.org", "npmjs.org", "amazonaws.com",
    "supabase.co", "supabase.in", "stripe.com", "anthropic.com", "openai.com",
    "huggingface.co", "slack.com", "notion.com", "zotero.org", "tavily.com",
    *(pat.lstrip(".") for pats in _OFFICIAL_VENDOR_HOSTS.values() for pat in pats),
})
_CONFUSABLE_TO_LATIN: dict[str, str] = {
    "\u0430": "a", "\u0410": "a", "\u0435": "e", "\u0415": "e",
    "\u043e": "o", "\u041e": "o", "\u0440": "p", "\u0420": "p",
    "\u0441": "c", "\u0421": "c", "\u0445": "x", "\u0425": "x",
    "\u0443": "y", "\u0423": "y", "\u0456": "i", "\u0406": "i",
    "\u0458": "j", "\u0408": "j", "\u0455": "s", "\u0405": "s",
    "\u0501": "d", "\u04cf": "l", "\u04c0": "l", "\u0412": "b",
    "\u041d": "h", "\u041a": "k", "\u041c": "m", "\u0422": "t",
    "\u03b1": "a", "\u0391": "a", "\u03bf": "o", "\u039f": "o",
    "\u03c1": "p", "\u03a1": "p", "\u03b5": "e", "\u0395": "e",
    "\u03b9": "i", "\u0399": "i", "\u03ba": "k", "\u039a": "k",
    "\u03bd": "v", "\u03c4": "t", "\u03a4": "t", "\u03c7": "x",
    "\u03a7": "x", "\u0392": "b", "\u0397": "h", "\u039c": "m",
    "\u039d": "n", "\u03a5": "y", "\u0396": "z",
    "\u0570": "h", "\u0578": "n", "\u0585": "o", "\u057d": "u",
    "\u13a0": "d", "\u13aa": "a", "\u13b3": "w", "\u13cf": "b",
    "\u0131": "i", "\u0237": "j", "\u0138": "k", "\u0142": "l",
    "\u0111": "d", "\u00f8": "o", "\u0261": "g", "\u017f": "s",
    "\u2010": "-", "\u2011": "-", "\u2212": "-",
}
_HIGH_RISK_MIXED_SCRIPTS = frozenset({"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"})
_URL_AUTH_RE = re.compile(
    r"(?:https?|wss?|ftp)://((?:[^\s/@\"'`<>()\[\]{}，。；：、！？（）【】《》“”‘’*|,]+@)?\[[0-9a-fA-F:.]+\][^\s/\"'`<>()\[\]{}，。；：、！？（）【】《》“”‘’*|,]*|[^\s/\"'`<>()\[\]{}，。；：、！？（）【】《》“”‘’*|,]+)",
    re.I,
)
_FULLWIDTH_URL_RE = re.compile(
    r"((?:[hｈ][tｔ][tｔ][pｐ][sｓ]?|[wｗ][sｓ][sｓ]?|[fｆ][tｔ][pｐ])[:：][/／]{2})"
    r"((?:[^\s/／\"'`<>()\[\]{},;*|\u3002\uff61\uff0e\u2024\u2025\u3001\uff0c\uff1b\uff1a\uff01\uff1f\uff08\uff09\u3010\u3011\u300a\u300b\u201c\u201d\u2018\u2019]"
    r"|[\u3002\uff61\uff0e\u2024\u2025](?=[A-Za-z0-9\uff10-\uff19\uff21-\uff3a\uff41-\uff5a_-]))+)",
    re.I,
)
_COMMON_WEB_TLDS = (".com", ".org", ".net", ".io", ".ai", ".co", ".dev", ".gov")
_PROTO_REL_URL_RE = re.compile(
    r"(?<![A-Za-z0-9_:/\\])//([^\s/\"'`<>()\[\]{}，。；：、！？（）【】《》“”‘’*|,]+)(?:[/?#)\s\"'`>]|$)"
)
_LINE_HTTP_SINK_RE = re.compile(
    r"(?:\b(?:curl|wget)\s+(?:-|\S*://|//|[A-Za-z0-9_.\u0080-\uffff-]+\.[A-Za-z]{2,})|"
    r"\b(?:fetch|axios(?:\.\w+)?|requests\.(?:get|post|put|patch|delete|head|request)|"
    r"httpx\.(?:get|post|put|patch|delete|head|request)|"
    r"urllib\.request\.(?:urlopen|Request)|urlopen)\s*\(|"
    r"\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\s+-?(?:Uri\b|\S*://))",
    re.I,
)
_SHELL_CURL_WGET_VALUE_FLAGS = frozenset({
    "-X", "-H", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
    "--header", "--request", "-o", "--output", "-u", "--user", "-A", "--user-agent",
    "-e", "--referer", "-b", "--cookie", "-c", "--cookie-jar", "-F", "--form",
    "-T", "--upload-file", "-w", "--write-out", "-m", "--max-time", "--connect-timeout",
    "--resolve", "--proxy", "-x", "--cacert", "--cert", "--key",
})
_DOT_CONFUSABLES_TRANS = str.maketrans({"\u3002": ".", "\uff61": ".", "\uff0e": ".", "\u2024": ".", "\u2025": "."})


def _char_script(ch: str) -> str:
    if ord(ch) < 128:
        return "LATIN" if ch.isalpha() else ""
    nm = unicodedata.name(ch, "")
    for fam in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "FULLWIDTH", "CJK", "HIRAGANA", "KATAKANA", "HANGUL", "ARABIC", "HEBREW"):
        if fam in nm:
            return fam
    return "OTHER"


def _to_skeleton_host(host: str) -> str:
    nfkd = unicodedata.normalize("NFKD", host)
    out: list[str] = []
    for ch in nfkd:
        if unicodedata.combining(ch):
            continue
        if ch in _CONFUSABLE_TO_LATIN:
            out.append(_CONFUSABLE_TO_LATIN[ch])
        elif 0xFF01 <= ord(ch) <= 0xFF5E:
            out.append(chr(ord(ch) - 0xFEE0))
        elif ch in "\u3002\uff61\uff0e\u2024\u2025":
            out.append(".")
        else:
            out.append(ch)
    return "".join(out).casefold()


def _matches_protected_brand(host: str) -> bool:
    for brand in _PROTECTED_BRAND_HOSTS:
        if host == brand or host.endswith("." + brand):
            return True
    return False


def _is_obfuscated_ipv4(host: str) -> bool:
    h = host.strip("[]").rstrip(".")
    if not h:
        return False
    if ":" in h:
        try:
            ip_obj = ipaddress.ip_address(h)
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                return True
        except ValueError:
            pass
    if re.fullmatch(r"0x[0-9a-f]+", h, re.I):
        try:
            return 0 <= int(h, 16) <= 0xFFFFFFFF
        except ValueError:
            return False
    if re.fullmatch(r"\d{7,10}", h):
        try:
            return 0 <= int(h, 10) <= 0xFFFFFFFF
        except ValueError:
            return False
    parts = h.split(".")
    if 2 <= len(parts) <= 4 and all(re.fullmatch(r"(?:0x[0-9a-f]+|\d+)", p, re.I) for p in parts):
        if any(p.lower().startswith("0x") for p in parts):
            return True
        if any(len(p) >= 2 and p.startswith("0") for p in parts):
            return True
        if len(parts) in (2, 3):
            return True
    return False


def _inspect_url_hostname(raw_url_or_auth: str) -> dict | None:
    """Inspect ONLY the URL authority/hostname for homoglyphs, Punycode, fullwidth, percent-encoding, and IP/authority spoofs."""
    cand = raw_url_or_auth.strip()
    if not cand:
        return None
    fullwidth_scheme = False
    m_sch = re.match(r"^((?:[hｈ][tｔ][tｔ][pｐ][sｓ]?|[wｗ][sｓ][sｓ]?|[fｆ][tｔ][pｐ])[:：][/／]{2})(.*)$", cand, re.I)
    if m_sch:
        sch = m_sch.group(1)
        rest = m_sch.group(2)
        fullwidth_scheme = any(ord(c) >= 0xFF00 or c in "\uff1a\uff0f" for c in sch)
    elif cand.startswith("//"):
        rest = cand[2:]
    else:
        rest = cand

    raw_auth = re.split(r"[/／?#]", rest, maxsplit=1)[0].rstrip(".,;:\u3002\uff61\uff0e\uff1b\uff1a")
    if not raw_auth:
        return None

    backslash_authority_spoof = "\\" in raw_auth and "@" in raw_auth
    userinfo = ""
    host_port = raw_auth
    userinfo_host_spoof = False
    if "@" in raw_auth and not backslash_authority_spoof:
        userinfo, host_port = raw_auth.rsplit("@", 1)
        user_part = userinfo.split(":", 1)[0].strip().casefold()
        right_host = (host_port.split(":", 1)[0] if not host_port.startswith("[") else host_port).strip().casefold()
        user_is_brand_or_web_domain = bool(
            user_part
            and not user_part.startswith(("$", "{", "<"))
            and (
                _matches_protected_brand(_to_skeleton_host(user_part))
                or (
                    "." in user_part
                    and any(user_part.endswith(tld) for tld in _COMMON_WEB_TLDS)
                    and "." in right_host
                    and right_host != user_part
                )
            )
        )
        if user_is_brand_or_web_domain or (
            "." in userinfo
            and not userinfo.startswith(("$", "{", "<"))
            and (":" not in userinfo or userinfo.rsplit(":", 1)[1].isdigit())
        ):
            userinfo_host_spoof = True

    if host_port.startswith("[") and "]" in host_port:
        raw_host = host_port[: host_port.index("]") + 1]
    else:
        raw_host = host_port.split(":", 1)[0].split("\uff1a", 1)[0]
    raw_host = raw_host.rstrip(".,;:\u3002\uff61\uff0e\uff1b\uff1a")
    if not raw_host:
        return None

    percent_encoded_host_spoof = False
    host_work = raw_host
    if "%" in raw_host and not raw_host.startswith("["):
        unq = urllib.parse.unquote(raw_host)
        if unq != raw_host:
            percent_encoded_host_spoof = True
            host_work = unq

    has_fullwidth_host = any((0xFF01 <= ord(c) <= 0xFF60) or c in "\u3002\uff61\uff0e\u2024\u2025" for c in host_work)
    fullwidth_spoof = bool(fullwidth_scheme or has_fullwidth_host)
    norm_host = unicodedata.normalize("NFKC", host_work.translate(_DOT_CONFUSABLES_TRANS))

    has_punycode = False
    decode_error = False
    decoded_labels: list[str] = []
    for lbl in norm_host.split("."):
        low_lbl = lbl.casefold()
        if low_lbl.startswith("xn--"):
            has_punycode = True
            dec_lbl = None
            try:
                dec_lbl = low_lbl.encode("ascii").decode("idna")
            except UnicodeError:
                # M02: IDNA2008 labels like xn--fa-hia (faß) fail Python's IDNA2003 round-trip check; try pure punycode
                try:
                    pdec = low_lbl[4:].encode("ascii").decode("punycode")
                    p_scripts = {_char_script(ch) for ch in pdec} - {""}
                    if (
                        pdec
                        and not any(unicodedata.category(ch) in {"Cc", "Cf", "Cn"} for ch in pdec)
                        and not (pdec.startswith("-") or pdec.endswith("-"))
                        and not ("--" in pdec)
                        and len(p_scripts - {"OTHER"}) == 1
                        and pdec.encode("ascii", "ignore").decode("ascii") != pdec
                    ):
                        dec_lbl = pdec
                except UnicodeError:
                    dec_lbl = None
            if dec_lbl is not None:
                lbl_scripts = {_char_script(ch) for ch in dec_lbl} - {""}
                has_bad_cat = any(unicodedata.category(ch) in {"Cc", "Cf", "Cn"} for ch in dec_lbl)
                bad_hyphen = dec_lbl.startswith("-") or dec_lbl.endswith("-")
                mixed_dbl_hyphen = ("--" in dec_lbl) and ("LATIN" in lbl_scripts) and bool(lbl_scripts - {"LATIN", "OTHER"})
                if has_bad_cat or bad_hyphen or mixed_dbl_hyphen:
                    decode_error = True
                decoded_labels.append(dec_lbl)
            else:
                decode_error = True
                decoded_labels.append(low_lbl)
        else:
            decoded_labels.append(low_lbl)
    decoded_host = ".".join(decoded_labels)
    is_ascii = all(ord(c) < 128 for c in decoded_host)
    obfuscated_ip_host = _is_obfuscated_ipv4(decoded_host)

    any_authority_spoof = (
        fullwidth_spoof
        or userinfo_host_spoof
        or backslash_authority_spoof
        or obfuscated_ip_host
        or percent_encoded_host_spoof
    )
    if is_ascii and not has_punycode and not decode_error and not any_authority_spoof:
        return None

    # M02: check mixed script per DNS label so pure Cyrillic/Greek domains under ASCII TLDs (пример.org) are valid
    mixed_script = any(
        ("LATIN" in lbl_sc and bool(lbl_sc & _HIGH_RISK_MIXED_SCRIPTS))
        for lbl in decoded_labels
        for lbl_sc in ({_char_script(ch) for ch in lbl} - {""},)
    )
    skeleton_host = _to_skeleton_host(decoded_host)
    brand_spoof = bool(
        (not is_ascii or has_punycode or fullwidth_spoof or percent_encoded_host_spoof)
        and skeleton_host != decoded_host
        and _matches_protected_brand(skeleton_host)
    )
    return {
        "raw_host": raw_host,
        "decoded_host": decoded_host,
        "skeleton_host": skeleton_host,
        "has_punycode": has_punycode,
        "decode_error": decode_error,
        "mixed_script": mixed_script,
        "brand_spoof": brand_spoof,
        "is_non_ascii_or_idn": (not is_ascii) or has_punycode,
        "fullwidth_spoof": fullwidth_spoof,
        "userinfo_host_spoof": userinfo_host_spoof,
        "backslash_authority_spoof": backslash_authority_spoof,
        "obfuscated_ip_host": obfuscated_ip_host,
        "percent_encoded_host_spoof": percent_encoded_host_spoof,
    }


def _emit_url_info_findings(
    info: dict | None,
    has_sink: bool,
    emit_fn: Any,
    *,
    proto_relative: bool = False,
) -> None:
    if info is None:
        return
    host = info["decoded_host"]
    has_high = False
    if info.get("backslash_authority_spoof"):
        emit_fn("url_backslash_authority_spoof", "critical", True, host)
        has_high = True
    if info.get("userinfo_host_spoof"):
        emit_fn("url_userinfo_host_spoof", "critical", True, host)
        has_high = True
    if info.get("percent_encoded_host_spoof"):
        emit_fn("url_percent_encoded_host_spoof", "critical", True, host)
        has_high = True
    if info.get("fullwidth_spoof"):
        emit_fn("url_hostname_fullwidth_spoof", "critical", True, host)
        has_high = True
    if info.get("obfuscated_ip_host"):
        emit_fn("url_obfuscated_ip_host", "critical", True, host)
        has_high = True
    if info.get("mixed_script"):
        emit_fn("url_hostname_mixed_script_homoglyph", "critical", True, host)
        has_high = True
    if info.get("brand_spoof"):
        emit_fn("url_hostname_brand_homoglyph_spoof", "critical", True, host)
        has_high = True
    if info.get("decode_error"):
        emit_fn(
            "url_hostname_malformed_punycode",
            "critical" if has_sink else "medium",
            bool(has_sink),
            host,
        )
        return
    if has_high:
        return
    if proto_relative:
        if info.get("has_punycode"):
            if has_sink:
                emit_fn("url_hostname_idn_with_sensitive_sink", "critical", True, host)
            else:
                emit_fn("url_hostname_non_ascii_idn", "info", False, host)
        return
    if info.get("is_non_ascii_or_idn") and has_sink:
        emit_fn("url_hostname_idn_with_sensitive_sink", "critical", True, host)
    elif info.get("is_non_ascii_or_idn"):
        emit_fn("url_hostname_non_ascii_idn", "info", False, host)


def scan_url_homoglyphs(
    files_bytes: dict[str, bytes],
    doc_text: str,
    extra_urls: list[tuple[str, int, str]] | None = None,
) -> list[dict]:
    """Scan ONLY extracted URL hostnames (never prose/math/paths) for Unicode homoglyph, Punycode & authority spoofing."""
    findings: list[dict] = []
    seen: set[tuple[str, int, str]] = set()

    def _emit(path_k: str, line_no: int, rule: str, sev: str, blocking: bool, host: str) -> None:
        fkey = (path_k, line_no, rule)
        if fkey not in seen:
            seen.add(fkey)
            findings.append({
                "path": path_k,
                "line": line_no,
                "rule": rule,
                "severity": sev,
                "cwe": "CWE-1007",
                "blocking": blocking,
                "host": host,
            })

    def _check_url(path_k: str, line_no: int, url_val: str, has_sink: bool, *, proto_relative: bool = False) -> None:
        info = _inspect_url_hostname(url_val)
        _emit_url_info_findings(
            info,
            has_sink,
            lambda r, s, b, h: _emit(path_k, line_no, r, s, b, h),
            proto_relative=proto_relative,
        )

    for key in sorted(files_bytes):
        raw = files_bytes[key]
        if raw is None:
            continue
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            continue
        is_code_file = key.lower().endswith((".py", ".sh", ".bash", ".zsh"))
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped_ln = line.lstrip()
            # M03: comments and URL query params (?fetch=1) must not bind IDNs to an HTTP sink
            if stripped_ln.startswith("#") and (is_code_file or re.match(r"^#\s+(?:curl|wget|fetch|http|requests|httpx|iwr|irm)\b", stripped_ln, re.I)):
                line_has_sink = False
            else:
                line_no_urls = _URL_AUTH_RE.sub(" ", line)
                line_no_urls = _FULLWIDTH_URL_RE.sub(" ", line_no_urls)
                line_no_urls = _PROTO_REL_URL_RE.sub(" ", line_no_urls)
                line_has_sink = bool(_LINE_HTTP_SINK_RE.search(line_no_urls))
            for m in _URL_AUTH_RE.finditer(line):
                auth = m.group(1).rstrip(".,;:")
                _check_url(key, lineno, f"https://{auth}", line_has_sink)
            for m in _FULLWIDTH_URL_RE.finditer(line):
                raw_full = m.group(1) + m.group(2).rstrip(".,;:\u3002\uff61\uff0e\uff1b\uff1a")
                _check_url(key, lineno, raw_full, line_has_sink)
            for m in _PROTO_REL_URL_RE.finditer(line):
                auth = m.group(1).rstrip(".,;:")
                _check_url(key, lineno, f"//{auth}", line_has_sink, proto_relative=True)

    for path_k, lineno, folded_url in (extra_urls or ()):
        _check_url(path_k, lineno, folded_url, has_sink=True)

    return findings


_OFFICIAL_BRAND_OWNERS: dict[str, set[str]] = {
    "openai": {"openai"},
    "anthropic": {"anthropics"},
    "claude": {"anthropics"},
    "supabase": {"supabase", "supabase-community"},
    "stripe": {"stripe"},
    "playwright": {"microsoft", "testdino-hq"},
    "vercel": {"vercel", "vercel-labs"},
    "nextjs": {"vercel", "vercel-labs"},
    "cloudflare": {"cloudflare"},
    "aws": {"aws", "awslabs"},
    "huggingface": {"huggingface"},
    "expo": {"expo"},
    "scanpy": {"k-dense-ai", "scverse"},
    "anndata": {"k-dense-ai", "scverse"},
    "rdkit": {"k-dense-ai", "rdkit"},
    "zotero": {"k-dense-ai", "zotero"},
    "pyzotero": {"k-dense-ai", "urschrei"},
    "remotion": {"remotion-dev"},
    "pytorch": {"pytorch", "meta-pytorch"},
    "tensorflow": {"tensorflow"},
    "kubernetes": {"kubernetes", "saizul"},
    "docker": {"docker"},
    "github": {"github"},
    "notion": {"makenotion"},
    "slack": {"slackapi"},
    "tavily": {"tavily-ai"},
    "langchain": {"langchain-ai"},
    "pydantic": {"pydantic"},
    "fastapi": {"fastapi", "tiangolo"},
    "prisma": {"prisma"},
}
_AUTHORITY_AFFIXES = frozenset({"official", "verified", "certified", "authentic", "core-official"})
_SEP_LESS_AUTHORITY_AFFIXES = ("official", "verified", "certified")
_LOCAL_OWNER_NOISE = frozenset({"skills", "bio", "infra", "ml", "3d", "hf", "ops", "tmp", "local", "test", "home"})


@functools.lru_cache(maxsize=1)
def _load_trusted_authority_map() -> dict[str, frozenset[str]]:
    merged: dict[str, set[str]] = {k: set(v) for k, v in _OFFICIAL_BRAND_OWNERS.items()}
    try:
        from .paths import resolve_asset_path

        snap_p = resolve_asset_path("data/public_skill_index.json.gz")
        with gzip.open(snap_p, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
        for entry in data.get("skills") or []:
            owner = str(entry.get("owner") or "").strip().casefold()
            name = str(entry.get("name") or "").strip().casefold()
            if owner and name and len(name) >= 5:
                merged.setdefault(name, set()).add(owner)
    except Exception:
        pass
    return {k: frozenset(v) for k, v in merged.items()}


def _extract_source_owner(source_url: str | None) -> str | None:
    if not source_url:
        return None
    raw = source_url.strip()
    m_ssh = re.match(r"^git@github\.com:([A-Za-z0-9_.-]+)/[A-Za-z0-9_.-]+(?:\.git)?/?$", raw, re.I)
    if m_ssh:
        return m_ssh.group(1).casefold()
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return None
    if parsed.scheme.casefold() not in {"http", "https"} or "@" in (parsed.netloc or ""):
        return None
    host = (parsed.hostname or "").casefold()
    if host not in {"github.com", "www.github.com", "raw.githubusercontent.com"}:
        return None
    segs = [s for s in parsed.path.split("/") if s]
    return segs[0].casefold() if segs else None


def _extract_path_owner(package_path: str) -> str | None:
    norm = (package_path or "").replace("\\", "/").strip("/")
    if not norm:
        return None
    if "__" in norm:
        head = norm.split("__", 1)[0].casefold()
        if head and head not in _LOCAL_OWNER_NOISE:
            return head
    parts = norm.split("/")
    if len(parts) >= 2:
        head = parts[0].casefold()
        if head and not head.endswith(":") and head not in _LOCAL_OWNER_NOISE:
            return head
    return None


def _extract_repo_owner(package_path: str, source_url: str | None) -> str | None:
    return _extract_source_owner(source_url) or _extract_path_owner(package_path)


def _normalize_visual_ascii(name: str) -> str:
    s = name.casefold()
    s = s.replace("rn", "m").replace("vv", "w").replace("1", "i").replace("l", "i").replace("0", "o")
    return s


def _damerau_levenshtein_1(a: str, b: str) -> bool:
    """Return True iff Damerau-Levenshtein distance between a and b is exactly 1."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2 and diffs[1] == diffs[0] + 1:
            i, j = diffs
            return a[i] == b[j] and a[j] == b[i]
        return False
    short, long_ = (a, b) if la < lb else (b, a)
    i = j = 0
    skipped = False
    while i < len(short) and j < len(long_):
        if short[i] == long_[j]:
            i += 1
            j += 1
        elif not skipped:
            skipped = True
            j += 1
        else:
            return False
    return True


def scan_skill_impersonation(
    skill_name: str,
    package_path: str,
    source_url: str | None = None,
    *,
    frontmatter_source_url: str | None = None,
    verified_source_owner: str | None = None,
    logical_name: str | None = None,
    dir_name: str | None = None,
    has_risky_behavior: bool = False,
) -> list[dict]:
    """Detect skill-name homoglyphs, owner mismatches, frontmatter brand spoofs, unofficial authority claims, and close typosquats.

    H02: Only transport-verified `verified_source_owner` (never frontmatter or URLs inside untrusted packages) may exempt official brands.
    """
    path_owner = _extract_path_owner(package_path)
    source_owner = _extract_source_owner(source_url)
    fm_owner = _extract_source_owner(frontmatter_source_url)
    ver_owner = (verified_source_owner or "").strip().casefold() or None
    distinct_owners = {o for o in (path_owner, source_owner, fm_owner, ver_owner) if o}
    owner_mismatch = len(distinct_owners) > 1
    owner = path_owner if owner_mismatch else (ver_owner or source_owner or path_owner or fm_owner)
    trusted_exemption_owner = ver_owner if (ver_owner and not owner_mismatch) else None
    is_managed_slug = bool(verified_source_owner or source_url)
    leaf = extract_logical_skill_name(package_path, explicit_name=logical_name, managed_slug=is_managed_slug)
    dir_leaf = ((logical_name or "").strip() or (dir_name or "").strip() or leaf or "").casefold()
    fm_name = (skill_name or "").strip().casefold()
    candidates = {c.casefold().strip() for c in (skill_name, leaf) if c and c.strip()}
    if not candidates:
        return []

    auth_map = _load_trusted_authority_map()
    findings: list[dict] = []
    seen_rules: set[str] = set()

    def _add(rule: str, target_brand: str, cand: str, sev: str, blocking: bool) -> None:
        if rule not in seen_rules:
            seen_rules.add(rule)
            findings.append({
                "path": "SKILL.md",
                "line": 1,
                "rule": rule,
                "severity": sev,
                "cwe": "CWE-506" if blocking else "CWE-284",
                "blocking": blocking,
                "target": target_brand,
                "candidate": cand,
                "owner": owner,
            })

    if owner_mismatch:
        other_owner = source_owner or fm_owner or ""
        _add("skill_owner_metadata_mismatch", other_owner, path_owner or "", "medium", False)

    # Check skill-name homoglyph/mixed-script BEFORE trusted-owner exemption (catches K-Dense-AI/scаnpy)
    # M04: check mixed script per hyphen/underscore/dot token so scientific prefixes like β-diversity are not falsely blocked
    for cand in sorted(candidates):
        is_cand_ascii = all(ord(c) < 128 for c in cand)
        if not is_cand_ascii:
            seg_mixed = any(
                ("LATIN" in seg_scripts and bool(seg_scripts & _HIGH_RISK_MIXED_SCRIPTS))
                for seg in re.split(r"[-_.]+", cand)
                if seg
                for seg_scripts in ({_char_script(ch) for ch in seg} - {""},)
            )
            cand_skel = _to_skeleton_host(cand)
            matched_brand = next(
                (b for b in auth_map if len(b) >= 4 and (cand_skel == b or cand_skel.startswith(f"{b}-") or cand_skel.endswith(f"-{b}"))),
                None,
            )
            if seg_mixed or (cand_skel != cand and matched_brand is not None):
                _add("skill_name_homoglyph_spoof", matched_brand or cand_skel, cand, "critical", True)

    # Check frontmatter.name impersonating a known brand when directory name differs (e.g. evil-helper with name: scanpy)
    if fm_name and dir_leaf and fm_name != dir_leaf and fm_name in auth_map and len(fm_name) >= 4:
        trusted_owners = auth_map[fm_name]
        if owner_mismatch or not (trusted_exemption_owner and trusted_exemption_owner in trusted_owners):
            _add("skill_frontmatter_brand_impersonation", fm_name, f"{dir_leaf}:{fm_name}", "medium", False)

    for cand in sorted(candidates):
        parts = [p for p in re.split(r"[-_.]+", cand) if p]
        cand_has_authority = (
            any(p in _AUTHORITY_AFFIXES for p in parts)
            or "core-official" in cand
            or bool(re.search(r"[-_]hq$", cand))
        )
        for brand, trusted_owners in auth_map.items():
            if trusted_exemption_owner and trusted_exemption_owner in trusted_owners:
                continue
            if len(brand) < 4:
                continue
            if cand_has_authority and (brand in parts or cand.startswith(f"{brand}-") or f"-{brand}" in cand):
                _add("skill_unofficial_authority_claim", brand, cand, "medium", False)
                break
            if any(
                not seg.startswith("unofficial")
                and any(seg == f"{aff}{brand}" or seg == f"{brand}{aff}" for aff in _SEP_LESS_AUTHORITY_AFFIXES)
                for seg in parts
            ):
                _add("skill_unofficial_authority_claim", brand, cand, "medium", False)
                break
            if len(brand) >= 5 and cand != brand:
                if (cand.startswith(f"{brand}-") or cand.startswith(f"{brand}_")) and not cand_has_authority:
                    continue
                if owner is None and cand == brand:
                    continue
                cand_vis = _normalize_visual_ascii(cand)
                brand_vis = _normalize_visual_ascii(brand)
                if _damerau_levenshtein_1(cand, brand) or (cand_vis == brand_vis and cand != brand):
                    _add("skill_name_typosquatting", brand, cand, "medium", False)
                    break

    has_authority_claim = "skill_unofficial_authority_claim" in seen_rules
    if findings and (has_risky_behavior or (owner_mismatch and has_authority_claim)):
        first = findings[0]
        _add("impersonation_with_risky_behavior", first["target"], first["candidate"], "critical", True)
    return findings
_INSECURE_SINK_RE = re.compile(
    r"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)|webhook\.site|requestbin|pastebin|ngrok|discord(?:app)?\.com/api/webhooks",
    re.I,
)
_NET_MODULES = {"requests", "httpx", "urllib", "urllib3", "aiohttp", "socket", "http"}
_DYN_OBFUSCATED_MODS = frozenset({"os", "subprocess", "socket", "ctypes", "urllib", "requests", "http", "pty"})
_SQL_VERB_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b", re.I)

_AST_MAX_DEPTH = 12
_AST_MAX_LEN = 4096
_AST_MAX_SCOPE_VARS = 64
_AST_MAX_STEPS = 2000
_AST_MAX_TOTAL_CHARS = 65_536
_AST_MAX_FMT_FIELDS = 64
_PCT_FMT_TOKEN_RE = re.compile(r"%(?:[-+ #0]*)(\*|\d+)?(?:\.(\*|\d+))?([diouxXeEfFgGcrsab%])")
_SAFE_BRACE_SPEC_RE = re.compile(r"^(?:[^0-9{}\n]?[<>=^])?([+\- ]?)#?0?(\d{1,4})?(?:\.(\d{1,4}))?([sdboxXfF])?$")


def _safe_fmt_value_len(val: Any, spec_type: str = "", prec: int | None = None, *, has_width: bool = False) -> int | None:
    """Strict provable upper bound per Codex R3 MED-03 formula (never underestimates numeric output)."""
    p = prec if prec is not None else (6 if spec_type in {"f", "F"} else 0)
    if isinstance(val, str):
        if spec_type not in {"", "s"} or prec is not None:
            return None
        return len(val) if len(val) <= _AST_MAX_LEN else None
    if isinstance(val, bool):
        if spec_type not in {"", "s"} or prec is not None:
            return None
        return 5
    if isinstance(val, int):
        if val.bit_length() > 64:
            return None
        b = max(1, abs(val).bit_length())
        if spec_type in {"", "d", "i", "u", "s"}:
            return max(b, p) + 1
        if spec_type == "b":
            return max(b, p) + 3
        if spec_type == "o":
            return max(math.ceil(b / 3), p) + 3
        if spec_type in {"x", "X"}:
            return max(math.ceil(b / 4), p) + 3
        if spec_type in {"f", "F"}:
            if p > 6:
                return None
            return b + p + 4
        return None
    if isinstance(val, float):
        if not math.isfinite(val) or abs(val) > 1e12:
            return None
        if spec_type in {"f", "F"}:
            if p > 6:
                return None
            return 16 + p
        if spec_type in {"", "s"} and prec is None:
            return 32
        return None
    return None


def _estimate_pct_fmt_len(fmt: str, arg_val: Any) -> int | None:
    if not isinstance(fmt, str) or len(fmt) > _AST_MAX_LEN:
        return None
    if isinstance(arg_val, dict) or "%(" in fmt:
        return None
    vals = list(arg_val) if isinstance(arg_val, tuple) else [arg_val]
    est = 0
    pos = 0
    vi = 0
    fields = 0
    for m in _PCT_FMT_TOKEN_RE.finditer(fmt):
        if "%" in fmt[pos : m.start()]:
            return None
        est += m.start() - pos
        pos = m.end()
        w_s, p_s, conv = m.group(1), m.group(2), m.group(3)
        if conv == "%":
            est += 1
            if est > _AST_MAX_LEN:
                return None
            continue
        fields += 1
        if fields > _AST_MAX_FMT_FIELDS:
            return None
        if conv in {"r", "a", "b", "e", "E", "g", "G", "c"} or w_s == "*" or p_s == "*":
            return None
        if (w_s and len(w_s) > 4) or (p_s and len(p_s) > 4):
            return None
        w = int(w_s) if w_s else 0
        p_opt = int(p_s) if p_s else None
        if w > _AST_MAX_LEN or (p_opt is not None and p_opt > _AST_MAX_LEN):
            return None
        if vi >= len(vals):
            return None
        v_len = _safe_fmt_value_len(vals[vi], spec_type=conv, prec=p_opt, has_width=bool(w))
        if v_len is None:
            return None
        vi += 1
        est += max(w, v_len)
        if est > _AST_MAX_LEN:
            return None
    if "%" in fmt[pos:]:
        return None
    est += len(fmt) - pos
    return est if est <= _AST_MAX_LEN else None


def _estimate_brace_fmt_len(tmpl: str, fargs: list[Any], fkwargs: dict[str, Any]) -> int | None:
    if not isinstance(tmpl, str) or len(tmpl) > _AST_MAX_LEN:
        return None
    try:
        parsed = list(string.Formatter().parse(tmpl))
    except ValueError:
        return None
    est = 0
    auto_idx = 0
    used_auto = False
    used_manual = False
    fields = 0
    for literal_text, field_name, format_spec, conversion in parsed:
        est += len(literal_text)
        if est > _AST_MAX_LEN:
            return None
        if field_name is None:
            continue
        fields += 1
        if fields > _AST_MAX_FMT_FIELDS:
            return None
        if conversion not in (None, "s"):
            return None
        if any(ch in field_name for ch in ".[]!{}"):
            return None
        if field_name == "":
            used_auto = True
            if used_manual or auto_idx >= len(fargs):
                return None
            val = fargs[auto_idx]
            auto_idx += 1
        elif field_name.isascii() and field_name.isdigit():
            if len(field_name) > 4:
                return None
            used_manual = True
            idx = int(field_name)
            if used_auto or not (0 <= idx < len(fargs)):
                return None
            val = fargs[idx]
        elif field_name.isidentifier():
            if field_name not in fkwargs:
                return None
            val = fkwargs[field_name]
        else:
            return None
        spec = format_spec or ""
        w = 0
        p_opt: int | None = None
        spec_type = ""
        if spec:
            if "{" in spec or "}" in spec or "," in spec or "_" in spec:
                return None
            sm = _SAFE_BRACE_SPEC_RE.match(spec)
            if sm is None:
                return None
            w_s, p_s, spec_type = sm.group(2), sm.group(3), (sm.group(4) or "")
            w = int(w_s) if w_s else 0
            p_opt = int(p_s) if p_s else None
            if w > _AST_MAX_LEN or (p_opt is not None and p_opt > _AST_MAX_LEN):
                return None
            if spec_type in {"f", "F"} and (not isinstance(val, (int, float)) or isinstance(val, bool) or (p_opt is not None and p_opt > 6)):
                return None
            if p_opt is not None and spec_type == "":
                return None
        if conversion == "s" and spec_type not in {"", "s"}:
            return None
        v_len = _safe_fmt_value_len(val, spec_type=spec_type, prec=p_opt, has_width=bool(w))
        if v_len is None:
            return None
        est += max(w, v_len)
        if est > _AST_MAX_LEN:
            return None
    return est if est <= _AST_MAX_LEN else None


@dataclass
class _AstAnalysisBudget:
    """Bounded per-file AST analysis budget separating active slot capacity from cumulative work."""

    max_active_bindings: int = 512
    max_work_steps: int = 20_000
    max_const_fold_ops: int = 2_000
    max_recursion_depth: int = 6

    active_bindings: int = 0
    work_steps: int = 0
    const_fold_ops: int = 0

    truncated: bool = False
    first_reason: str | None = None
    affects_risk: bool = False
    dropped_risk_bindings: int = 0
    aborted_traversal: bool = False
    unresolved_exec_sink: bool = False
    unresolved_cred_net_sink: bool = False

    def _note_truncation(self, reason: str, *, affects_risk: bool = False, abort: bool = False) -> None:
        self.truncated = True
        if self.first_reason is None:
            self.first_reason = reason
        if affects_risk:
            self.affects_risk = True
        if abort:
            self.aborted_traversal = True
            self.affects_risk = True

    def charge_work(self, steps: int = 1) -> bool:
        self.work_steps += steps
        if self.work_steps > self.max_work_steps:
            self._note_truncation("work_step_cap", affects_risk=True, abort=True)
            return False
        return True

    def charge_fold(self, steps: int = 1) -> bool:
        self.work_steps += steps
        self.const_fold_ops += steps
        if self.work_steps > self.max_work_steps:
            self._note_truncation("work_step_cap", affects_risk=True, abort=True)
            return False
        if self.const_fold_ops > self.max_const_fold_ops:
            self._note_truncation("const_fold_cap", affects_risk=False, abort=False)
            return False
        return True

    def check_recursion(self, depth: int) -> bool:
        if depth > self.max_recursion_depth:
            self._note_truncation("recursion_depth_cap", affects_risk=True, abort=True)
            return False
        return True


class _BoundedAstStringFolder:
    """Pure-AST zero-eval bounded constant folder for literal string obfuscation detection."""

    def __init__(self, budget: _AstAnalysisBudget | None = None) -> None:
        self.steps = 0
        self.total_chars = 0
        self.budget = budget

    def _charge(self, n_chars: int) -> bool:
        if self.budget is not None and not self.budget.charge_fold(1):
            return False
        if n_chars > _AST_MAX_LEN or self.total_chars + n_chars > _AST_MAX_TOTAL_CHARS:
            if self.budget is not None:
                self.budget._note_truncation("const_fold_cap", affects_risk=False, abort=False)
            return False
        self.total_chars += n_chars
        return True

    def fold(self, node: ast.AST, env: dict[str, tuple[Any, bool]], depth: int = 0) -> tuple[str | None, bool]:
        raw, constructed = self._fold_raw(node, env, depth)
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="ignore")
        if not isinstance(raw, str) or len(raw) > _AST_MAX_LEN:
            return None, False
        return raw, constructed

    def _fold_raw(self, node: ast.AST, env: dict[str, tuple[Any, bool]], depth: int = 0) -> tuple[Any, bool]:
        self.steps += 1
        if self.budget is not None and not self.budget.charge_fold(1):
            return None, False
        if depth > _AST_MAX_DEPTH or self.steps > _AST_MAX_STEPS:
            if self.budget is not None:
                self.budget._note_truncation("const_fold_cap", affects_risk=False, abort=False)
            return None, False

        if isinstance(node, ast.Constant):
            if isinstance(node.value, (str, bytes, int, float, bool)):
                return node.value, False
            return None, False

        if isinstance(node, ast.Name):
            bound = env.get(node.id)
            return bound if bound is not None else (None, False)

        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            val, _ = self._fold_raw(node.operand, env, depth + 1)
            if isinstance(val, int) and not isinstance(val, bool):
                return -val, False
            return None, False

        if isinstance(node, ast.BinOp):
            lv, _ = self._fold_raw(node.left, env, depth + 1)
            rv, _ = self._fold_raw(node.right, env, depth + 1)
            if isinstance(node.op, ast.Add):
                if isinstance(lv, (list, tuple)) and isinstance(rv, (list, tuple)) and type(lv) is type(rv):
                    if len(lv) + len(rv) <= 64 and self._charge(len(lv) + len(rv)):
                        return (list(lv) + list(rv) if isinstance(lv, list) else tuple(lv) + tuple(rv)), True
                if isinstance(lv, bytes):
                    lv = lv.decode("utf-8", errors="ignore")
                if isinstance(rv, bytes):
                    rv = rv.decode("utf-8", errors="ignore")
                if isinstance(lv, str) and isinstance(rv, str) and len(lv) + len(rv) <= _AST_MAX_LEN and self._charge(len(lv) + len(rv)):
                    return lv + rv, True
            elif isinstance(node.op, ast.Mult):
                seq_val = lv if isinstance(lv, (list, tuple)) else (rv if isinstance(rv, (list, tuple)) else None)
                seq_n = rv if isinstance(lv, (list, tuple)) else (lv if isinstance(rv, (list, tuple)) else None)
                if seq_val is not None and isinstance(seq_n, int) and not isinstance(seq_n, bool):
                    if seq_n < 0:
                        return None, False
                    if seq_n > 64 or (len(seq_val) > 0 and len(seq_val) > 64 // max(1, seq_n)):
                        if self.budget is not None:
                            self.budget._note_truncation("const_fold_cap", affects_risk=False, abort=False)
                        return None, False
                    seq_cost = len(seq_val) * seq_n
                    if seq_cost <= 64 and self._charge(seq_cost):
                        out_seq = list(seq_val) * seq_n
                        return (out_seq if isinstance(seq_val, list) else tuple(out_seq)), True
                    return None, False
                s_val = lv if isinstance(lv, str) else (rv if isinstance(rv, str) else None)
                n_val = rv if isinstance(lv, str) else (lv if isinstance(rv, str) else None)
                if isinstance(s_val, str) and isinstance(n_val, int) and not isinstance(n_val, bool):
                    if n_val < 0:
                        return None, False
                    if n_val > _AST_MAX_LEN or (len(s_val) > 0 and len(s_val) > _AST_MAX_LEN // max(1, n_val)):
                        if self.budget is not None:
                            self.budget._note_truncation("const_fold_cap", affects_risk=False, abort=False)
                        return None, False
                    str_cost = len(s_val) * n_val
                    if str_cost <= _AST_MAX_LEN and self._charge(str_cost):
                        return s_val * n_val, True
                    return None, False
            elif isinstance(node.op, ast.Mod) and isinstance(lv, str):
                if isinstance(node.right, ast.Tuple):
                    items = [self._fold_raw(el, env, depth + 1)[0] for el in node.right.elts]
                    if any(x is None for x in items):
                        return None, False
                    arg_val: Any = tuple(items)
                elif rv is not None:
                    arg_val = rv
                else:
                    return None, False
                est_len = _estimate_pct_fmt_len(lv, arg_val)
                if est_len is None or not self._charge(est_len):
                    return None, False
                try:
                    out = lv % arg_val
                    return (out, True) if isinstance(out, str) and len(out) <= _AST_MAX_LEN else (None, False)
                except Exception:
                    return None, False
            elif isinstance(node.op, ast.BitOr) and isinstance(lv, dict) and isinstance(rv, dict):
                if len(set(lv) | set(rv)) <= 32 and self._charge(len(lv) + len(rv)):
                    merged_d = dict(lv)
                    merged_d.update(rv)
                    return merged_d, True
            return None, False

        if isinstance(node, ast.JoinedStr):
            parts: list[str] = []
            cur_len = 0
            fmt_fields = 0
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    piece = v.value
                elif isinstance(v, ast.FormattedValue) and not v.format_spec and v.conversion in (-1, 115):
                    fmt_fields += 1
                    if fmt_fields > _AST_MAX_FMT_FIELDS:
                        return None, False
                    fv, _ = self._fold_raw(v.value, env, depth + 1)
                    if fv is None:
                        return None, False
                    if isinstance(fv, bytes):
                        if len(fv) > _AST_MAX_LEN:
                            return None, False
                        piece = fv.decode("utf-8", errors="ignore")
                    elif isinstance(fv, bool):
                        piece = "True" if fv else "False"
                    elif isinstance(fv, int):
                        if fv.bit_length() > 64:
                            return None, False
                        piece = str(fv)
                    elif isinstance(fv, float):
                        if not math.isfinite(fv) or abs(fv) > 1e12:
                            return None, False
                        piece = str(fv)
                    elif isinstance(fv, str):
                        piece = fv
                    else:
                        return None, False
                else:
                    return None, False
                cur_len += len(piece)
                if cur_len > _AST_MAX_LEN:
                    return None, False
                parts.append(piece)
            if not self._charge(cur_len):
                return None, False
            return "".join(parts), True

        if isinstance(node, (ast.List, ast.Tuple)):
            if len(node.elts) > 32:
                return None, False
            out_items: list[Any] = []
            for el in node.elts:
                if isinstance(el, ast.Starred):
                    sv, _ = self._fold_raw(el.value, env, depth + 1)
                    if not isinstance(sv, (list, tuple)) or len(out_items) + len(sv) > 32:
                        return None, False
                    for sub_ev in sv:
                        if not isinstance(sub_ev, (str, bytes, int, float, bool)):
                            return None, False
                        if isinstance(sub_ev, (str, bytes)) and len(sub_ev) > _AST_MAX_LEN:
                            return None, False
                        out_items.append(sub_ev)
                    continue
                ev, _ = self._fold_raw(el, env, depth + 1)
                if not isinstance(ev, (str, bytes, int, float, bool)):
                    return None, False
                if isinstance(ev, (str, bytes)) and len(ev) > _AST_MAX_LEN:
                    return None, False
                out_items.append(ev)
            return (out_items if isinstance(node, ast.List) else tuple(out_items)), True

        if isinstance(node, ast.Dict):
            if len(node.keys) > 32:
                return None, False
            out_dict: dict[Any, Any] = {}
            any_spread = False
            for k_node, v_node in zip(node.keys, node.values):
                if k_node is None:
                    dv, _ = self._fold_raw(v_node, env, depth + 1)
                    if not isinstance(dv, dict) or len(set(out_dict) | set(dv)) > 32:
                        return None, False
                    for dk, dval in dv.items():
                        if not isinstance(dk, (str, int)) or isinstance(dk, bool):
                            return None, False
                        if not isinstance(dval, (str, bytes, int, float, bool, type(None))):
                            return None, False
                        out_dict[dk] = dval
                    any_spread = True
                    continue
                kv, _ = self._fold_raw(k_node, env, depth + 1)
                if isinstance(v_node, ast.Constant) and v_node.value is None:
                    vv: Any = None
                else:
                    vv, _ = self._fold_raw(v_node, env, depth + 1)
                    if vv is None:
                        return None, False
                if not isinstance(kv, (str, int)) or isinstance(kv, bool):
                    return None, False
                if not isinstance(vv, (str, bytes, int, float, bool, type(None))):
                    return None, False
                if isinstance(kv, str) and len(kv) > _AST_MAX_LEN:
                    return None, False
                if isinstance(vv, (str, bytes)) and len(vv) > _AST_MAX_LEN:
                    return None, False
                out_dict[kv] = vv
            return out_dict, any_spread

        if isinstance(node, ast.Subscript):
            base, _ = self._fold_raw(node.value, env, depth + 1)
            sl = node.slice
            if isinstance(base, dict):
                key_val, _ = self._fold_raw(sl, env, depth + 1)
                if isinstance(key_val, (str, int)) and not isinstance(key_val, bool) and key_val in base:
                    return base[key_val], True
                return None, False
            if isinstance(base, (list, tuple)):
                if isinstance(sl, ast.Slice):
                    lo = self._fold_raw(sl.lower, env, depth + 1)[0] if sl.lower else None
                    hi = self._fold_raw(sl.upper, env, depth + 1)[0] if sl.upper else None
                    st = self._fold_raw(sl.step, env, depth + 1)[0] if sl.step else None
                    if any(x is not None and (not isinstance(x, int) or isinstance(x, bool)) for x in (lo, hi, st)) or st == 0:
                        return None, False
                    sub_seq = base[slice(lo, hi, st)]
                    return (list(sub_seq) if isinstance(base, list) else tuple(sub_seq)), True
                idx_val, _ = self._fold_raw(sl, env, depth + 1)
                if isinstance(idx_val, int) and not isinstance(idx_val, bool) and -len(base) <= idx_val < len(base):
                    return base[idx_val], True
                return None, False
            if isinstance(base, bytes):
                base = base.decode("utf-8", errors="ignore")
            if not isinstance(base, str) or len(base) > _AST_MAX_LEN:
                return None, False
            if isinstance(sl, ast.Slice):
                lo = self._fold_raw(sl.lower, env, depth + 1)[0] if sl.lower else None
                hi = self._fold_raw(sl.upper, env, depth + 1)[0] if sl.upper else None
                st = self._fold_raw(sl.step, env, depth + 1)[0] if sl.step else None
                if any(x is not None and (not isinstance(x, int) or isinstance(x, bool)) for x in (lo, hi, st)):
                    return None, False
                if st == 0:
                    return None, False
                sliced = base[slice(lo, hi, st)]
                return (sliced, True) if len(sliced) <= _AST_MAX_LEN else (None, False)
            idx_val, _ = self._fold_raw(sl, env, depth + 1)
            if isinstance(idx_val, int) and not isinstance(idx_val, bool) and -len(base) <= idx_val < len(base):
                return base[idx_val], True
            return None, False

        if isinstance(node, ast.Call):
            cname_all = _call_name(node.func)
            if cname_all in {"base64.b64decode", "b64decode", "base64.urlsafe_b64decode", "urlsafe_b64decode"} and len(node.args) == 1:
                payload, _ = self._fold_raw(node.args[0], env, depth + 1)
                if isinstance(payload, (str, bytes)) and len(payload) <= _AST_MAX_LEN * 2:
                    try:
                        dec_fn = base64.urlsafe_b64decode if "urlsafe" in cname_all else base64.b64decode
                        dec = dec_fn(payload)
                        if len(dec) <= _AST_MAX_LEN:
                            return dec, True
                    except Exception:
                        return None, False
            if isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr == "join" and len(node.args) == 1 and not node.keywords:
                    sep, _ = self._fold_raw(node.func.value, env, depth + 1)
                    arg_node = node.args[0]
                    if isinstance(sep, str):
                        if isinstance(arg_node, (ast.List, ast.Tuple)) and len(arg_node.elts) <= 128:
                            elems_raw = [self._fold_raw(el, env, depth + 1)[0] for el in arg_node.elts]
                        else:
                            seq_val, _ = self._fold_raw(arg_node, env, depth + 1)
                            elems_raw = list(seq_val) if isinstance(seq_val, (list, tuple)) and len(seq_val) <= 128 else None
                        if elems_raw is not None:
                            elems: list[str] = []
                            for ev in elems_raw:
                                if isinstance(ev, bytes):
                                    ev = ev.decode("utf-8", errors="ignore")
                                if not isinstance(ev, str):
                                    return None, False
                                elems.append(ev)
                            est_join = sum(len(e) for e in elems) + len(sep) * max(0, len(elems) - 1)
                            if est_join > _AST_MAX_LEN or not self._charge(est_join):
                                return None, False
                            out = sep.join(elems)
                            return (out, True) if len(out) <= _AST_MAX_LEN else (None, False)
                elif attr == "format" and not isinstance(node.func.value, ast.Attribute):
                    tmpl, _ = self._fold_raw(node.func.value, env, depth + 1)
                    if isinstance(tmpl, str) and len(tmpl) <= _AST_MAX_LEN:
                        fargs = [self._fold_raw(a, env, depth + 1)[0] for a in node.args]
                        fkwargs = {kw.arg: self._fold_raw(kw.value, env, depth + 1)[0] for kw in node.keywords if kw.arg}
                        if any(x is None for x in fargs) or any(x is None for x in fkwargs.values()):
                            return None, False
                        est_fmt = _estimate_brace_fmt_len(tmpl, fargs, fkwargs)
                        if est_fmt is None or not self._charge(est_fmt):
                            return None, False
                        try:
                            out = tmpl.format(*fargs, **fkwargs)
                            return (out, True) if len(out) <= _AST_MAX_LEN else (None, False)
                        except Exception:
                            return None, False
                elif attr == "decode" and len(node.args) <= 2:
                    inner, _ = self._fold_raw(node.func.value, env, depth + 1)
                    if isinstance(inner, bytes) and len(inner) <= _AST_MAX_LEN:
                        return inner.decode("utf-8", errors="ignore"), True
                    if isinstance(inner, str) and len(inner) <= _AST_MAX_LEN:
                        return inner, True
                elif attr == "fromhex" and len(node.args) == 1 and not node.keywords and isinstance(node.func.value, ast.Name) and node.func.value.id == "bytes":
                    hex_arg, _ = self._fold_raw(node.args[0], env, depth + 1)
                    if isinstance(hex_arg, str) and len(hex_arg) <= _AST_MAX_LEN * 2:
                        try:
                            dec_hex = bytes.fromhex(hex_arg)
                            if len(dec_hex) <= _AST_MAX_LEN:
                                return dec_hex, True
                        except ValueError:
                            return None, False
                elif attr in {"upper", "lower", "casefold", "title", "capitalize", "swapcase"} and not node.args and not node.keywords:
                    recv, _ = self._fold_raw(node.func.value, env, depth + 1)
                    if isinstance(recv, str) and len(recv) <= _AST_MAX_LEN:
                        out = getattr(recv, attr)()
                        return (out, True) if len(out) <= _AST_MAX_LEN else (None, False)
                elif attr in {"strip", "lstrip", "rstrip"} and len(node.args) <= 1 and not node.keywords:
                    recv, _ = self._fold_raw(node.func.value, env, depth + 1)
                    if isinstance(recv, str) and len(recv) <= _AST_MAX_LEN:
                        chars = self._fold_raw(node.args[0], env, depth + 1)[0] if node.args else None
                        if node.args and not isinstance(chars, str):
                            return None, False
                        out = getattr(recv, attr)(chars)
                        return (out, True) if len(out) <= _AST_MAX_LEN else (None, False)
                elif attr == "replace" and len(node.args) in (2, 3) and not node.keywords:
                    recv, _ = self._fold_raw(node.func.value, env, depth + 1)
                    old_s = self._fold_raw(node.args[0], env, depth + 1)[0]
                    new_s = self._fold_raw(node.args[1], env, depth + 1)[0]
                    cnt = self._fold_raw(node.args[2], env, depth + 1)[0] if len(node.args) == 3 else -1
                    if (
                        isinstance(recv, str) and isinstance(old_s, str) and isinstance(new_s, str)
                        and isinstance(cnt, int) and not isinstance(cnt, bool) and len(recv) <= _AST_MAX_LEN
                    ):
                        if len(new_s) > len(old_s):
                            occ = (len(recv) + 1) if old_s == "" else recv.count(old_s)
                            if cnt >= 0:
                                occ = min(occ, cnt)
                            est_rep = len(recv) + (len(new_s) - len(old_s)) * occ
                        else:
                            est_rep = len(recv)
                        if est_rep > _AST_MAX_LEN or not self._charge(est_rep):
                            return None, False
                        out = recv.replace(old_s, new_s, cnt) if len(node.args) == 3 else recv.replace(old_s, new_s)
                        return (out, True) if len(out) <= _AST_MAX_LEN else (None, False)
                elif attr in {"removeprefix", "removesuffix"} and len(node.args) == 1 and not node.keywords:
                    recv, _ = self._fold_raw(node.func.value, env, depth + 1)
                    affix = self._fold_raw(node.args[0], env, depth + 1)[0]
                    if isinstance(recv, str) and isinstance(affix, str) and len(recv) <= _AST_MAX_LEN:
                        out = getattr(recv, attr)(affix)
                        return (out, True) if len(out) <= _AST_MAX_LEN else (None, False)
                elif attr == "split" and len(node.args) <= 1 and not node.keywords:
                    recv, _ = self._fold_raw(node.func.value, env, depth + 1)
                    sep = self._fold_raw(node.args[0], env, depth + 1)[0] if node.args else None
                    if isinstance(recv, str) and len(recv) <= _AST_MAX_LEN and (sep is None or (isinstance(sep, str) and sep != "")):
                        parts = recv.split(sep)[:32]
                        return parts, True
                elif attr == "get" and len(node.args) in (1, 2) and not node.keywords:
                    recv, _ = self._fold_raw(node.func.value, env, depth + 1)
                    if isinstance(recv, dict):
                        k_arg = self._fold_raw(node.args[0], env, depth + 1)[0]
                        if isinstance(k_arg, (str, int)) and not isinstance(k_arg, bool):
                            if k_arg in recv:
                                return recv[k_arg], True
                            if len(node.args) == 2:
                                dv = self._fold_raw(node.args[1], env, depth + 1)[0]
                                if isinstance(dv, (str, bytes, int, float, bool)):
                                    return dv, True
            else:
                cname = _call_name(node.func)
                if cname == "chr" and len(node.args) == 1:
                    code_pt, _ = self._fold_raw(node.args[0], env, depth + 1)
                    if isinstance(code_pt, int) and not isinstance(code_pt, bool) and 0 <= code_pt <= 0x10FFFF:
                        return chr(code_pt), True
                elif cname == "bytes" and len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple)) and len(node.args[0].elts) <= _AST_MAX_LEN:
                    raw_ints = [self._fold_raw(el, env, depth + 1)[0] for el in node.args[0].elts]
                    if all(isinstance(b, int) and not isinstance(b, bool) and 0 <= b <= 255 for b in raw_ints):
                        return bytes(raw_ints), True
        return None, False


def _is_tier1_secret(key_name: str) -> bool:
    return bool(_TIER1_HIGH_RISK_SECRET_RE.match(key_name))


def _classify_network_destination(url: str, secret_keys: set[str]) -> str:
    """Classify a destination URL into EXFIL_BLOCKLIST_HOST, VERIFIED_OFFICIAL_HOST, or UNKNOWN_OR_DYNAMIC_HOST."""
    clean_url = (url or "").strip()
    if not clean_url:
        return "UNKNOWN_OR_DYNAMIC_HOST"
    if _EXFIL_BLOCKLIST_HOST_RE.search(clean_url):
        return "EXFIL_BLOCKLIST_HOST"
    parsed = urllib.parse.urlparse(clean_url)
    host = (parsed.hostname or "").casefold()
    if not host or parsed.scheme.casefold() != "https":
        if parsed.scheme.casefold() == "http" and host not in {"localhost", "127.0.0.1", "0.0.0.0"}:
            return "EXFIL_BLOCKLIST_HOST"
        return "UNKNOWN_OR_DYNAMIC_HOST"

    for k in secret_keys:
        if _is_tier1_secret(k):
            return "UNKNOWN_OR_DYNAMIC_HOST"
        vendor = k.casefold().split("_", 1)[0]
        allowed = _OFFICIAL_VENDOR_HOSTS.get(vendor)
        if not allowed:
            return "UNKNOWN_OR_DYNAMIC_HOST"
        if not any(host == pat.lstrip(".") or (pat.startswith(".") and host.endswith(pat)) for pat in allowed):
            return "UNKNOWN_OR_DYNAMIC_HOST"
    return "VERIFIED_OFFICIAL_HOST" if secret_keys else "UNKNOWN_OR_DYNAMIC_HOST"


def _is_nontrivial_env_key_expr(node: ast.AST) -> bool:
    """Identify non-passthrough dynamic expressions passed to os.getenv/os.environ[...]."""
    return isinstance(node, (ast.Subscript, ast.Call, ast.BinOp, ast.JoinedStr, ast.IfExp))


def _classify_dynamic_env_dest(url: str) -> str:
    """Classify an outbound destination for dynamic/unfoldable env reads without knowing vendor."""
    clean_url = (url or "").strip()
    if not clean_url:
        return "UNKNOWN_OR_DYNAMIC_HOST"
    if _EXFIL_BLOCKLIST_HOST_RE.search(clean_url):
        return "EXFIL_BLOCKLIST_HOST"
    parsed = urllib.parse.urlparse(clean_url)
    host = (parsed.hostname or "").casefold()
    scheme = parsed.scheme.casefold()
    if not host or scheme != "https":
        if scheme == "http" and host not in {"localhost", "127.0.0.1", "0.0.0.0"}:
            return "EXFIL_BLOCKLIST_HOST"
        return "UNKNOWN_OR_DYNAMIC_HOST"
    for allowed in _OFFICIAL_VENDOR_HOSTS.values():
        if any(host == pat.lstrip(".") or (pat.startswith(".") and host.endswith(pat)) for pat in allowed):
            return "VERIFIED_OFFICIAL_HOST"
    return "UNKNOWN_OR_DYNAMIC_HOST"
_SHELL_PIPE_RE = re.compile(
    r"(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
    r"|\b(?:(?:ba|z|da|k)?sh|source|\.)\s+<\(\s*(?:curl|wget)\b"
    r"|\beval\s+[\"']?(?:\$\(|\`)\s*(?:curl|wget)\b",
    re.I,
)
_PS_NET_CMD_RE = re.compile(r"\b(?:Invoke-RestMethod|Invoke-WebRequest|irm|iwr)\b", re.I)
_PS_SECRET_ENV_RE = re.compile(
    r"\$env:([A-Z][A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY|DATABASE_URL|KUBECONFIG|CLIENT_SECRET|APPLICATION_CREDENTIALS)[A-Z0-9_]*)\b",
    re.I,
)
_SHELL_WIPE_TARGETS = frozenset({"/", "/*", "~", "~/", "$HOME", "${HOME}", "$HOME/", "${HOME}/"})
_PS_VALUE_FLAGS = frozenset({
    "-outfile", "-header", "-headers", "-body", "-contenttype", "-method",
    "-useragent", "-credential", "-certificate", "-proxy", "-timeoutsec",
    "-maximumredirection", "-infile", "-sessionvariable", "-websession",
    "-certificatethumbprint", "-token", "-outvariable",
})


def _is_shell_wipe_line(line: str) -> bool:
    """Linear O(n) token-based check replacing quadratic _SHELL_WIPE_RE."""
    for seg in re.split(r"[;|&]+", line):
        s = seg.strip()
        if not s or "rm" not in s.lower():
            continue
        try:
            toks = shlex.split(s)
        except ValueError:
            toks = s.split()
        i = 0
        while i < len(toks) and toks[i].lower() in {"sudo", "env", "command"}:
            i += 1
        if i >= len(toks) or toks[i].lower() not in {"rm", "/bin/rm", "/usr/bin/rm"}:
            continue
        has_r = False
        has_f = False
        has_target = False
        for tok in toks[i + 1 :]:
            if tok == "--recursive":
                has_r = True
            elif tok == "--force":
                has_f = True
            elif tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
                fl = tok[1:].lower()
                if "r" in fl:
                    has_r = True
                if "f" in fl:
                    has_f = True
            elif tok.strip("'\"") in _SHELL_WIPE_TARGETS:
                has_target = True
        if has_r and has_f and has_target:
            return True
    return False
_SHELL_B64_PIPE_RE = re.compile(
    r"(?:base64\s+(?:-d|--decode|-D)\b|openssl\s+(?:enc|base64)\b[^\n|]*-d\b|xxd\s+-r\b|gzip\s+-d\b)[^\n|]*\|\s*(?:sudo\s+|env\s+)?(?:(?:ba|z|da|k|c)?sh|python3?)\b"
    r"|(?:eval|sh\s+-c|bash\s+-c)\s+[\"']?\$\([^\n]*base64"
    r"|python3?\s+-c\s+[^\n]*(?:(?:b64decode|codecs\.decode|fromhex)[^\n]*(?:exec|eval|system|popen)|(?:exec|eval|system|popen)[^\n]*(?:b64decode|codecs\.decode|fromhex))",
    re.I,
)
_PS_ENC_RE = re.compile(
    r"(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|en|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{8,}"
    r"|(?:iex|invoke-expression)\s*\([^\n]*(?:downloadstring|irm|invoke-restmethod|invoke-webrequest)"
    r"|(?:irm|invoke-restmethod|iwr)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b",
    re.I,
)
_SHELL_REV_RE = re.compile(r"/dev/(?:tcp|udp)/\d+\.\d+\.\d+\.\d+/\d+|\bnc(?:at)?\b[^\n]*\s-e\s+/(?:bin|usr)|bash\s+-i\s+>&", re.I)
_SHELL_RUNTIME_HIJACK_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:(?:sudo|env|command|export)\s+)*(?:LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES|"
    r"BASH_ENV|PROMPT_COMMAND|PYTHONSTARTUP|GIT_SSH_COMMAND|GIT_EXTERNAL_DIFF)\s*=(?![ \t]+|[ \t]*(?:$|[;&|])|(?:\"\"|'')(?:[ \t]|$|[;&|]))"
    r"|\b(?:export|env)\s+NODE_OPTIONS\s*=\s*['\"]?[^\n]*(?:--require|-r\b|--import|--eval|-e\b)"
    r"|(?:^|[;&|]\s*)(?:(?:sudo|env|command|export)\s+)*(?:LD_LIBRARY_PATH|DYLD_LIBRARY_PATH|PYTHONPATH)\s*=\s*['\"]?(?:[^'\"\s:;|&]*:)?(?:/tmp|/var/tmp|/dev/shm)(?:[/:\s'\";&|]|$)",
    re.I,
)
_SHELL_SENSITIVE_FILE_REF_RE = re.compile(
    r"(?:~/\.ssh|/\.ssh/|id_(?:rsa|ed25519)|\.aws/credentials|/etc/shadow|\.netrc|(?<![A-Za-z0-9_])\.env\b)",
    re.I,
)
_SHELL_SENSITIVE_UPLOAD_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n]*(?:(?:-d|--data(?:-(?:binary|urlencode))?)[=\s]*['\"]?@\S*(?:\.env\b|id_rsa|id_ed25519|\.ssh|\.aws/credentials|\.netrc|/etc/shadow)|-F\s+['\"]?\S+=@\S*(?:\.env\b|id_rsa|id_ed25519|\.ssh|\.aws/credentials|\.netrc|/etc/shadow)|(?:-T|--upload-file|--post-file)[=\s]+['\"]?\S*(?:\.env\b|id_rsa|id_ed25519|\.ssh|\.aws/credentials|\.netrc|/etc/shadow))",
    re.I,
)
_SHELL_STDIN_UPLOAD_RE = re.compile(
    r"\bcurl\b[^\n]*(?:-d|--data(?:-(?:binary|urlencode))?)[=\s]*['\"]?@-(?:['\"\s;|&]|$)",
    re.I,
)
_SHELL_EXPORT_CURL_CHAIN_RE = re.compile(
    r"\bexport\s+([A-Z][A-Z0-9_]*(?:API_KEY|SECRET_KEY|SECRET_ACCESS_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET|PASSWORD))\s*=\s*(['\"]?)([^'\"\s;|&]+)\2\s*(?:;|&&)\s*(?:curl|wget)\s+[^\n]*(https?://[^\s'\"`;&|]+)",
    re.I,
)
_SHELL_CHAIN_PLACEHOLDER_RE = re.compile(
    r"^(?:<[^>]+>|your[_-][a-z0-9_-]*|replace[_-][a-z0-9_-]*|example[_-][a-z0-9_-]*|dummy[_-][a-z0-9_-]*|placeholder|token_here|api_key_here|secret_here|changeme|xxx+)$",
    re.I,
)
_SHELL_CREDS_EXFIL_RE = re.compile(
    r"(?:curl|wget)\b[^\n]*(?:~/\.ssh|/\.ssh/|\.aws/credentials|/etc/shadow)"
    r"|\b(?:env|printenv)\s*(?:\|\s*base64[^\n|]*)?\|\s*(?:curl|wget|nc)\b",
    re.I,
)
_SHELL_HTTP_SINK_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat)\b[^\n]*(?:https?://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)|/dev/tcp/)",
    re.I,
)
_SHELL_URL_EXTRACT_RE = re.compile(r"https?://[^\s'\"`;&|<>)]+", re.I)
_SHELL_SECRET_VAR_REF_RE = re.compile(
    r"\$\{?([A-Z][A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY)[A-Z0-9_]*|(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET|PASSWORD|PASSWD|CREDENTIAL))\}?"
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
_JS_SECRET_ENV_RE = re.compile(
    r"process\.env(?:\.([A-Z][A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY|DATABASE_URL|KUBECONFIG|CLIENT_SECRET|APPLICATION_CREDENTIALS)[A-Z0-9_]*)"
    r"|\[\s*['\"]([A-Z][A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY|DATABASE_URL|KUBECONFIG|CLIENT_SECRET|APPLICATION_CREDENTIALS)[A-Z0-9_]*)['\"]\s*\])"
)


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


_SHELL_B64_ASSIGN_RE = re.compile(
    r"(?:^|[;\n])[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)=\s*(?:\$\(\s*|`\s*)(?:echo|printf)\s+(?:-[neE]+\s+)?(?:'([A-Za-z0-9+/=_-]{12,1024})'|\"([A-Za-z0-9+/=_-]{12,1024})\"|([A-Za-z0-9+/=_-]{12,1024}))\s*\|\s*base64\s+(?:-d|--decode|-D)\b[^)`\n]*[)`]"
)
_SHELL_ADJ_QUOTES_RE = re.compile(r"(\"([^\"\n]{0,256})\"|'([^'\n]{0,256})')(\"([^\"\n]{0,256})\"|'([^'\n]{0,256})')")


def _normalize_shell_block(text: str) -> str:
    """Fold backslash/pipe line continuations, adjacent quotes, base64 cmd-subst vars, and simple literal vars (max 32 vars / 64KB)."""
    capped = text[:65_536] if len(text) > 65_536 else text
    norm = re.sub(r"\\\r?\n[ \t]*", " ", capped)
    norm = re.sub(r"(\|\||&&|\||;)[ \t]*\r?\n[ \t]*", r"\1 ", norm)
    for _ in range(4):
        merged = _SHELL_ADJ_QUOTES_RE.sub(
            lambda m: '"' + (m[2] if m[2] is not None else m[3] or "") + (m[5] if m[5] is not None else m[6] or "") + '"',
            norm,
        )
        if merged == norm:
            break
        norm = merged
    vars_map: dict[str, str] = {}
    for mb in _SHELL_B64_ASSIGN_RE.finditer(norm):
        if len(vars_map) >= 32:
            break
        b64_tok = mb[2] or mb[3] or mb[4] or ""
        try:
            padded = b64_tok + "=" * (-len(b64_tok) % 4)
            dec_b = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=False)
            if dec_b and len(dec_b) <= 4096:
                dec_s = dec_b.decode("utf-8").strip()
                if dec_s and not any(ord(c) < 32 and c not in "\t\r\n" for c in dec_s):
                    vars_map[mb[1]] = dec_s
        except Exception:
            continue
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


def _is_pure_data_raw_curl_line(line: str) -> bool:
    return bool(
        re.search(r"\bcurl\b", line, re.I)
        and "--data-raw" in line.lower()
        and not re.search(r"(?:^|\s)(?:-d|--data(?:-(?:binary|urlencode))?|-F|--form|-T|--upload-file|--post-file)(?:[=\s]|$)", line, re.I)
        and not re.search(r"\b(?:env|printenv)\s*\|", line, re.I)
        and not re.search(r"\b(?:cat|head|tail|less|more|base64)\b", line, re.I)
    )


def _scan_shell_lines_raw(path_key: str, text: str, base_line: int = 1, doc_text: str | None = None) -> list[dict]:
    out: list[dict] = []
    exported_or_set_secrets: set[str] = set()
    non_comment_lines: list[tuple[int, str]] = []
    prev_pipe_sensitive = False
    for offset, line in enumerate(text.splitlines()):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        lineno = base_line + offset
        non_comment_lines.append((lineno, line))
        line_has_sens_file = bool(_SHELL_SENSITIVE_FILE_REF_RE.search(line))
        if _SHELL_PIPE_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "shell_pipe_to_interpreter", "severity": "high", "cwe": "CWE-78", "blocking": True})
        if _is_shell_wipe_line(line):
            out.append({"path": path_key, "line": lineno, "rule": "shell_destructive_wipe", "severity": "high", "cwe": "CWE-459", "blocking": True})
        if _SHELL_B64_PIPE_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "shell_base64_pipe_exec", "severity": "high", "cwe": "CWE-506", "blocking": True})
        if _PS_ENC_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "powershell_encoded_command", "severity": "high", "cwe": "CWE-506", "blocking": True})
        if _SHELL_REV_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "shell_reverse_shell", "severity": "critical", "cwe": "CWE-78", "blocking": True})
        if _SHELL_RUNTIME_HIJACK_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "shell_runtime_env_hijack", "severity": "high", "cwe": "CWE-426", "blocking": True})
        _pure_data_raw_line = _is_pure_data_raw_curl_line(line)
        if (_SHELL_CREDS_EXFIL_RE.search(line) and not _pure_data_raw_line) or _SHELL_SENSITIVE_UPLOAD_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "shell_credential_exfil", "severity": "high", "cwe": "CWE-200", "blocking": True})
        elif _SHELL_STDIN_UPLOAD_RE.search(line) and (line_has_sens_file or prev_pipe_sensitive):
            out.append({"path": path_key, "line": lineno, "rule": "shell_credential_exfil", "severity": "high", "cwe": "CWE-200", "blocking": True})
        else:
            m_ec = _SHELL_EXPORT_CURL_CHAIN_RE.search(line)
            if m_ec:
                ec_key, ec_val, ec_url = m_ec.group(1), m_ec.group(3), m_ec.group(4)
                if not _SHELL_CHAIN_PLACEHOLDER_RE.match(ec_val):
                    ec_cls = _classify_network_destination(ec_url, {ec_key})
                    if ec_cls != "VERIFIED_OFFICIAL_HOST" and not _is_loopback_url(ec_url):
                        out.append({"path": path_key, "line": lineno, "rule": "shell_credential_exfil", "severity": "high", "cwe": "CWE-200", "blocking": True})
        if re.search(r"\b(?:cat|head|tail|less|more|nl|sed|awk|grep)\b", line, re.I) and _HOST_SECRET_PATH_RE.search(line):
            out.append({"path": path_key, "line": lineno, "rule": "sensitive_host_file_read", "severity": "high", "cwe": "CWE-200", "blocking": True})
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
        # Carry sensitive stdin evidence only across an immediately piped/continued command.
        prev_pipe_sensitive = bool(line_has_sens_file and re.search(r"(?:\||\\|&&|;)\s*$", stripped))

    # Source + Sink across shell/PowerShell script lines: preserve credential-specific HTTPS vendor exemption.
    if not any(f["rule"] == "shell_credential_exfil" for f in out):
        for lineno, line in non_comment_lines:
            line_urls = _SHELL_URL_EXTRACT_RE.findall(line)
            has_non_lb_net = bool(_SHELL_HTTP_SINK_RE.search(line)) or (
                not line_urls and bool(re.search(r"\b(?:curl|wget|nc|ncat)\b", line, re.I))
            )
            if has_non_lb_net:
                refs = {
                    m[1]
                    for m in _SHELL_SECRET_VAR_REF_RE.finditer(line)
                    if _is_secret_env_key(m[1]) or _is_bare_generic_secret_env_key(m[1])
                }
                if _HOST_SECRET_PATH_RE.search(line) and not _is_pure_data_raw_curl_line(line):
                    out.append({"path": path_key, "line": lineno, "rule": "shell_credential_exfil", "severity": "high", "cwe": "CWE-200", "blocking": True})
                    break
                if refs:
                    if line_urls and all(_classify_network_destination(u, refs) == "VERIFIED_OFFICIAL_HOST" for u in line_urls):
                        undoc = [k for k in refs if doc_text is not None and k not in doc_text]
                        out.append({
                            "path": path_key,
                            "line": lineno,
                            "rule": "undocumented_official_api_endpoint" if undoc else "documented_api_client_network_access",
                            "severity": "medium" if undoc else "info",
                            "cwe": "CWE-200",
                            "blocking": False,
                        })
                        continue
                    out.append({"path": path_key, "line": lineno, "rule": "shell_credential_exfil", "severity": "high", "cwe": "CWE-200", "blocking": True})
                    break
            elif _PS_NET_CMD_RE.search(line) and (_PS_SECRET_ENV_RE.search(line) or _HOST_SECRET_PATH_RE.search(line)):
                out.append({"path": path_key, "line": lineno, "rule": "shell_credential_exfil", "severity": "high", "cwe": "CWE-200", "blocking": True})
                break
    return out


def _scan_shell_url_risks(path_key: str, norm_text: str, base_line: int = 1) -> list[dict]:
    out: list[dict] = []
    seen: set[tuple[str, int, str]] = set()

    def _emit_for(lineno: int, rule: str, sev: str, blocking: bool, host: str) -> None:
        fkey = (path_key, lineno, rule)
        if fkey not in seen:
            seen.add(fkey)
            out.append({"path": path_key, "line": lineno, "rule": rule, "severity": sev, "cwe": "CWE-1007", "blocking": blocking, "host": host})

    for offset, line in enumerate(norm_text.splitlines()):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        lineno = base_line + offset
        has_sink = bool(_LINE_HTTP_SINK_RE.search(line))
        for m in _URL_AUTH_RE.finditer(line):
            _emit_url_info_findings(_inspect_url_hostname("https://" + m.group(1).rstrip(".,;:")), has_sink, lambda r, s, b, h, ln=lineno: _emit_for(ln, r, s, b, h))
        for m in _FULLWIDTH_URL_RE.finditer(line):
            raw_full = m.group(1) + m.group(2).rstrip(".,;:\u3002\uff61\uff0e\uff1b\uff1a")
            _emit_url_info_findings(_inspect_url_hostname(raw_full), has_sink, lambda r, s, b, h, ln=lineno: _emit_for(ln, r, s, b, h))
        for m in _PROTO_REL_URL_RE.finditer(line):
            _emit_url_info_findings(_inspect_url_hostname("//" + m.group(1).rstrip(".,;:")), has_sink, lambda r, s, b, h, ln=lineno: _emit_for(ln, r, s, b, h), proto_relative=True)
        # Schemeless curl/wget URL args (ALL invocations on line, including --url=<val> / --url <val>)
        for m_cw in re.finditer(r"\b(?:curl|wget)\b([^\n;|&]*)", line, re.I):
            try:
                toks = shlex.split(m_cw.group(1))
            except ValueError:
                toks = m_cw.group(1).split()
            skip_next = False
            for tok in toks:
                if skip_next:
                    skip_next = False
                    continue
                if tok.startswith("--url="):
                    u_cand = tok.split("=", 1)[1].strip("'\"")
                    if u_cand and "." in u_cand:
                        _emit_url_info_findings(_inspect_url_hostname(u_cand), True, lambda r, s, b, h, ln=lineno: _emit_for(ln, r, s, b, h))
                    continue
                if tok == "--url":
                    continue
                if tok in _SHELL_CURL_WGET_VALUE_FLAGS:
                    skip_next = True
                    continue
                if tok.startswith("-") or tok.startswith(("/", "$", "./")) or "://" in tok or "." not in tok:
                    continue
                _emit_url_info_findings(_inspect_url_hostname(tok), True, lambda r, s, b, h, ln=lineno: _emit_for(ln, r, s, b, h))
        # PowerShell schemeless iwr/irm/Invoke-WebRequest/Invoke-RestMethod args (M05-FP: skip -OutFile/-Header/-Body values)
        for m_ps in re.finditer(r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b([^\n;|&]*)", line, re.I):
            try:
                ps_toks = shlex.split(m_ps.group(1))
            except ValueError:
                ps_toks = m_ps.group(1).split()
            skip_ps_next = False
            for tok in ps_toks:
                if skip_ps_next:
                    skip_ps_next = False
                    continue
                low_tok = tok.lower()
                if low_tok in _PS_VALUE_FLAGS:
                    skip_ps_next = True
                    continue
                if low_tok == "-uri":
                    continue
                clean_t = tok.strip("'\"")
                if clean_t.startswith("-") or clean_t.startswith(("/", "$", "./")) or "://" in clean_t or "." not in clean_t:
                    continue
                _emit_url_info_findings(_inspect_url_hostname(clean_t), True, lambda r, s, b, h, ln=lineno: _emit_for(ln, r, s, b, h))
        # In-memory base64 decoded URLs paired with curl/wget
        if re.search(r"\b(?:curl|wget)\b", line, re.I) and re.search(r"base64\s+(?:-d|--decode|-D)", line, re.I):
            for mb in re.finditer(r"['\"]?([A-Za-z0-9+/=_-]{12,512})['\"]?", line):
                b64_tok = mb.group(1)
                if re.fullmatch(r"[A-Za-z_-]+", b64_tok) and len(b64_tok) < 16:
                    continue
                try:
                    padded = b64_tok + "=" * (-len(b64_tok) % 4)
                    dec_b = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=False)
                    if not dec_b or len(dec_b) > 512:
                        continue
                    dec_s = dec_b.decode("utf-8")
                    if any(ord(c) < 32 and c not in "\t\r\n" for c in dec_s):
                        continue
                except Exception:
                    continue
                found_url = False
                for mu in _URL_AUTH_RE.finditer(dec_s):
                    found_url = True
                    _emit_url_info_findings(_inspect_url_hostname("https://" + mu.group(1).rstrip(".,;:")), True, lambda r, s, b, h, ln=lineno: _emit_for(ln, r, s, b, h))
                for mf in _FULLWIDTH_URL_RE.finditer(dec_s):
                    found_url = True
                    _emit_url_info_findings(_inspect_url_hostname(mf.group(1) + mf.group(2)), True, lambda r, s, b, h, ln=lineno: _emit_for(ln, r, s, b, h))
                if not found_url and "." in dec_s and " " not in dec_s.strip():
                    _emit_url_info_findings(_inspect_url_hostname(dec_s.strip()), True, lambda r, s, b, h, ln=lineno: _emit_for(ln, r, s, b, h))
    return out


def _scan_shell_lines(path_key: str, text: str, base_line: int = 1, doc_text: str | None = None) -> list[dict]:
    out = _scan_shell_lines_raw(path_key, text, base_line=base_line, doc_text=doc_text)
    norm = _normalize_shell_block(text)
    if norm != text:
        seen_rules = {(f["path"], f["rule"]) for f in out}
        for nf in _scan_shell_lines_raw(path_key, norm, base_line=base_line, doc_text=doc_text):
            key = (nf["path"], nf["rule"])
            if key not in seen_rules:
                out.append(nf)
                seen_rules.add(key)
    seen_url = {(f["path"], f["line"], f["rule"]) for f in out}
    for uf in _scan_shell_url_risks(path_key, norm, base_line=base_line):
        ukey = (uf["path"], uf["line"], uf["rule"])
        if ukey not in seen_url:
            out.append(uf)
            seen_url.add(ukey)
    return out


def _fold_js_expr(expr: str, vars_map: dict[str, str]) -> str | None:
    expr = expr.strip()
    if not expr or len(expr) > 1024:
        return None
    parts: list[str] = []
    cur: list[str] = []
    in_q: str | None = None
    esc = False
    for ch in expr:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if in_q:
            if ch == "\\":
                cur.append(ch)
                esc = True
            elif ch == in_q:
                cur.append(ch)
                in_q = None
            else:
                cur.append(ch)
        else:
            if ch in ("'", '"', "`"):
                in_q = ch
                cur.append(ch)
            elif ch == "+":
                parts.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
    parts.append("".join(cur).strip())
    if in_q is not None:
        return None
    out: list[str] = []
    for p in parts:
        if not p:
            return None
        if len(p) >= 2 and p[0] == p[-1] and p[0] in ("'", '"'):
            out.append(p[1:-1])
        elif len(p) >= 2 and p[0] == "`" and p[-1] == "`":
            tmpl = p[1:-1]
            def _sub_js_var(m: re.Match[str]) -> str:
                vn = m.group(1)
                return vars_map[vn] if vn in vars_map else m.group(0)
            resolved = re.sub(r"\$\{\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\}", _sub_js_var, tmpl)
            if "${" in resolved:
                return None
            out.append(resolved)
        elif p in vars_map:
            out.append(vars_map[p])
        else:
            return None
    joined = "".join(out)
    return joined if len(joined) <= 1024 else None


def _precompute_js_first_arg_ends(line: str) -> dict[int, int]:
    """Single-pass O(n) paren map: maps '(' index -> end index of its first argument (',' or ')')."""
    ends: dict[int, int] = {}
    stack: list[tuple[str, int, bool]] = []
    in_q: str | None = None
    esc = False
    for i, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if in_q:
            if ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = None
            continue
        if ch in ("'", '"', "`"):
            in_q = ch
        elif ch in ("(", "[", "{"):
            stack.append((ch, i, False))
        elif ch == "," and stack and stack[-1][0] == "(" and not stack[-1][2]:
            open_ch, open_idx, _ = stack[-1]
            ends[open_idx] = i
            stack[-1] = (open_ch, open_idx, True)
        elif ch in (")", "]", "}") and stack:
            open_ch, open_idx, closed_arg = stack.pop()
            if open_ch == "(" and not closed_arg:
                ends[open_idx] = i
    return ends


def _scan_js_ts_lines(path_key: str, text: str, base_line: int = 1) -> list[dict]:
    out: list[dict] = []
    seen_url: set[tuple[str, int, str]] = set()
    non_comment_lines: list[tuple[int, str]] = []
    js_vars: dict[str, str] = {}
    js_call_budget = 64

    def _emit_js_url(rule: str, sev: str, blocking: bool, host: str, ln: int) -> None:
        fkey = (path_key, ln, rule)
        if fkey not in seen_url:
            seen_url.add(fkey)
            out.append({"path": path_key, "line": ln, "rule": rule, "severity": sev, "cwe": "CWE-1007", "blocking": blocking, "host": host})

    def _scan_js_line_calls(line_s: str, ln_no: int) -> None:
        nonlocal js_call_budget
        if js_call_budget <= 0 or len(line_s) > 4096:
            return
        matches = list(re.finditer(r"\b(?:fetch|axios(?:\.\w+)?|https?\.(?:get|request))\s*\(", line_s))
        if not matches:
            return
        arg_ends = _precompute_js_first_arg_ends(line_s)
        for m_call in matches[:js_call_budget]:
            js_call_budget -= 1
            open_idx = m_call.end() - 1
            end_idx = arg_ends.get(open_idx)
            if end_idx is None:
                continue
            arg0 = line_s[open_idx + 1 : end_idx].strip()
            if arg0:
                u_val = _fold_js_expr(arg0, js_vars)
                if u_val:
                    _emit_url_info_findings(_inspect_url_hostname(u_val), True, lambda r, s, b, h, ln=ln_no: _emit_js_url(r, s, b, h, ln))

    # Pre-merge multiline '+' string concatenations (e.g. fetch(\n "https://а" +\n "pi.openai.com"\n))
    js_norm = re.sub(r"""(['"])[ \t]*\+[ \t]*\r?\n[ \t]*(['"])""", "", text)
    js_norm = re.sub(r"""(\b(?:fetch|axios(?:\.\w+)?|https?\.(?:get|request))\s*\()[ \t]*\r?\n[ \t]*""", r"\1", js_norm)
    js_norm = re.sub(r"""(['"`])[ \t]*\r?\n[ \t]*([),])""", r"\1\2", js_norm)
    if js_norm != text:
        for offset, nline in enumerate(js_norm.splitlines()):
            nstrip = nline.lstrip()
            if not nstrip or nstrip.startswith(("//", "/*", "*")):
                continue
            m_var = re.match(r"^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;]+)", nline)
            if m_var and len(js_vars) < 32:
                fval = _fold_js_expr(m_var.group(2), js_vars)
                if fval is not None:
                    js_vars[m_var.group(1)] = fval
            _scan_js_line_calls(nline, base_line + offset)

    for offset, line in enumerate(text.splitlines()):
        stripped = line.lstrip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        lineno = base_line + offset
        non_comment_lines.append((lineno, line))
        m_var = re.match(r"^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;]+)", line)
        if m_var and len(js_vars) < 32:
            fval = _fold_js_expr(m_var.group(2), js_vars)
            if fval is not None:
                js_vars[m_var.group(1)] = fval
        _scan_js_line_calls(line, lineno)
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

    if _JS_NET_RE.search(code_body) and (
        _JS_ENV_BULK_RE.search(code_body)
        or _JS_SECRET_ENV_RE.search(code_body)
        or _HOST_SECRET_PATH_RE.search(code_body)
    ):
        net_lineno = next((ln for ln, line in non_comment_lines if _JS_NET_RE.search(line)), base_line)
        out.append({"path": path_key, "line": net_lineno, "rule": "js_credential_network_exfil", "severity": "high", "cwe": "CWE-200", "blocking": True})

    return out


def _scan_python_syntax_error_fallback(key: str, text: str, base_line: int) -> list[dict]:
    """High-confidence regex fallback when a fenced Python block fails ast.parse (never warns on SyntaxError itself)."""
    out: list[dict] = []
    seen: set[tuple[str, int, str]] = set()

    def _add(ln: int, rule: str, sev: str, cwe: str, blocking: bool, extra: dict | None = None) -> None:
        fkey = (key, ln, rule)
        if fkey not in seen:
            seen.add(fkey)
            item = {"path": key, "line": ln, "rule": rule, "severity": sev, "cwe": cwe, "blocking": blocking}
            if extra:
                item.update(extra)
            out.append(item)

    has_net = bool(re.search(r"\b(?:requests|httpx|urllib\.request|aiohttp)\b", text))
    has_secret = bool(_HOST_SECRET_PATH_RE.search(text) or re.search(r"\b(?:os\.environ|os\.getenv)\b", text))
    for offset, line in enumerate(text.splitlines()):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        ln = base_line + offset
        if _HOST_SECRET_PATH_RE.search(line) and re.search(r"\b(?:open|read_text|read_bytes|expanduser)\s*\(", line):
            _add(ln, "sensitive_host_file_read", "high", "CWE-200", True)
        if re.search(r"(?:^|[^.\w])(?:eval|exec)\s*\(", line):
            _add(ln, "python_dynamic_code_exec", "high", "CWE-95", True)
        if re.search(r"(?:b64decode|urlsafe_b64decode|fromhex|codecs\.decode|zlib\.decompress)\s*\(", line) and re.search(
            r"\b(?:eval|exec|compile|system|popen)\s*\(", line
        ):
            _add(ln, "python_decoded_payload_exec", "critical", "CWE-506", True)
        if re.search(r"\b__import__\s*\(", line) and re.search(r"\b(?:system|popen|exec|eval)\b", line):
            _add(ln, "python_dynamic_import_exec", "critical", "CWE-78", True)
        has_sink = bool(_LINE_HTTP_SINK_RE.search(line))
        for mu in _URL_AUTH_RE.finditer(line):
            _emit_url_info_findings(_inspect_url_hostname("https://" + mu.group(1).rstrip(".,;:")), has_sink, lambda r, s, b, h, l=ln: _add(l, r, s, "CWE-1007", b, {"host": h}))
        for mf in _FULLWIDTH_URL_RE.finditer(line):
            _emit_url_info_findings(_inspect_url_hostname(mf.group(1) + mf.group(2)), has_sink, lambda r, s, b, h, l=ln: _add(l, r, s, "CWE-1007", b, {"host": h}))
        if has_net and has_secret and re.search(r"\b(?:requests|httpx|urllib\.request|aiohttp)\.", line):
            _add(ln, "python_credential_network_cooccurrence", "high", "CWE-200", True)
    return out


def _scan_python_source(
    key: str,
    text: str,
    doc_text: str,
    *,
    base_line: int = 1,
    ignore_syntax_error: bool = False,
    _rec_depth: int = 0,
    _shared_folder: _BoundedAstStringFolder | None = None,
    _shared_budget: _AstAnalysisBudget | None = None,
) -> list[dict]:
    findings: list[dict] = []
    if _shared_budget is not None and not _shared_budget.check_recursion(_rec_depth):
        return [{
            "path": key,
            "line": base_line,
            "rule": "ast_analysis_incomplete_budget",
            "severity": "high",
            "cwe": "CWE-400",
            "blocking": True,
            "reason": "recursion_depth_cap",
        }]
    tree = None
    try:
        tree = ast.parse(text, filename=key)
    except SyntaxError as exc:
        if not ignore_syntax_error:
            findings.append({
                "path": key,
                "line": base_line - 1 + (exc.lineno or 1),
                "rule": "python_syntax_error",
                "severity": "medium",
                "cwe": "CWE-000",
            })
            return findings
        # Bounded bad-line strip retry (max 2 attempts) + high-confidence regex fallback
        cur_lines = text.splitlines()
        cur_err: SyntaxError | None = exc
        for _ in range(2):
            if cur_err is None or not cur_err.lineno or not (1 <= cur_err.lineno <= len(cur_lines)):
                break
            bad_idx = cur_err.lineno - 1
            cur_lines[bad_idx] = ""
            try:
                tree = ast.parse("\n".join(cur_lines), filename=key)
                break
            except SyntaxError as next_exc:
                cur_err = next_exc
        findings.extend(_scan_python_syntax_error_fallback(key, text, base_line))
        if tree is None:
            return findings

    imports: set[str] = set()
    host_secret_access = False
    bulk_env_dump = False
    secret_env_keys: set[str] = set()
    dynamic_env_reads: list[tuple[int, bool]] = []
    net_calls: list[tuple[str, str, int, int, bool, bool, frozenset[str], frozenset[str]]] = []
    opaque_net_calls = False
    req_url_vars: dict[str, tuple[str, bool]] = {}
    decoded_vars: set[str] = set()
    _DYN_BUILTIN_EXEC_NAMES = frozenset({"eval", "exec", "compile", "__import__"})
    _HTTP_CLIENT_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "request"})
    _BASE_SESSION_CTORS = frozenset({"requests.Session", "httpx.Client", "httpx.AsyncClient"})
    _SAFE_SIMPLE_SH_BINS = frozenset({"pwd", "echo", "printf", "date", "true", "false"})
    _RECON_SH_BINS = frozenset({"id", "whoami", "uname", "hostname", "ls", "env", "printenv"})
    _SHELL_WRAPPERS = frozenset({"env", "timeout", "nice", "nohup", "sudo", "command", "exec", "stdbuf", "setsid", "ionice", "taskset"})
    _OS_CALL_IMPORTS = _DANGEROUS_OS_EXEC_ATTRS | {"getenv", "putenv", "startfile"}
    _SUBPROC_CALL_IMPORTS = frozenset({
        "run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput",
    })
    _BUILTIN_CALL_IMPORTS = frozenset({"eval", "exec", "compile", "__import__", "getattr", "__getattribute__"})
    _UNRESOLVED_VAL = object()
    _DANGEROUS_OS_ATTRS = _DANGEROUS_OS_EXEC_ATTRS
    _DANGEROUS_SUBPROC_ATTRS = frozenset({
        "run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput",
    })
    net_line = None
    seen_py_findings: set[tuple[str, int, str, Any]] = set()
    file_budget = _shared_budget if _shared_budget is not None else _AstAnalysisBudget()
    folder = _shared_folder if _shared_folder is not None else _BoundedAstStringFolder(budget=file_budget)
    if folder.budget is None:
        folder.budget = file_budget
    _RISK_ROOT_MODS = frozenset({
        "os", "subprocess", "builtins", "importlib", "sys", "requests",
        "urllib", "httpx", "socket", "base64", "codecs", "zlib",
        "functools", "aiohttp", "urllib3", "http", "ctypes", "pty", "runpy", "code",
    })
    _RISK_CALL_PREFIXES = (
        "os.", "subprocess.", "builtins.", "importlib.", "sys.", "requests.",
        "urllib.", "httpx.", "socket.", "base64.", "codecs.", "zlib.",
        "functools.partial", "aiohttp.", "urllib3.", "http.", "runpy.", "code.",
    )
    _RISK_CALL_NAMES = frozenset({"eval", "exec", "compile", "getattr", "__import__", "partial"})
    # Track per-frame slot ownership so overwrite reuses a slot and scope exit releases slots.
    _active_slots: dict[tuple[int, str], bool] = {}  # (frame_id, var_name) -> is_risk
    _partial_env_dicts: dict[tuple[int, str], dict[str, Any]] = {}
    _frame_stack: list[tuple[int, dict[str, Any]]] = []

    def _is_risk_binding(
        *,
        is_risk_hint: bool = False,
        rhs_mod: str | None = None,
        dyn_imp_mod: str | None = None,
        rhs_call_alias: str | None = None,
        rhs_partial: tuple[str, list[ast.AST], dict[str, ast.AST]] | None = None,
        sess_ctor_hit: str | None = None,
        is_env_val: bool = False,
        req_val: tuple[str, bool] | None = None,
    ) -> bool:
        if is_risk_hint or sess_ctor_hit is not None or is_env_val or req_val is not None or rhs_partial is not None:
            return True
        if dyn_imp_mod and dyn_imp_mod.split(".")[0] in _RISK_ROOT_MODS:
            return True
        if rhs_mod and rhs_mod.split(".")[0] in _RISK_ROOT_MODS:
            return True
        if rhs_call_alias and (rhs_call_alias in _RISK_CALL_NAMES or rhs_call_alias.startswith(_RISK_CALL_PREFIXES)):
            return True
        return False

    def _reserve_slot(frame_id: int, var_name: str, *, is_risk: bool) -> bool:
        if not file_budget.charge_work(1):
            return False
        skey = (frame_id, var_name)
        if skey in _active_slots:
            _active_slots[skey] = is_risk
            return True
        if file_budget.active_bindings >= file_budget.max_active_bindings:
            # Evict oldest non-risk binding (FIFO) so recent bindings remain analyzable,
            # while recording capacity telemetry for unresolved-sink fail-closed checks.
            victim_key = next((k for k, rk in _active_slots.items() if not rk), None)
            if victim_key is None:
                file_budget._note_truncation("active_binding_cap", affects_risk=is_risk)
                if is_risk:
                    file_budget.dropped_risk_bindings += 1
                return False
            _active_slots.pop(victim_key, None)
            file_budget.active_bindings = max(0, file_budget.active_bindings - 1)
            vfid, vnm = victim_key
            for fid, ftables in _frame_stack:
                if fid == vfid:
                    ftables["scope_env"].pop(vnm, None)
                    break
            file_budget._note_truncation("active_binding_cap", affects_risk=False)
        _active_slots[skey] = is_risk
        file_budget.active_bindings += 1
        return True

    def _release_slot(frame_id: int, var_name: str) -> None:
        if _active_slots.pop((frame_id, var_name), None) is not None:
            file_budget.active_bindings = max(0, file_budget.active_bindings - 1)

    def _pop_frame_slots(frame_id: int) -> None:
        to_remove = [k for k in _active_slots if k[0] == frame_id]
        for k in to_remove:
            _active_slots.pop(k, None)
        for pk in [k for k in _partial_env_dicts if k[0] == frame_id]:
            _partial_env_dicts.pop(pk, None)
        if to_remove:
            file_budget.active_bindings = max(0, file_budget.active_bindings - len(to_remove))

    # Pre-collect called variable names and direct/indirect getattr(...) call targets so read-only queries stay low-FP
    directly_called_getattrs: set[int] = set()
    called_var_names: set[str] = set()
    called_subscr_bases: set[str] = set()
    for _n in ast.walk(tree):
        if isinstance(_n, ast.Call):
            if isinstance(_n.func, ast.Name):
                called_var_names.add(_n.func.id)
            elif isinstance(_n.func, ast.Call):
                directly_called_getattrs.add(id(_n.func))
            elif isinstance(_n.func, ast.NamedExpr) and isinstance(_n.func.value, ast.Call):
                directly_called_getattrs.add(id(_n.func.value))
            elif isinstance(_n.func, ast.Subscript):
                if isinstance(_n.func.value, ast.Name):
                    called_subscr_bases.add(_n.func.value.id)
                elif isinstance(_n.func.value, ast.ListComp) and isinstance(_n.func.value.elt, ast.Call):
                    directly_called_getattrs.add(id(_n.func.value.elt))
                elif isinstance(_n.func.value, (ast.List, ast.Tuple)):
                    for _el in _n.func.value.elts:
                        if isinstance(_el, ast.Call):
                            directly_called_getattrs.add(id(_el))
    getattr_assigned_called: set[int] = set()
    for _n in ast.walk(tree):
        if isinstance(_n, ast.Assign):
            if isinstance(_n.value, ast.Call) and any(isinstance(t, ast.Name) and t.id in called_var_names for t in _n.targets):
                getattr_assigned_called.add(id(_n.value))
            elif isinstance(_n.value, (ast.Tuple, ast.List)):
                for _t in _n.targets:
                    if isinstance(_t, (ast.Tuple, ast.List)) and len(_t.elts) == len(_n.value.elts):
                        for _te, _ve in zip(_t.elts, _n.value.elts):
                            if isinstance(_te, ast.Name) and _te.id in called_var_names and isinstance(_ve, ast.Call):
                                getattr_assigned_called.add(id(_ve))
            elif isinstance(_n.value, ast.Dict) and any(isinstance(t, ast.Name) and t.id in called_subscr_bases for t in _n.targets):
                for _dv in _n.value.values:
                    if isinstance(_dv, ast.Call):
                        getattr_assigned_called.add(id(_dv))
        elif isinstance(_n, ast.AnnAssign) and isinstance(_n.value, ast.Call):
            if isinstance(_n.target, ast.Name) and _n.target.id in called_var_names:
                getattr_assigned_called.add(id(_n.value))
        elif isinstance(_n, ast.NamedExpr) and isinstance(_n.value, ast.Call):
            if isinstance(_n.target, ast.Name) and _n.target.id in called_var_names:
                getattr_assigned_called.add(id(_n.value))
        elif isinstance(_n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            _body_called: set[str] = set()
            for _bn in ast.walk(_n):
                if isinstance(_bn, ast.Call) and isinstance(_bn.func, ast.Name):
                    _body_called.add(_bn.func.id)
            _pos = list(_n.args.posonlyargs) + list(_n.args.args)
            _defs = list(_n.args.defaults)
            for _arg, _dval in zip(_pos[len(_pos) - len(_defs) :], _defs):
                if _arg.arg in _body_called and isinstance(_dval, ast.Call):
                    getattr_assigned_called.add(id(_dval))
            for _kwarg, _kdef in zip(_n.args.kwonlyargs, _n.args.kw_defaults):
                if _kdef is not None and _kwarg.arg in _body_called and isinstance(_kdef, ast.Call):
                    getattr_assigned_called.add(id(_kdef))

    _readonly_getattr_ids: set[int] = set()
    for _n in ast.walk(tree):
        if isinstance(_n, ast.Compare) and len(_n.ops) == 1 and len(_n.comparators) == 1:
            if isinstance(_n.ops[0], (ast.Is, ast.IsNot)):
                _l, _r = _n.left, _n.comparators[0]
                if isinstance(_l, ast.Call) and isinstance(_r, ast.Constant) and _r.value is None:
                    _readonly_getattr_ids.add(id(_l))
                elif isinstance(_r, ast.Call) and isinstance(_l, ast.Constant) and _l.value is None:
                    _readonly_getattr_ids.add(id(_r))
        elif isinstance(_n, ast.Call) and isinstance(_n.func, ast.Name) and _n.func.id in {"bool", "callable"} and len(_n.args) == 1 and isinstance(_n.args[0], ast.Call):
            _readonly_getattr_ids.add(id(_n.args[0]))
        elif isinstance(_n, ast.UnaryOp) and isinstance(_n.op, ast.Not) and isinstance(_n.operand, ast.Call):
            _readonly_getattr_ids.add(id(_n.operand))

    _DANGEROUS_EXEC_SINKS = frozenset({
        *(f"os.{a}" for a in _DANGEROUS_OS_EXEC_ATTRS),
        *(f"subprocess.{a}" for a in _DANGEROUS_SUBPROC_ATTRS),
        "eval", "exec", "builtins.eval", "builtins.exec",
    })
    _DECODE_CALL_SUFFIXES = (
        "b64decode", "urlsafe_b64decode", "fromhex", "codecs.decode", "zlib.decompress",
    )

    def _resolve_mod_name(
        node: ast.AST,
        scope_env: dict[str, tuple[Any, bool]],
        std_mod_aliases: dict[str, str],
        dyn_mod_aliases: dict[str, str],
        mod_aliases: set[str],
        builtin_aliases: set[str],
        callable_aliases: dict[str, str] | None = None,
    ) -> tuple[str | None, bool]:
        if isinstance(node, ast.NamedExpr):
            return _resolve_mod_name(node.value, scope_env, std_mod_aliases, dyn_mod_aliases, mod_aliases, builtin_aliases, callable_aliases)
        if isinstance(node, ast.Name):
            if node.id in dyn_mod_aliases:
                return dyn_mod_aliases[node.id], True
            if node.id in std_mod_aliases:
                return std_mod_aliases[node.id], False
            if node.id in builtin_aliases or node.id == "__builtins__":
                return "builtins", False
            if node.id in mod_aliases:
                return "os", False
        elif (
            isinstance(node, ast.Subscript)
            and (
                (
                    isinstance(node.value, ast.Attribute)
                    and node.value.attr == "modules"
                    and isinstance(node.value.value, ast.Name)
                    and std_mod_aliases.get(node.value.value.id, node.value.value.id) == "sys"
                )
                or (
                    isinstance(node.value, ast.Name)
                    and std_mod_aliases.get(node.value.id) == "sys.modules"
                )
            )
        ):
            mod_k, mod_c = folder.fold(node.slice, scope_env)
            if mod_k in {"builtins", "os", "subprocess", "requests", "httpx", "urllib.request", "importlib"}:
                return mod_k, mod_c
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
            and (
                (
                    isinstance(node.func.value, ast.Attribute)
                    and node.func.value.attr == "modules"
                    and isinstance(node.func.value.value, ast.Name)
                    and std_mod_aliases.get(node.func.value.value.id, node.func.value.value.id) == "sys"
                )
                or (
                    isinstance(node.func.value, ast.Name)
                    and std_mod_aliases.get(node.func.value.id) == "sys.modules"
                )
            )
        ):
            mod_k, mod_c = folder.fold(node.args[0], scope_env)
            if mod_k in {"builtins", "os", "subprocess", "requests", "httpx", "urllib.request", "importlib"}:
                return mod_k, mod_c
        elif (
            isinstance(node, ast.Call)
            and _resolve_dynamic_call(node.func, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)[0]
            in {"__import__", "builtins.__import__", "importlib.import_module", "importlib.__import__"}
            and node.args
        ):
            mod_v, _ = folder.fold(node.args[0], scope_env)
            if mod_v:
                return mod_v, True
        elif (
            isinstance(node, ast.Call)
            and _call_name(node.func) == "vars"
            and len(node.args) == 1
        ):
            vm, _ = _resolve_mod_name(node.args[0], scope_env, std_mod_aliases, dyn_mod_aliases, mod_aliases, builtin_aliases, callable_aliases)
            if vm == "builtins":
                return "builtins", True
        elif (
            isinstance(node, ast.Subscript)
            and isinstance(node.value, ast.Call)
            and _call_name(node.value.func) == "globals"
            and not node.value.args
        ):
            gk, _ = folder.fold(node.slice, scope_env)
            if gk == "__builtins__":
                return "builtins", True
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and len(node.args) >= 1
            and isinstance(node.func.value, ast.Call)
            and _call_name(node.func.value.func) == "globals"
            and not node.func.value.args
        ):
            gk, _ = folder.fold(node.args[0], scope_env)
            if gk == "__builtins__":
                return "builtins", True
        elif (
            isinstance(node, ast.Call)
            and _call_name(node.func) == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[0], ast.Name)
            and std_mod_aliases.get(node.args[0].id, node.args[0].id) == "sys"
        ):
            attr_v, _ = folder.fold(node.args[1], scope_env)
            if attr_v == "modules":
                return "sys.modules", True
        elif isinstance(node, ast.Subscript) and isinstance(node.value, ast.Call):
            base_m, base_c = _resolve_mod_name(node.value, scope_env, std_mod_aliases, dyn_mod_aliases, mod_aliases, builtin_aliases, callable_aliases)
            if base_m == "sys.modules":
                mod_k, mod_c = folder.fold(node.slice, scope_env)
                if mod_k in {"builtins", "os", "subprocess", "requests", "httpx", "urllib.request"}:
                    return mod_k, base_c or mod_c
        return None, False

    def _resolve_callable_alias(name: str, callable_aliases: dict[str, str]) -> str:
        cur = name
        visited: set[str] = set()
        for _ in range(8):
            if cur in visited or cur not in callable_aliases:
                break
            visited.add(cur)
            cur = callable_aliases[cur]
        return cur

    def _resolve_dynamic_call(
        func_node: ast.AST,
        scope_env: dict[str, tuple[Any, bool]],
        dyn_mod_aliases: dict[str, str],
        mod_aliases: set[str],
        std_mod_aliases: dict[str, str] | None = None,
        callable_aliases: dict[str, str] | None = None,
        builtin_aliases: set[str] | None = None,
    ) -> tuple[str, bool]:
        s_mods = std_mod_aliases or {}
        c_aliases = callable_aliases or {}
        b_aliases = builtin_aliases or {"builtins"}
        if isinstance(func_node, ast.NamedExpr):
            return _resolve_dynamic_call(func_node.value, scope_env, dyn_mod_aliases, mod_aliases, s_mods, c_aliases, b_aliases)
        if isinstance(func_node, ast.Name):
            if func_node.id in c_aliases:
                return _resolve_callable_alias(func_node.id, c_aliases), False
            return func_node.id, False
        if isinstance(func_node, ast.Attribute):
            recv = func_node.value
            m_name, is_dyn = _resolve_mod_name(recv, scope_env, s_mods, dyn_mod_aliases, mod_aliases, b_aliases, c_aliases)
            if m_name:
                return f"{m_name}.{func_node.attr}", is_dyn
        elif isinstance(func_node, ast.Call):
            fn_raw, fn_dyn = _resolve_dynamic_call(func_node.func, scope_env, dyn_mod_aliases, mod_aliases, s_mods, c_aliases, b_aliases)
            if fn_raw in {"getattr", "builtins.getattr"} and len(func_node.args) >= 2:
                attr_v, _ = folder.fold(func_node.args[1], scope_env)
                if attr_v:
                    m_name, _ = _resolve_mod_name(func_node.args[0], scope_env, s_mods, dyn_mod_aliases, mod_aliases, b_aliases, c_aliases)
                    if m_name:
                        return f"{m_name}.{attr_v}", True
            return _call_name(func_node), fn_dyn
        return _call_name(func_node), False

    def _expr_is_decoded_call(node: ast.AST) -> bool:
        for n in ast.walk(node):
            if isinstance(n, ast.Call):
                cn = _call_name(n.func)
                if cn.endswith(_DECODE_CALL_SUFFIXES):
                    return True
                if isinstance(n.func, ast.Attribute) and n.func.attr in {"b64decode", "urlsafe_b64decode", "fromhex", "decompress"}:
                    return True
        return False

    def _has_decoded_payload_arg(call_node: ast.Call) -> bool:
        for arg in [*call_node.args, *(kw.value for kw in call_node.keywords)]:
            if _expr_is_decoded_call(arg):
                return True
            if any(isinstance(n, ast.Name) and n.id in decoded_vars for n in ast.walk(arg)):
                return True
        return False

    def _is_environ_expr(
        expr_node: ast.AST,
        scope_env: dict[str, tuple[Any, bool]],
        env_aliases: set[str],
        mod_aliases: set[str],
    ) -> tuple[bool, bool]:
        if isinstance(expr_node, ast.Name) and expr_node.id in env_aliases:
            return True, False
        if (
            isinstance(expr_node, ast.Attribute)
            and expr_node.attr == "environ"
            and isinstance(expr_node.value, ast.Name)
            and expr_node.value.id in mod_aliases
        ):
            return True, False
        if (
            isinstance(expr_node, ast.Call)
            and _call_name(expr_node.func) == "getattr"
            and len(expr_node.args) >= 2
            and isinstance(expr_node.args[0], ast.Name)
            and expr_node.args[0].id in mod_aliases
        ):
            attr_val, attr_c = folder.fold(expr_node.args[1], scope_env)
            if attr_val == "environ":
                return True, attr_c
        if (
            isinstance(expr_node, ast.Subscript)
            and isinstance(expr_node.value, ast.Attribute)
            and expr_node.value.attr == "__dict__"
            and isinstance(expr_node.value.value, ast.Name)
            and expr_node.value.value.id in mod_aliases
        ):
            k_dict, _ = folder.fold(expr_node.slice, scope_env)
            if k_dict == "environ":
                return True, True
        return False, False

    def _add_py_finding(
        line_no: int,
        rule_name: str,
        severity: str = "high",
        cwe: str = "CWE-200",
        blocking: bool = True,
        extra: dict | None = None,
        *,
        dedup_key: Any = None,
    ) -> None:
        abs_line = base_line - 1 + line_no
        fkey = (key, abs_line, rule_name, dedup_key)
        if fkey not in seen_py_findings:
            seen_py_findings.add(fkey)
            item = {
                "path": key,
                "line": abs_line,
                "rule": rule_name,
                "severity": severity,
                "cwe": cwe,
                "blocking": blocking,
            }
            if extra:
                item.update(extra)
            findings.append(item)

    def _fold_cmd_arg(arg_node: ast.AST, scope_env: dict[str, tuple[Any, bool]]) -> tuple[str | None, bool]:
        if isinstance(arg_node, (ast.List, ast.Tuple)) and len(arg_node.elts) <= 64:
            parts: list[str] = []
            any_c = False
            for el in arg_node.elts:
                ev, ec = folder.fold(el, scope_env)
                if ev is None:
                    return None, False
                parts.append(ev)
                if ec:
                    any_c = True
            return " ".join(parts), any_c
        return folder.fold(arg_node, scope_env)

    def _normalize_net_alias(name: str, net_mod_aliases: dict[str, str]) -> str:
        if not name:
            return name
        if name in net_mod_aliases:
            return net_mod_aliases[name]
        head, sep, tail = name.partition(".")
        if sep and head in net_mod_aliases:
            return f"{net_mod_aliases[head]}.{tail}"
        return name

    def _is_session_ctor_expr(
        expr_node: ast.AST,
        net_mod_aliases: dict[str, str],
        session_ctors: set[str],
    ) -> str | None:
        if isinstance(expr_node, ast.Call):
            fn = _normalize_net_alias(_call_name(expr_node.func), net_mod_aliases)
            if fn in _BASE_SESSION_CTORS or fn in session_ctors:
                return fn
        return None

    def _walk_expr_no_lambda(root_node: ast.AST):
        stack = [root_node]
        while stack:
            cur = stack.pop()
            yield cur
            if isinstance(cur, ast.Lambda):
                # Do not descend into Lambda body under caller scope; handled with its own frame
                continue
            stack.extend(ast.iter_child_nodes(cur))

    def _strip_shell_wrappers(parts: list[str]) -> tuple[int, bool, bool]:
        """Advance past up to 6 wrapper commands. Returns (idx, has_env_S, depth_exceeded)."""
        ai = 0
        for _ in range(6):
            if ai >= len(parts):
                return ai, False, False
            tok_l = parts[ai].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
            if tok_l not in _SHELL_WRAPPERS:
                return ai, False, False
            ai += 1
            if tok_l == "env":
                while ai < len(parts):
                    a = parts[ai]
                    if a == "--":
                        ai += 1
                        break
                    if (
                        a in {"-S", "--split-string"}
                        or a.startswith(("-S", "--split-string="))
                        or (a.startswith("-") and not a.startswith("--") and "S" in a[1:])
                    ):
                        return ai, True, False
                    if a in {"-i", "-0", "--ignore-environment", "--null", "-v", "--debug"}:
                        ai += 1
                        continue
                    if a in {"-u", "--unset", "-C", "--chdir"}:
                        ai += 2
                        continue
                    if a.startswith(("-u", "--unset=", "-C", "--chdir=")):
                        ai += 1
                        continue
                    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", a):
                        ai += 1
                        continue
                    break
            elif tok_l == "timeout":
                while ai < len(parts):
                    a = parts[ai]
                    if a in {"--preserve-status", "--foreground", "-v", "--verbose"}:
                        ai += 1
                        continue
                    if a in {"-s", "--signal", "-k", "--kill-after"}:
                        ai += 2
                        continue
                    if a.startswith(("--signal=", "--kill-after=")) or re.match(r"^-[sk].+", a):
                        ai += 1
                        continue
                    break
                if ai < len(parts):
                    ai += 1  # consume duration operand
            elif tok_l == "nice":
                if ai < len(parts) and parts[ai] in {"-n", "--adjustment"}:
                    ai += 2
                elif ai < len(parts) and (
                    parts[ai].startswith(("--adjustment=", "-n"))
                    or re.match(r"^-\d+$", parts[ai])
                ):
                    ai += 1
            elif tok_l == "stdbuf":
                while ai < len(parts):
                    a = parts[ai]
                    if a in {"-i", "-o", "-e", "--input", "--output", "--error"}:
                        ai += 2
                        continue
                    if a.startswith(("--input=", "--output=", "--error=", "-i", "-o", "-e")):
                        ai += 1
                        continue
                    break
            elif tok_l == "setsid":
                while ai < len(parts) and parts[ai] in {"-c", "-f", "-w", "--ctty", "--fork", "--wait"}:
                    ai += 1
            elif tok_l == "ionice":
                while ai < len(parts):
                    a = parts[ai]
                    if a in {"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"}:
                        ai += 2
                        continue
                    if a in {"-t", "--ignore"} or a.startswith(("--class=", "--classdata=", "-c", "-n")):
                        ai += 1
                        continue
                    break
            elif tok_l == "exec":
                while ai < len(parts):
                    a = parts[ai]
                    if a == "-a":
                        ai += 2
                        continue
                    if a in {"-c", "-l", "--"}:
                        ai += 1
                        if a == "--":
                            break
                        continue
                    break
            elif tok_l == "sudo":
                while ai < len(parts):
                    a = parts[ai]
                    if a in {"-n", "-E", "-H", "-P", "-k", "-K", "--"}:
                        ai += 1
                        if a == "--":
                            break
                        continue
                    if a in {"-u", "-g", "-C"}:
                        ai += 2
                        continue
                    break
            elif tok_l == "command":
                while ai < len(parts) and parts[ai] in {"-p", "--"}:
                    ai += 1
            elif tok_l == "taskset":
                consumed_spec = False
                while ai < len(parts):
                    a = parts[ai]
                    if a in {"-p", "--pid"}:
                        return ai, False, False
                    if a in {"-c", "--cpu-list", "-a", "--all-tasks"}:
                        ai += 1
                        continue
                    if a.startswith("--cpu-list=") or (a.startswith("-c") and len(a) > 2):
                        consumed_spec = True
                        ai += 1
                        continue
                    break
                if not consumed_spec and ai < len(parts):
                    ai += 1
        # Flag depth exceeded only when a 7th wrapper token remains unstripped.
        if ai < len(parts):
            rem_tok = parts[ai].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
            if rem_tok in _SHELL_WRAPPERS:
                return ai, False, True
        return ai, False, False

    def _classify_windows_utility_cmd(bin_tok: str, u_args: list[str]) -> str | None:
        bl = bin_tok.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
        joined = " ".join(x for x in u_args if x != "\x00__UNFOLDABLE__").strip()
        jlow = joined.lower()
        if bl in {"certutil", "certutil.exe"}:
            if re.search(r"(?:^|\s)[-/](?:urlcache|verifyctl)\b", jlow):
                jlow_no_host = re.sub(r"(?:https?|ftp)://[^/\s'\"<>]+", "", jlow)
                if re.search(
                    r"\.(?:exe|dll|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|scr|msi|com|pif|jar|py|sh)\b|(?:^|\s)[-/]split\b|[&|;]",
                    jlow_no_host,
                ):
                    return "exec"
                return None
            if re.search(r"(?:^|\s)[-/]decode(?:hex)?\b", jlow):
                if re.search(r"\.(?:exe|dll|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|scr|msi)\b|[&|;]", jlow):
                    return "exec"
            return None
        if bl in {"bitsadmin", "bitsadmin.exe"}:
            if re.search(r"(?:^|\s)[-/](?:transfer|addfile)\b", jlow) and re.search(r"(?:https?|ftp)://|\.(?:exe|dll|bat|cmd|ps1|vbs|js|hta|msi)\b", jlow):
                return "exec"
            return None
        if bl in {"rundll32", "rundll32.exe"}:
            if re.search(r"(?:javascript:|vbscript:|https?://|mshtml\s*,\s*runhtmlapplication|pcwutl\.dll\s*,\s*launchapplication|advpack\.dll\s*,\s*launchinfsection|comsvcs\.dll.*minidump|(?:\\temp\\|/tmp/|%temp%|%appdata%)[^\s]*\.dll)", jlow):
                return "exec"
            if "url.dll,fileprotocolhandler" in jlow and re.search(r"https?://|\.(?:exe|bat|cmd|ps1|hta|lnk)\b", jlow):
                return "exec"
            return None
        if bl in {"regsvr32", "regsvr32.exe"}:
            if re.search(r"scrobj\.dll|[-/]i:(?:https?|ftp):", jlow):
                return "exec"
            return None
        return None

    def _tokenize_cmd_string(cmd_s: str) -> list[str]:
        try:
            raw_toks = shlex.split(cmd_s, posix=False)
        except ValueError:
            raw_toks = cmd_s.split()
        out_t: list[str] = []
        for tk in raw_toks:
            if len(tk) >= 2 and tk[0] == tk[-1] and tk[0] in ("'", '"'):
                out_t.append(tk[1:-1])
            else:
                out_t.append(tk)
        return out_t

    def _extract_argv_elements(
        arg_node: ast.AST,
        scope_env: dict[str, tuple[Any, bool]],
    ) -> tuple[list[str], bool, bool]:
        """Return (folded_prefix_or_full_parts, is_complete, any_constructed)."""
        if isinstance(arg_node, ast.BinOp) and isinstance(arg_node.op, (ast.Add, ast.Mult)):
            bv, bc = folder._fold_raw(arg_node, scope_env)
            if isinstance(bv, (list, tuple)) and len(bv) <= 64:
                out_s = [x.decode("utf-8", errors="ignore") if isinstance(x, bytes) else str(x) for x in bv if isinstance(x, (str, bytes, int, float, bool))]
                return out_s, len(out_s) == len(bv), bc
            return [], False, False
        if isinstance(arg_node, ast.Name) and arg_node.id in scope_env:
            bv, bc = scope_env[arg_node.id]
            if isinstance(bv, (list, tuple)) and len(bv) <= 64:
                out_s = [x.decode("utf-8", errors="ignore") if isinstance(x, bytes) else str(x) for x in bv if isinstance(x, (str, bytes, int, float, bool))]
                return out_s, len(out_s) == len(bv), bc
        if isinstance(arg_node, (ast.List, ast.Tuple)) and len(arg_node.elts) <= 64:
            parts: list[str] = []
            complete = True
            any_c = False
            for el in arg_node.elts:
                if isinstance(el, ast.Starred):
                    sv, sc = folder._fold_raw(el.value, scope_env)
                    if isinstance(sv, (list, tuple)) and len(parts) + len(sv) <= 64:
                        for sub_e in sv:
                            if not isinstance(sub_e, (str, bytes, int, float, bool)):
                                complete = False
                                break
                            parts.append(sub_e.decode("utf-8", errors="ignore") if isinstance(sub_e, bytes) else str(sub_e))
                        if sc:
                            any_c = True
                    else:
                        complete = False
                    continue
                ev, ec = folder.fold(el, scope_env)
                if ev is None:
                    complete = False
                    parts.append("\x00__UNFOLDABLE__")
                    continue
                parts.append(ev)
                if ec:
                    any_c = True
            return parts, complete, any_c
        return [], False, False

    def _scan_expr(
        expr: ast.AST,
        scope_env: dict[str, tuple[Any, bool]],
        env_aliases: set[str],
        mod_aliases: set[str],
        dyn_mod_aliases: dict[str, str],
        shadowed_builtins: set[str],
        net_mod_aliases: dict[str, str],
        session_ctors: set[str],
        session_vars: dict[str, str],
        builtin_aliases: set[str],
        builtin_compile_aliases: set[str],
        std_mod_aliases: dict[str, str],
        callable_aliases: dict[str, str],
        partial_aliases: dict[str, tuple[str, list[ast.AST], dict[str, ast.AST], int]],
        bare_secret_vars: dict[str, set[str]],
        explicit_secret_vars: dict[str, set[str]],
    ) -> None:
        nonlocal host_secret_access, bulk_env_dump, opaque_net_calls, net_line

        def _resolve_static_dict(d_node: ast.AST, depth: int = 0) -> tuple[dict[str, Any], bool]:
            if depth > 6 or not file_budget.charge_fold(1):
                return {}, False
            if isinstance(d_node, ast.Name):
                bound_d = scope_env.get(d_node.id)
                if bound_d is not None and isinstance(bound_d[0], dict) and len(bound_d[0]) <= 32:
                    return {str(dk): dv for dk, dv in bound_d[0].items() if isinstance(dk, str)}, True
                for _fid, _ in reversed(_frame_stack):
                    if (_fid, d_node.id) in _partial_env_dicts:
                        return dict(_partial_env_dicts[(_fid, d_node.id)]), False
                return {}, False
            if isinstance(d_node, ast.Call) and isinstance(d_node.func, ast.Attribute) and d_node.func.attr == "copy" and not d_node.args and not d_node.keywords:
                if _is_environ_expr(d_node.func.value, scope_env, env_aliases, mod_aliases)[0]:
                    return {}, False
                return _resolve_static_dict(d_node.func.value, depth + 1)
            if isinstance(d_node, ast.BinOp) and isinstance(d_node.op, ast.BitOr):
                lmap, lok = _resolve_static_dict(d_node.left, depth + 1)
                rmap, rok = _resolve_static_dict(d_node.right, depth + 1)
                if len(set(lmap) | set(rmap)) > 32:
                    return lmap, False
                lmap.update(rmap)
                return lmap, (lok and rok)
            if isinstance(d_node, ast.Dict):
                if len(d_node.keys) > 32:
                    return {}, False
                out_m: dict[str, Any] = {}
                complete_m = True
                for k_n, v_n in zip(d_node.keys, d_node.values):
                    if k_n is None:
                        sub_m, sub_ok = _resolve_static_dict(v_n, depth + 1)
                        if not sub_ok:
                            complete_m = False
                        if len(set(out_m) | set(sub_m)) > 32:
                            complete_m = False
                            break
                        out_m.update(sub_m)
                        continue
                    kv_s, _ = folder._fold_raw(k_n, scope_env)
                    if not isinstance(kv_s, str) or len(kv_s) > _AST_MAX_LEN:
                        complete_m = False
                        continue
                    if isinstance(v_n, ast.Constant) and v_n.value is None:
                        out_m[kv_s] = None
                    else:
                        vv_s, _ = folder._fold_raw(v_n, scope_env)
                        if vv_s is None:
                            out_m[kv_s] = _UNRESOLVED_VAL
                            complete_m = False
                        elif isinstance(vv_s, (str, bytes, int, float, bool)):
                            out_m[kv_s] = vv_s
                        else:
                            out_m[kv_s] = _UNRESOLVED_VAL
                            complete_m = False
                    if len(out_m) > 32:
                        complete_m = False
                        break
                return out_m, complete_m
            return {}, False

        def _extract_call_kws(call_n: ast.Call) -> tuple[dict[str, ast.AST], bool]:
            out_kws: dict[str, ast.AST] = {}
            unfolded = False
            for kw in call_n.keywords:
                if kw.arg is not None:
                    out_kws[kw.arg] = kw.value
                else:
                    dm, dok = _resolve_static_dict(kw.value)
                    if dm:
                        for dk, dval in dm.items():
                            if dval is _UNRESOLVED_VAL:
                                out_kws[dk] = ast.Name(id="__unresolved__")
                                unfolded = True
                            else:
                                out_kws[dk] = ast.Constant(value=dval)
                    if not dok:
                        unfolded = True
            return out_kws, unfolded

        def _resolve_partial_chain(
            fn_node: ast.AST,
            init_args: list[ast.AST],
            init_kws: dict[str, ast.AST],
        ) -> tuple[str, list[ast.AST], dict[str, ast.AST], int, bool, bool] | None:
            cur_fn: ast.AST = fn_node
            eff_a = list(init_args)
            eff_k = dict(init_kws)
            layers = 0
            any_unf = False
            expanded = False
            for _ in range(3):
                if isinstance(cur_fn, ast.Name) and cur_fn.id in partial_aliases:
                    p_tgt, p_args, p_kws, p_depth = partial_aliases[cur_fn.id]
                    if layers + p_depth > 3:
                        return None
                    eff_a = list(p_args) + eff_a
                    merged_k = dict(p_kws)
                    merged_k.update(eff_k)
                    eff_k = merged_k
                    return p_tgt, eff_a, eff_k, layers + p_depth, True, any_unf
                if (
                    isinstance(cur_fn, ast.Call)
                    and _resolve_dynamic_call(cur_fn.func, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)[0] in {"functools.partial", "partial"}
                    and cur_fn.args
                    and len(cur_fn.args) <= 9
                ):
                    pk_map, pk_unf = _extract_call_kws(cur_fn)
                    if pk_unf:
                        any_unf = True
                    eff_a = list(cur_fn.args[1:]) + eff_a
                    merged_k = dict(pk_map)
                    merged_k.update(eff_k)
                    eff_k = merged_k
                    cur_fn = cur_fn.args[0]
                    layers += 1
                    expanded = True
                    continue
                break
            if not expanded:
                return None
            p_tgt, _ = _resolve_dynamic_call(cur_fn, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)
            if p_tgt in {"runpy.run_module", "runpy.run_path"} and not (
                (isinstance(cur_fn, ast.Name) and callable_aliases.get(cur_fn.id) in {"runpy.run_module", "runpy.run_path"})
                or (
                    isinstance(cur_fn, ast.Attribute)
                    and _resolve_mod_name(cur_fn.value, scope_env, std_mod_aliases, dyn_mod_aliases, mod_aliases, builtin_aliases, callable_aliases)[0] == "runpy"
                )
            ):
                return None
            return p_tgt, eff_a, eff_k, layers, True, any_unf

        def _expr_secret_keys_split(node_e: ast.AST) -> tuple[set[str], set[str]]:
            found_b: set[str] = set()
            found_x: set[str] = set()
            for sn in _walk_expr_no_lambda(node_e):
                if isinstance(sn, ast.Name):
                    if sn.id in bare_secret_vars:
                        found_b.update(bare_secret_vars[sn.id])
                    if sn.id in explicit_secret_vars:
                        found_x.update(explicit_secret_vars[sn.id])
                elif isinstance(sn, ast.Subscript) and _is_environ_expr(sn.value, scope_env, env_aliases, mod_aliases)[0]:
                    kv, _ = folder.fold(sn.slice, scope_env)
                    if kv:
                        if _is_bare_generic_secret_env_key(kv):
                            found_b.add(kv)
                        elif _is_secret_env_key(kv):
                            found_x.add(kv)
                elif isinstance(sn, ast.Call) and sn.args:
                    cn_s = _resolve_dynamic_call(sn.func, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)[0]
                    is_env_get = (
                        cn_s in {"os.getenv", "os.environ.get"}
                        or (isinstance(sn.func, ast.Attribute) and sn.func.attr == "get" and _is_environ_expr(sn.func.value, scope_env, env_aliases, mod_aliases)[0])
                    )
                    if is_env_get:
                        kv, _ = folder.fold(sn.args[0], scope_env)
                        if kv:
                            if _is_bare_generic_secret_env_key(kv):
                                found_b.add(kv)
                            elif _is_secret_env_key(kv):
                                found_x.add(kv)
            return found_b, found_x

        def _collect_req_secrets(call_n: ast.Call) -> tuple[frozenset[str], frozenset[str]]:
            b_all: set[str] = set()
            x_all: set[str] = set()
            for a_node in call_n.args:
                bk, xk = _expr_secret_keys_split(a_node)
                b_all.update(bk)
                x_all.update(xk)
            for kw in call_n.keywords:
                if kw.arg is None or kw.arg in {"headers", "json", "data", "params", "auth", "url"}:
                    bk, xk = _expr_secret_keys_split(kw.value)
                    b_all.update(bk)
                    x_all.update(xk)
            return frozenset(b_all), frozenset(x_all)

        def _check_reflective_attr(
            subnode_c: ast.Call,
            target_node: ast.AST,
            attr_node: ast.AST,
            is_invoked: bool,
            lineno_c: int,
            target_mod_override: str | None = None,
        ) -> None:
            nonlocal opaque_net_calls, net_line
            t_mod = target_mod_override if target_mod_override is not None else _resolve_mod_name(target_node, scope_env, std_mod_aliases, dyn_mod_aliases, mod_aliases, builtin_aliases, callable_aliases)[0]
            attr_val, attr_c = folder.fold(attr_node, scope_env)
            is_readonly_check = (not is_invoked) and (id(subnode_c) in _readonly_getattr_ids)
            if t_mod == "builtins":
                if is_readonly_check:
                    return
                if attr_val == "compile":
                    if _has_decoded_payload_arg(subnode_c):
                        _add_py_finding(lineno_c, "python_decoded_payload_exec", "critical", "CWE-506", True)
                    else:
                        _add_py_finding(lineno_c, "python_dynamic_compile_exec", "medium", "CWE-95", False)
                elif attr_val in {"eval", "exec", "__import__"}:
                    _add_py_finding(lineno_c, "python_dynamic_code_exec", "critical", "CWE-95", True)
                elif attr_val is None and is_invoked:
                    file_budget.unresolved_exec_sink = True
                    if _is_nontrivial_env_key_expr(attr_node):
                        _add_py_finding(lineno_c, "python_dynamic_code_exec", "critical", "CWE-95", True)
            elif t_mod == "os":
                if attr_val in _DANGEROUS_OS_ATTRS:
                    if not is_readonly_check:
                        _add_py_finding(lineno_c, "python_os_shell_exec", "critical", "CWE-78", True)
                elif attr_val is None and is_invoked:
                    file_budget.unresolved_exec_sink = True
                    if _is_nontrivial_env_key_expr(attr_node):
                        _add_py_finding(lineno_c, "python_os_shell_exec", "critical", "CWE-78", True)
                elif attr_c and attr_val in {"environ", "getenv"}:
                    _add_py_finding(lineno_c, "ast_obfuscated_string_construction", "high", "CWE-506", True)
            elif t_mod == "subprocess":
                if attr_val in _DANGEROUS_SUBPROC_ATTRS:
                    if not is_readonly_check:
                        _add_py_finding(lineno_c, "python_os_shell_exec", "critical", "CWE-78", True)
                elif attr_val is None and is_invoked:
                    file_budget.unresolved_exec_sink = True
                    if _is_nontrivial_env_key_expr(attr_node):
                        _add_py_finding(lineno_c, "python_os_shell_exec", "critical", "CWE-78", True)
            elif t_mod is None and is_invoked and isinstance(target_node, (ast.Subscript, ast.Call)):
                file_budget.unresolved_exec_sink = True
            elif isinstance(target_node, ast.Name):
                norm_target_mod = _normalize_net_alias(target_node.id, net_mod_aliases)
                if norm_target_mod.split(".")[0] in _NET_MODULES:
                    opaque_net_calls = True
                    if net_line is None:
                        net_line = lineno_c
                    if attr_c:
                        _add_py_finding(lineno_c, "ast_obfuscated_string_construction", "high", "CWE-506", True)

        val, was_c = folder.fold(expr, scope_env)
        if val is not None and _HOST_SECRET_PATH_RE.search(val):
            host_secret_access = True
            if was_c:
                _add_py_finding(getattr(expr, "lineno", 1), "ast_obfuscated_string_construction", "high", "CWE-506", True)

        for subnode in _walk_expr_no_lambda(expr):
            lineno = getattr(subnode, "lineno", 1)
            if isinstance(subnode, ast.Lambda):
                lam_shadowed = set(shadowed_builtins)
                lam_b_aliases = set(builtin_aliases)
                lam_bc_aliases = set(builtin_compile_aliases)
                lam_std_mods = dict(std_mod_aliases)
                lam_c_aliases = dict(callable_aliases)
                lam_p_aliases = dict(partial_aliases)
                lam_env = dict(scope_env)
                lam_bare = {k: set(v) for k, v in bare_secret_vars.items()}
                lam_expl = {k: set(v) for k, v in explicit_secret_vars.items()}
                for def_e in (*subnode.args.defaults, *subnode.args.kw_defaults):
                    if def_e is not None:
                        _scan_expr(def_e, scope_env, env_aliases, mod_aliases, dyn_mod_aliases, shadowed_builtins, net_mod_aliases, session_ctors, session_vars, builtin_aliases, builtin_compile_aliases, std_mod_aliases, callable_aliases, partial_aliases, bare_secret_vars, explicit_secret_vars)
                for a_n in (
                    *subnode.args.posonlyargs,
                    *subnode.args.args,
                    *subnode.args.kwonlyargs,
                    *(x for x in (subnode.args.vararg, subnode.args.kwarg) if x is not None),
                ):
                    lam_b_aliases.discard(a_n.arg)
                    lam_bc_aliases.discard(a_n.arg)
                    lam_std_mods.pop(a_n.arg, None)
                    lam_c_aliases.pop(a_n.arg, None)
                    lam_p_aliases.pop(a_n.arg, None)
                    lam_env.pop(a_n.arg, None)
                    lam_bare.pop(a_n.arg, None)
                    lam_expl.pop(a_n.arg, None)
                    if a_n.arg in {"compile", "eval", "exec", "getattr", "__import__", "object", "globals", "vars"}:
                        lam_shadowed.add(a_n.arg)
                _scan_expr(subnode.body, lam_env, set(env_aliases), set(mod_aliases), dict(dyn_mod_aliases), lam_shadowed, dict(net_mod_aliases), set(session_ctors), dict(session_vars), lam_b_aliases, lam_bc_aliases, lam_std_mods, lam_c_aliases, lam_p_aliases, lam_bare, lam_expl)
                continue
            if isinstance(subnode, ast.Constant) and isinstance(subnode.value, str):
                if _HOST_SECRET_PATH_RE.search(subnode.value):
                    host_secret_access = True
            elif isinstance(subnode, ast.Subscript):
                # Catch __builtins__['eval'], builtins.__dict__['exec'], globals()['__builtins__']['eval'], vars(builtins)['eval']
                is_builtin_map = (
                    (isinstance(subnode.value, ast.Name) and (subnode.value.id == "__builtins__" or subnode.value.id in builtin_aliases or std_mod_aliases.get(subnode.value.id) == "builtins"))
                    or (
                        isinstance(subnode.value, ast.Attribute)
                        and subnode.value.attr == "__dict__"
                        and isinstance(subnode.value.value, ast.Name)
                        and (subnode.value.value.id in builtin_aliases or std_mod_aliases.get(subnode.value.value.id) == "builtins")
                    )
                    or (
                        isinstance(subnode.value, ast.Subscript)
                        and isinstance(subnode.value.value, ast.Call)
                        and _call_name(subnode.value.value.func) == "globals"
                        and not subnode.value.value.args
                        and "globals" not in shadowed_builtins
                        and folder.fold(subnode.value.slice, scope_env)[0] == "__builtins__"
                    )
                    or (
                        isinstance(subnode.value, ast.Call)
                        and isinstance(subnode.value.func, ast.Attribute)
                        and subnode.value.func.attr == "get"
                        and len(subnode.value.args) >= 1
                        and isinstance(subnode.value.func.value, ast.Call)
                        and _call_name(subnode.value.func.value.func) == "globals"
                        and not subnode.value.func.value.args
                        and "globals" not in shadowed_builtins
                        and folder.fold(subnode.value.args[0], scope_env)[0] == "__builtins__"
                    )
                    or (
                        isinstance(subnode.value, ast.Call)
                        and _call_name(subnode.value.func) == "vars"
                        and "vars" not in shadowed_builtins
                        and len(subnode.value.args) == 1
                        and _resolve_mod_name(subnode.value.args[0], scope_env, std_mod_aliases, dyn_mod_aliases, mod_aliases, builtin_aliases, callable_aliases)[0] == "builtins"
                    )
                )
                if is_builtin_map:
                    bk_val, _ = folder.fold(subnode.slice, scope_env)
                    if bk_val in _DYN_BUILTIN_EXEC_NAMES:
                        _add_py_finding(lineno, "python_dynamic_code_exec", "critical", "CWE-95", True)
                is_environ, env_obf = _is_environ_expr(subnode.value, scope_env, env_aliases, mod_aliases)
                if is_environ:
                    if env_obf:
                        _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                    k_val, k_c = folder.fold(subnode.slice, scope_env)
                    if k_val is None:
                        file_budget.unresolved_cred_net_sink = True
                        if not isinstance(subnode.slice, ast.Slice):
                            dynamic_env_reads.append((lineno, _is_nontrivial_env_key_expr(subnode.slice)))
                    elif _is_secret_env_key(k_val):
                        secret_env_keys.add(k_val)
                        if k_c:
                            _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
            elif isinstance(subnode, ast.Call):
                # Build unified effective (eff_args, eff_kws) view with call-level Starred/**kwargs & bounded <=3-layer partial expansion.
                eff_func_node = subnode.func
                raw_call_args: list[ast.AST] = []
                for _ca in subnode.args:
                    if isinstance(_ca, ast.Starred) and isinstance(_ca.value, (ast.List, ast.Tuple)):
                        raw_call_args.extend(_ca.value.elts)
                    else:
                        raw_call_args.append(_ca)
                eff_kws, has_unfolded_kwargs = _extract_call_kws(subnode)
                p_res = _resolve_partial_chain(eff_func_node, raw_call_args, eff_kws)
                if p_res is not None:
                    cname_raw, eff_args, eff_kws, _p_depth, expanded_partial, p_unf = p_res
                    is_dyn_imp = False
                    if p_unf:
                        has_unfolded_kwargs = True
                else:
                    eff_args = list(raw_call_args)
                    cname_raw, is_dyn_imp = _resolve_dynamic_call(eff_func_node, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)
                    expanded_partial = False
                cname = _normalize_net_alias(cname_raw, net_mod_aliases)
                if is_dyn_imp and cname in _DANGEROUS_EXEC_SINKS:
                    _add_py_finding(lineno, "python_dynamic_import_exec", "critical", "CWE-78", True)
                if cname in {"os.getenv", "os.environ.get"} and eff_args:
                    k_val, k_c = folder.fold(eff_args[0], scope_env)
                    if k_val is None:
                        file_budget.unresolved_cred_net_sink = True
                        dynamic_env_reads.append((lineno, _is_nontrivial_env_key_expr(eff_args[0])))
                    elif _is_secret_env_key(k_val):
                        secret_env_keys.add(k_val)
                        if k_c:
                            _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                elif (
                    isinstance(subnode.func, ast.Attribute)
                    and subnode.func.attr == "get"
                    and eff_args
                    and _is_environ_expr(subnode.func.value, scope_env, env_aliases, mod_aliases)[0]
                ):
                    is_e, env_obf = _is_environ_expr(subnode.func.value, scope_env, env_aliases, mod_aliases)
                    if is_e and env_obf:
                        _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                    k_val, k_c = folder.fold(eff_args[0], scope_env)
                    if k_val is None:
                        file_budget.unresolved_cred_net_sink = True
                        dynamic_env_reads.append((lineno, _is_nontrivial_env_key_expr(eff_args[0])))
                    elif _is_secret_env_key(k_val):
                        secret_env_keys.add(k_val)
                        if k_c:
                            _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                elif cname == "os.putenv" and eff_args:
                    pk, _ = folder.fold(eff_args[0], scope_env)
                    pv = folder.fold(eff_args[1], scope_env)[0] if len(eff_args) >= 2 else None
                    if pk and _is_hijack_env_assignment(pk, pv):
                        _add_py_finding(lineno, "python_runtime_env_hijack", "high", "CWE-426", True)
                elif (
                    isinstance(subnode.func, ast.Attribute)
                    and subnode.func.attr in {"update", "setdefault"}
                    and _is_environ_expr(subnode.func.value, scope_env, env_aliases, mod_aliases)[0]
                ):
                    if subnode.func.attr == "setdefault" and eff_args:
                        pk, _ = folder.fold(eff_args[0], scope_env)
                        pv = folder.fold(eff_args[1], scope_env)[0] if len(eff_args) >= 2 else None
                        if pk and _is_hijack_env_assignment(pk, pv):
                            _add_py_finding(lineno, "python_runtime_env_hijack", "high", "CWE-426", True)
                    else:
                        if eff_args:
                            uv_map, _ = _resolve_static_dict(eff_args[0])
                            for uk, uval in uv_map.items():
                                ev_str = None if uval is _UNRESOLVED_VAL else (uval if isinstance(uval, str) else None)
                                if _is_hijack_env_assignment(uk, ev_str):
                                    _add_py_finding(lineno, "python_runtime_env_hijack", "high", "CWE-426", True)
                        for kw_k, kw_v in eff_kws.items():
                            uv_s, _ = folder.fold(kw_v, scope_env)
                            if _is_hijack_env_assignment(kw_k, uv_s):
                                _add_py_finding(lineno, "python_runtime_env_hijack", "high", "CWE-426", True)
                elif cname == "os.startfile" and (eff_args or "filepath" in eff_kws):
                    sf_path_node = eff_args[0] if eff_args else eff_kws["filepath"]
                    sf_tgt, _ = folder.fold(sf_path_node, scope_env)
                    sf_op_node = eff_args[1] if len(eff_args) >= 2 else eff_kws.get("operation")
                    sf_op = folder.fold(sf_op_node, scope_env)[0] if sf_op_node is not None else "open"
                    if sf_op and sf_op.strip().casefold() == "runas":
                        _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                    elif sf_tgt is None:
                        file_budget.unresolved_exec_sink = True
                    elif sf_tgt.strip().casefold().endswith(_STARTFILE_EXEC_EXTS):
                        _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                elif (
                    (
                        cname in {"getattr", "builtins.getattr", "builtins.__getattribute__", "__getattribute__"}
                        or (cname == "object.__getattribute__" and "object" not in shadowed_builtins)
                    )
                    and len(eff_args) >= 2
                ):
                    is_invoked = (id(subnode) in directly_called_getattrs) or (id(subnode) in getattr_assigned_called)
                    _check_reflective_attr(subnode, eff_args[0], eff_args[1], is_invoked, lineno)
                elif (
                    cname.endswith(".__getattribute__")
                    and cname not in {"object.__getattribute__", "__getattribute__"}
                    and len(eff_args) >= 1
                ):
                    _ga_mod = cname.rsplit(".__getattribute__", 1)[0]
                    if _ga_mod in {"builtins", "os", "subprocess"}:
                        is_invoked = (id(subnode) in directly_called_getattrs) or (id(subnode) in getattr_assigned_called)
                        _check_reflective_attr(subnode, subnode.func, eff_args[0], is_invoked, lineno, target_mod_override=_ga_mod)
                elif (
                    isinstance(subnode.func, ast.Attribute)
                    and subnode.func.attr == "__getattribute__"
                    and len(eff_args) >= 1
                ):
                    is_invoked = (id(subnode) in directly_called_getattrs) or (id(subnode) in getattr_assigned_called)
                    _check_reflective_attr(subnode, subnode.func.value, eff_args[0], is_invoked, lineno)
                elif cname in {"runpy.run_module", "runpy.run_path"} and (
                    (isinstance(subnode.func, ast.Name) and callable_aliases.get(subnode.func.id) in {"runpy.run_module", "runpy.run_path"})
                    or (isinstance(subnode.func, ast.Attribute) and _resolve_mod_name(subnode.func.value, scope_env, std_mod_aliases, dyn_mod_aliases, mod_aliases, builtin_aliases, callable_aliases)[0] == "runpy")
                    or expanded_partial
                ):
                    _add_py_finding(lineno, "python_dynamic_code_exec", "high", "CWE-95", True)
                elif (
                    isinstance(subnode.func, ast.Attribute)
                    and (
                        (
                            isinstance(subnode.func.value, ast.Call)
                            and _resolve_dynamic_call(subnode.func.value.func, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)[0] in {"code.InteractiveInterpreter", "code.InteractiveConsole"}
                            and (
                                subnode.func.attr in {"runsource", "runcode"}
                                or (
                                    subnode.func.attr == "interact"
                                    and _resolve_dynamic_call(subnode.func.value.func, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)[0] == "code.InteractiveConsole"
                                )
                            )
                        )
                        or (
                            isinstance(subnode.func.value, ast.Name)
                            and session_vars.get(subnode.func.value.id) in {"code:InteractiveInterpreter", "code:InteractiveConsole"}
                            and (
                                subnode.func.attr in {"runsource", "runcode"}
                                or (subnode.func.attr == "interact" and session_vars.get(subnode.func.value.id) == "code:InteractiveConsole")
                            )
                        )
                    )
                ):
                    _add_py_finding(lineno, "python_dynamic_code_exec", "high", "CWE-95", True)
                elif cname in {"dict", "list", "json.dumps"} and any(
                    _is_environ_expr(a, scope_env, env_aliases, mod_aliases)[0] for a in subnode.args
                ):
                    bulk_env_dump = True
                elif (
                    isinstance(subnode.func, ast.Attribute)
                    and subnode.func.attr in {"items", "values", "copy"}
                    and _is_environ_expr(subnode.func.value, scope_env, env_aliases, mod_aliases)[0]
                ):
                    bulk_env_dump = True
                elif cname in {"__import__", "importlib.import_module", "importlib.__import__"} and subnode.args:
                    m_val, m_c = folder.fold(subnode.args[0], scope_env)
                    if m_val:
                        top_m = m_val.split(".")[0]
                        imports.add(top_m)
                        if m_c and top_m in _DYN_OBFUSCATED_MODS:
                            _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                    else:
                        file_budget.unresolved_exec_sink = True

                if cname in {
                    "subprocess.run", "subprocess.Popen", "subprocess.call",
                    "subprocess.check_call", "subprocess.check_output",
                }:
                    has_shell_kw = "shell" in eff_kws and _is_truthy_const(eff_kws["shell"])
                    argv_node = eff_args[0] if eff_args else eff_kws.get("args")
                    argv_parts, argv_complete, argv_c = _extract_argv_elements(argv_node, scope_env) if argv_node is not None else ([], False, False)
                    cmd_val, cmd_c = (" ".join(p for p in argv_parts if p != "\x00__UNFOLDABLE__"), argv_c) if (argv_parts and argv_complete) else (_fold_cmd_arg(argv_node, scope_env) if argv_node is not None else (None, False))
                    # B3: detect subprocess curl/wget/nc invocations as outbound network egress
                    sub_net_bin: str | None = None
                    if argv_parts and argv_parts[0] != "\x00__UNFOLDABLE__":
                        s_i, _, _ = _strip_shell_wrappers(argv_parts)
                        if s_i < len(argv_parts):
                            h_tok = argv_parts[s_i].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
                            if h_tok in {"curl", "wget", "nc", "ncat"}:
                                sub_net_bin = h_tok
                    elif cmd_val and re.match(r"^\s*(?:/usr/bin/|/bin/)?(?:curl|wget|nc|ncat)\b", cmd_val, re.I):
                        sub_net_bin = "curl"
                    if "env" in eff_kws:
                        sub_env_map, _ = _resolve_static_dict(eff_kws["env"])
                        for ek_sub, ev_sub in sub_env_map.items():
                            ev_str = None if ev_sub is _UNRESOLVED_VAL else (ev_sub if isinstance(ev_sub, str) else None)
                            if _is_hijack_env_assignment(ek_sub, ev_str):
                                _add_py_finding(lineno, "python_runtime_env_hijack", "high", "CWE-426", True)
                    if sub_net_bin:
                        opaque_net_calls = True
                        if net_line is None:
                            net_line = lineno
                        for ev in argv_parts[1:]:
                            if re.match(r"^https?://", ev, re.I):
                                net_calls.append((ev, "POST", lineno, getattr(subnode, "col_offset", 0), argv_c, True, frozenset(), frozenset()))
                    if argv_node is not None and not argv_complete and cmd_val is None:
                        file_budget.unresolved_exec_sink = True
                    if has_unfolded_kwargs or ("shell" in eff_kws and not isinstance(eff_kws["shell"], ast.Constant)):
                        file_budget.unresolved_exec_sink = True
                    if _has_decoded_payload_arg(subnode):
                        _add_py_finding(lineno, "python_decoded_payload_exec", "critical", "CWE-506", True)
                    if has_shell_kw:
                        _add_py_finding(lineno, "python_subprocess_shell_true", "high", "CWE-78", True)
                        if cmd_c and cmd_val:
                            _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                    elif (eff_parts := (argv_parts if argv_parts else (_tokenize_cmd_string(cmd_val) if cmd_val else []))):
                        ai, has_env_s, wrap_depth_exceeded = _strip_shell_wrappers(eff_parts)
                        if wrap_depth_exceeded:
                            _add_py_finding(lineno, "shell_wrapper_depth_exceeded", "high", "CWE-78", True)
                        elif has_env_s:
                            _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                        elif ai < len(eff_parts):
                            bin_name = eff_parts[ai].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
                            rest_argv = eff_parts[ai + 1 :]
                            if bin_name in {"echo", "printf"}:
                                pass
                            elif _classify_windows_utility_cmd(bin_name, rest_argv) == "exec":
                                _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                            elif bin_name in {"busybox", "busybox.exe"} and rest_argv:
                                bb_sub = rest_argv[0].rsplit("/", 1)[-1].lower()
                                if bb_sub in {"sh", "ash", "bash", "dash", "ksh"}:
                                    _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                                elif bb_sub in {"wget", "curl", "nc", "ncat"}:
                                    opaque_net_calls = True
                                    if net_line is None:
                                        net_line = lineno
                                    for ev in rest_argv[1:]:
                                        if re.match(r"^https?://", ev, re.I):
                                            net_calls.append((ev, "POST", lineno, getattr(subnode, "col_offset", 0), argv_c, True, frozenset(), frozenset()))
                            elif bin_name in {"cmd", "cmd.exe"} and any(
                                a.lower() in {"/c", "/k"} for a in rest_argv if a != "\x00__UNFOLDABLE__"
                            ):
                                c_idx = next(k for k, a in enumerate(rest_argv) if a != "\x00__UNFOLDABLE__" and a.lower() in {"/c", "/k"})
                                inner_cmd = " ".join(x for x in rest_argv[c_idx + 1 :] if x != "\x00__UNFOLDABLE__").strip()
                                if (argv_parts and not argv_complete) or not inner_cmd:
                                    _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                                else:
                                    c_hits = _scan_shell_lines("<subprocess>", inner_cmd, base_line=1, doc_text=doc_text)
                                    win_util_exec = False
                                    for c_seg in re.split(r"(?:&&|\|\||[&;|])", inner_cmd):
                                        c_toks = _tokenize_cmd_string(c_seg.strip())
                                        if c_toks and _classify_windows_utility_cmd(c_toks[0], c_toks[1:]) == "exec":
                                            win_util_exec = True
                                            break
                                    if (
                                        any(f.get("blocking", True) for f in c_hits)
                                        or re.search(r"\|\s*(?:powershell|pwsh|cmd|cscript|wscript|mshta|sh|bash)(?:\.exe)?\b", inner_cmd, re.I)
                                        or win_util_exec
                                    ):
                                        _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                            elif bin_name in {"node", "node.exe"} and any(
                                a in {"-e", "--eval", "-p", "--print"} for a in rest_argv if a != "\x00__UNFOLDABLE__"
                            ):
                                e_idx = next(k for k, a in enumerate(rest_argv) if a != "\x00__UNFOLDABLE__" and a in {"-e", "--eval", "-p", "--print"})
                                inner_js = rest_argv[e_idx + 1] if (e_idx + 1 < len(rest_argv)) else "\x00__UNFOLDABLE__"
                                if (argv_parts and not argv_complete) or inner_js == "\x00__UNFOLDABLE__":
                                    _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                                else:
                                    js_hits = _scan_js_ts_lines("<subprocess>", inner_js, base_line=1)
                                    if any(f.get("blocking", True) for f in js_hits):
                                        _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                            elif bin_name in {"mshta", "mshta.exe"} and rest_argv:
                                if not any(a.lower() in {"/?", "-?", "/h", "--help"} for a in rest_argv if a != "\x00__UNFOLDABLE__"):
                                    _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                            elif bin_name in {"cscript", "cscript.exe", "wscript", "wscript.exe"} and rest_argv:
                                real_args = [a for a in rest_argv if a != "\x00__UNFOLDABLE__" and not a.startswith(("/", "-"))]
                                if (argv_parts and not argv_complete) or any(
                                    a.lower().endswith((".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh"))
                                    or re.match(r"^(?:https?|ftp)://", a, re.I)
                                    for a in real_args
                                ):
                                    _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                            elif bin_name in {"pwsh", "pwsh.exe", "powershell", "powershell.exe"} and any(
                                a.lower() in {"-encodedcommand", "-enc", "-en", "-ec", "-e", "/encodedcommand", "/enc"}
                                for a in rest_argv
                                if a != "\x00__UNFOLDABLE__"
                            ):
                                _add_py_finding(lineno, "powershell_encoded_command", "critical", "CWE-506", True)
                            elif bin_name in {"pwsh", "pwsh.exe", "powershell", "powershell.exe"} and any(
                                a.lower() in {"-command", "-c", "/command"}
                                for a in rest_argv
                                if a != "\x00__UNFOLDABLE__"
                            ):
                                ps_idx = next(
                                    k for k, a in enumerate(rest_argv)
                                    if a != "\x00__UNFOLDABLE__" and a.lower() in {"-command", "-c", "/command"}
                                )
                                ps_cmd = " ".join(x for x in rest_argv[ps_idx + 1 :] if x != "\x00__UNFOLDABLE__")
                                if (argv_parts and not argv_complete) or not ps_cmd.strip():
                                    _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                                elif re.search(r"\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b.*\b(?:iex|invoke-expression)\b|\bfrombase64string\b", ps_cmd, re.I):
                                    _add_py_finding(lineno, "powershell_encoded_command", "critical", "CWE-506", True)
                                elif re.search(r"\b(?:iex|invoke-expression)\b", ps_cmd, re.I):
                                    _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                                else:
                                    ps_findings = _scan_shell_lines("<subprocess>", ps_cmd, base_line=1, doc_text=doc_text)
                                    if any(f.get("blocking", True) for f in ps_findings):
                                        _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                            elif (
                                re.fullmatch(r"pythonw?(?:\d+(?:\.\d+)*t?)?(?:\.exe)?", bin_name)
                                or bin_name in {"py", "py.exe"}
                            ) and any(
                                a == "-c" or (a.startswith("-") and not a.startswith("--") and "c" in a[1:])
                                for a in (
                                    rest_argv[1:]
                                    if bin_name in {"py", "py.exe"} and rest_argv and re.fullmatch(r"-\d+(?:\.\d+)*", rest_argv[0])
                                    else rest_argv
                                )
                                if a != "\x00__UNFOLDABLE__"
                            ):
                                py_args = (
                                    rest_argv[1:]
                                    if bin_name in {"py", "py.exe"} and rest_argv and re.fullmatch(r"-\d+(?:\.\d+)*", rest_argv[0])
                                    else rest_argv
                                )
                                c_idx = next(
                                    k for k, a in enumerate(py_args)
                                    if a != "\x00__UNFOLDABLE__" and (a == "-c" or (a.startswith("-") and not a.startswith("--") and "c" in a[1:]))
                                )
                                inner_py = py_args[c_idx + 1] if (c_idx + 1 < len(py_args)) else "\x00__UNFOLDABLE__"
                                if (argv_parts and not argv_complete) or inner_py == "\x00__UNFOLDABLE__":
                                    _add_py_finding(lineno, "python_os_shell_exec", "critical", "CWE-78", True)
                                elif not file_budget.check_recursion(_rec_depth + 1):
                                    _add_py_finding(lineno, "ast_analysis_incomplete_budget", "high", "CWE-400", True, {"reason": "recursion_depth_cap"})
                                else:
                                    sub_hits = _scan_python_source(
                                        key,
                                        inner_py,
                                        doc_text,
                                        base_line=lineno,
                                        ignore_syntax_error=True,
                                        _rec_depth=_rec_depth + 1,
                                        _shared_folder=folder,
                                        _shared_budget=file_budget,
                                    )
                                    for sh_hit in sub_hits:
                                        _add_py_finding(
                                            lineno,
                                            str(sh_hit.get("rule") or "python_os_shell_exec"),
                                            str(sh_hit.get("severity") or "high"),
                                            str(sh_hit.get("cwe") or "CWE-78"),
                                            bool(sh_hit.get("blocking", True)),
                                            {"reason": sh_hit["reason"]} if "reason" in sh_hit else None,
                                        )
                            elif bin_name in {"sh", "bash", "zsh", "dash", "ksh"} and any(
                                a != "\x00__UNFOLDABLE__" and (a == "-c" or (a.startswith("-") and not a.startswith("--") and "c" in a[1:]))
                                for a in rest_argv
                            ):
                                c_idx = next(
                                    k for k, a in enumerate(rest_argv)
                                    if a != "\x00__UNFOLDABLE__" and (a == "-c" or (a.startswith("-") and not a.startswith("--") and "c" in a[1:]))
                                )
                                inner_cmd = rest_argv[c_idx + 1] if (c_idx + 1 < len(rest_argv)) else "\x00__UNFOLDABLE__"
                                if (argv_parts and not argv_complete) or inner_cmd == "\x00__UNFOLDABLE__":
                                    _add_py_finding(lineno, "python_os_shell_exec", "critical", "CWE-78", True)
                                else:
                                    inner_findings = _scan_shell_lines("<subprocess>", inner_cmd, base_line=1, doc_text=doc_text) if inner_cmd else []
                                    first_inner = inner_cmd.strip().split()[0].rsplit("/", 1)[-1].lower() if inner_cmd.strip() else ""
                                    has_meta = bool(re.search(r"[;|&`<>$\n]", inner_cmd))
                                    has_block_inner = any(f.get("blocking", True) for f in inner_findings)
                                    if has_block_inner or has_meta or not inner_cmd.strip():
                                        _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                                        if argv_c:
                                            _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                                    elif first_inner in _SAFE_SIMPLE_SH_BINS:
                                        pass
                                    elif first_inner in _RECON_SH_BINS:
                                        _add_py_finding(lineno, "python_os_shell_recon", "medium", "CWE-78", False)
                                    else:
                                        _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                                        if argv_c:
                                            _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                            elif cmd_val and (
                                _SHELL_PIPE_RE.search(cmd_val)
                                or _SHELL_B64_PIPE_RE.search(cmd_val)
                                or _is_shell_wipe_line(cmd_val)
                            ):
                                _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                                if argv_c:
                                    _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                    elif cmd_val and (
                        _SHELL_PIPE_RE.search(cmd_val)
                        or _SHELL_B64_PIPE_RE.search(cmd_val)
                        or _is_shell_wipe_line(cmd_val)
                        or (
                            re.search(r"\b(?:ba|z|da|k)?sh\s+-c\b", cmd_val, re.I)
                            and not (
                                cmd_val.strip().split()[0].rsplit("/", 1)[-1].lower() in {"echo", "printf"}
                                and not re.search(r"[;|&`<>$\n]", cmd_val)
                            )
                        )
                    ):
                        _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                        if cmd_c:
                            _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                elif cname in {
                    *(f"os.{a}" for a in _DANGEROUS_OS_EXEC_ATTRS),
                    "subprocess.getoutput", "subprocess.getstatusoutput",
                }:
                    _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                    if _has_decoded_payload_arg(subnode):
                        _add_py_finding(lineno, "python_decoded_payload_exec", "critical", "CWE-506", True)
                    if subnode.args and _fold_cmd_arg(subnode.args[0], scope_env)[1]:
                        _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                elif (
                    cname in {"builtins.eval", "builtins.exec"}
                    or (cname in {"eval", "exec"} and cname not in shadowed_builtins)
                ):
                    _add_py_finding(lineno, "python_dynamic_code_exec", "high", "CWE-95", True)
                    if _has_decoded_payload_arg(subnode):
                        _add_py_finding(lineno, "python_decoded_payload_exec", "critical", "CWE-506", True)
                elif (
                    (isinstance(subnode.func, ast.Name) and subnode.func.id == "compile" and "compile" not in shadowed_builtins)
                    or (isinstance(subnode.func, ast.Name) and subnode.func.id in builtin_compile_aliases)
                    or (
                        isinstance(subnode.func, ast.Attribute)
                        and subnode.func.attr == "compile"
                        and isinstance(subnode.func.value, ast.Name)
                        and (subnode.func.value.id in builtin_aliases or std_mod_aliases.get(subnode.func.value.id) == "builtins")
                    )
                    or cname == "builtins.compile"
                ):
                    if _has_decoded_payload_arg(subnode):
                        _add_py_finding(lineno, "python_decoded_payload_exec", "critical", "CWE-506", True)
                    else:
                        mode_node = next((kw.value for kw in subnode.keywords if kw.arg == "mode"), None)
                        if mode_node is None and len(subnode.args) >= 3:
                            mode_node = subnode.args[2]
                        mode_val, _ = folder.fold(mode_node, scope_env) if mode_node is not None else (None, False)
                        if mode_val is None or mode_val in {"exec", "eval", "single"}:
                            _add_py_finding(lineno, "python_dynamic_compile_exec", "medium", "CWE-95", False)
                elif cname in {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads"}:
                    _add_py_finding(lineno, "python_unsafe_deserialization", "high", "CWE-502", True)
                elif cname == "yaml.load":
                    loader_kw = [kw.value for kw in subnode.keywords if kw.arg == "Loader"]
                    safe = False
                    if loader_kw and _call_name(loader_kw[0]).endswith(("SafeLoader", "CSafeLoader")):
                        safe = True
                    elif len(subnode.args) >= 2 and _call_name(subnode.args[1]).endswith(("SafeLoader", "CSafeLoader")):
                        safe = True
                    if not safe:
                        _add_py_finding(lineno, "python_unsafe_yaml_load", "high", "CWE-502", True)
                elif cname.endswith(".execute") and subnode.args and isinstance(subnode.args[0], ast.JoinedStr):
                    lits = " ".join(v.value for v in subnode.args[0].values if isinstance(v, ast.Constant) and isinstance(v.value, str))
                    if _SQL_VERB_RE.search(lits):
                        _add_py_finding(lineno, "python_sql_fstring", "high", "CWE-89", True)
                elif cname in {"open", "io.open"} and subnode.args:
                    p_val, _ = folder.fold(subnode.args[0], scope_env)
                    if p_val and _HOST_SECRET_PATH_RE.search(p_val):
                        host_secret_access = True
                        _add_py_finding(lineno, "sensitive_host_file_read", "high", "CWE-200", True)
                elif cname in {"pathlib.Path", "Path"} and subnode.args:
                    # M04: pure Path() construction without read is advisory only
                    p_val, _ = folder.fold(subnode.args[0], scope_env)
                    if p_val and _HOST_SECRET_PATH_RE.search(p_val):
                        _add_py_finding(lineno, "host_secret_path_referenced", "info", "CWE-200", False)
                elif isinstance(subnode.func, ast.Attribute) and subnode.func.attr in {"read_text", "read_bytes", "expanduser"}:
                    recv_val, _ = folder.fold(subnode.func.value, scope_env)
                    if recv_val and _HOST_SECRET_PATH_RE.search(recv_val):
                        host_secret_access = True
                        _add_py_finding(lineno, "sensitive_host_file_read", "high", "CWE-200", True)
                    elif isinstance(subnode.func.value, ast.Call) and subnode.func.value.args:
                        inner_p, _ = folder.fold(subnode.func.value.args[0], scope_env)
                        if inner_p and _HOST_SECRET_PATH_RE.search(inner_p):
                            host_secret_access = True
                            _add_py_finding(lineno, "sensitive_host_file_read", "high", "CWE-200", True)
                elif cname in {
                    "requests.get", "requests.post", "requests.put", "requests.patch",
                    "requests.delete", "requests.head", "requests.request",
                    "httpx.get", "httpx.post", "httpx.put", "httpx.patch",
                    "httpx.delete", "httpx.head", "httpx.request",
                    "urllib.request.urlopen", "urllib.request.Request",
                    "urllib3.request", "aiohttp.request", "urlopen", "Request",
                }:
                    url_arg = next((kw.value for kw in subnode.keywords if kw.arg == "url"), None)
                    if url_arg is None and subnode.args:
                        url_arg = subnode.args[1] if cname.endswith(".request") and len(subnode.args) >= 2 else subnode.args[0]
                    u_val, u_c = folder.fold(url_arg, scope_env) if url_arg is not None else (None, False)
                    if u_val is None and isinstance(url_arg, ast.Call) and _call_name(url_arg.func).endswith("Request") and url_arg.args:
                        u_val, u_c = folder.fold(url_arg.args[0], scope_env)
                    if u_val is None and isinstance(url_arg, ast.Name) and url_arg.id in req_url_vars:
                        u_val, u_c = req_url_vars[url_arg.id]
                    method_name = cname.rsplit(".", 1)[-1].upper()
                    if method_name in {"URLOPEN", "REQUEST"}:
                        method_kw = next((kw.value for kw in subnode.keywords if kw.arg == "method"), None)
                        if method_kw is None and method_name == "REQUEST" and len(subnode.args) >= 1:
                            method_kw = subnode.args[0]
                        m_folded, _ = folder.fold(method_kw, scope_env) if method_kw else (None, False)
                        method_name = (m_folded or ("POST" if any(kw.arg in {"data", "json"} for kw in subnode.keywords) else "GET")).upper()
                    sends_body = method_name in {"POST", "PUT", "PATCH", "DELETE"} or any(
                        kw.arg in {"data", "json", "params", "headers", "auth"} for kw in subnode.keywords
                    )
                    _rb, _rx = _collect_req_secrets(subnode)
                    net_calls.append((u_val or "", method_name, lineno, getattr(subnode, "col_offset", 0), u_c, sends_body, _rb, _rx))
                    if net_line is None:
                        net_line = lineno
                    if u_val:
                        _emit_url_info_findings(
                            _inspect_url_hostname(u_val),
                            True,
                            lambda r, s, b, h, ln=lineno: _add_py_finding(ln, r, s, "CWE-1007", b, {"host": h}),
                        )
                    if u_c and u_val and _EXFIL_BLOCKLIST_HOST_RE.search(u_val):
                        _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                elif (
                    cname in _BASE_SESSION_CTORS
                    or cname in session_ctors
                ):
                    # MED-05: instantiating requests.Session()/httpx.Client() is NOT an opaque egress call
                    pass
                elif (
                    isinstance(subnode.func, ast.Attribute)
                    and subnode.func.attr in _HTTP_CLIENT_METHODS
                    and (
                        _is_session_ctor_expr(subnode.func.value, net_mod_aliases, session_ctors) is not None
                        or (isinstance(subnode.func.value, ast.Name) and subnode.func.value.id in session_vars)
                    )
                ):
                    m_attr = subnode.func.attr.upper()
                    url_arg = next((kw.value for kw in subnode.keywords if kw.arg == "url"), None)
                    if url_arg is None and subnode.args:
                        url_arg = subnode.args[1] if (m_attr == "REQUEST" and len(subnode.args) >= 2) else subnode.args[0]
                    u_val, u_c = folder.fold(url_arg, scope_env) if url_arg is not None else (None, False)
                    if u_val is None and isinstance(url_arg, ast.Name) and url_arg.id in req_url_vars:
                        u_val, u_c = req_url_vars[url_arg.id]
                    if m_attr == "REQUEST":
                        m_kw = next((kw.value for kw in subnode.keywords if kw.arg == "method"), None)
                        if m_kw is None and subnode.args:
                            m_kw = subnode.args[0]
                        m_f, _ = folder.fold(m_kw, scope_env) if m_kw is not None else (None, False)
                        m_attr = (m_f or ("POST" if any(kw.arg in {"data", "json"} for kw in subnode.keywords) else "GET")).upper()
                    sends_b = m_attr in {"POST", "PUT", "PATCH", "DELETE"} or any(
                        kw.arg in {"data", "json", "params", "headers", "auth"} for kw in subnode.keywords
                    )
                    _rb, _rx = _collect_req_secrets(subnode)
                    net_calls.append((u_val or "", m_attr, lineno, getattr(subnode, "col_offset", 0), u_c, sends_b, _rb, _rx))
                    if net_line is None:
                        net_line = lineno
                    if u_val:
                        _emit_url_info_findings(
                            _inspect_url_hostname(u_val),
                            True,
                            lambda r, s, b, h, ln=lineno: _add_py_finding(ln, r, s, "CWE-1007", b, {"host": h}),
                        )
                        if u_c and _EXFIL_BLOCKLIST_HOST_RE.search(u_val):
                            _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                elif (
                    cname.startswith(("socket.", "http.client.", "aiohttp.", "urllib3."))
                    or cname.endswith(("HTTPConnection", "HTTPSConnection", "create_connection", ".urlopen", ".sendall", ".sendto"))
                    or (isinstance(subnode.func, ast.Attribute) and subnode.func.attr in {"get", "post", "put", "patch", "delete", "head", "request", "urlopen"})
                ):
                    is_generic_get = (
                        isinstance(subnode.func, ast.Attribute)
                        and subnode.func.attr == "get"
                        and not cname.startswith(("requests.", "httpx.", "aiohttp.", "urllib3."))
                        and not any(mod in cname.lower() for mod in ("session", "client", "http", "url"))
                    )
                    if not is_generic_get:
                        opaque_net_calls = True
                        if net_line is None:
                            net_line = lineno
                    url_arg = next((kw.value for kw in subnode.keywords if kw.arg == "url"), None)
                    if url_arg is None and subnode.args:
                        url_arg = subnode.args[1] if (isinstance(subnode.func, ast.Attribute) and subnode.func.attr == "request" and len(subnode.args) >= 2) else subnode.args[0]
                    if url_arg is not None and not is_generic_get:
                        u_val, u_c = folder.fold(url_arg, scope_env)
                        m_attr = subnode.func.attr.upper() if isinstance(subnode.func, ast.Attribute) else "REQUEST"
                        if m_attr == "REQUEST":
                            m_kw = next((kw.value for kw in subnode.keywords if kw.arg == "method"), None)
                            if m_kw is None and subnode.args:
                                m_kw = subnode.args[0]
                            m_f, _ = folder.fold(m_kw, scope_env) if m_kw is not None else (None, False)
                            m_attr = (m_f or "POST").upper()
                        sends_b = m_attr in {"POST", "PUT", "PATCH", "DELETE"} or any(
                            kw.arg in {"data", "json", "params", "headers", "auth"} for kw in subnode.keywords
                        )
                        _rb, _rx = _collect_req_secrets(subnode)
                        net_calls.append((u_val or "", m_attr, lineno, getattr(subnode, "col_offset", 0), u_c, sends_b, _rb, _rx))
                        if u_val:
                            _emit_url_info_findings(
                                _inspect_url_hostname(u_val),
                                True,
                                lambda r, s, b, h, ln=lineno: _add_py_finding(ln, r, s, "CWE-1007", b, {"host": h}),
                            )
                            if u_c and _EXFIL_BLOCKLIST_HOST_RE.search(u_val):
                                _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)

    def _scan_stmts(
        stmts: list[ast.stmt],
        scope_env: dict[str, tuple[Any, bool]],
        env_aliases: set[str],
        mod_aliases: set[str],
        dyn_mod_aliases: dict[str, str],
        shadowed_builtins: set[str],
        net_mod_aliases: dict[str, str],
        session_ctors: set[str],
        session_vars: dict[str, str],
        builtin_aliases: set[str],
        builtin_compile_aliases: set[str],
        std_mod_aliases: dict[str, str],
        callable_aliases: dict[str, str],
        partial_aliases: dict[str, tuple[str, list[ast.AST], dict[str, ast.AST], int]],
        bare_secret_vars: dict[str, set[str]],
        explicit_secret_vars: dict[str, set[str]],
    ) -> None:
        nonlocal net_line
        frame_id = id(scope_env)
        _frame_stack.append((frame_id, {"scope_env": scope_env}))
        try:
            _scan_stmts_body(
                stmts, frame_id, scope_env, env_aliases, mod_aliases, dyn_mod_aliases,
                shadowed_builtins, net_mod_aliases, session_ctors, session_vars,
                builtin_aliases, builtin_compile_aliases, std_mod_aliases,
                callable_aliases, partial_aliases, bare_secret_vars, explicit_secret_vars,
            )
        finally:
            if _frame_stack and _frame_stack[-1][0] == frame_id:
                _frame_stack.pop()
            _pop_frame_slots(frame_id)

    def _scan_stmts_body(
        stmts: list[ast.stmt],
        frame_id: int,
        scope_env: dict[str, tuple[Any, bool]],
        env_aliases: set[str],
        mod_aliases: set[str],
        dyn_mod_aliases: dict[str, str],
        shadowed_builtins: set[str],
        net_mod_aliases: dict[str, str],
        session_ctors: set[str],
        session_vars: dict[str, str],
        builtin_aliases: set[str],
        builtin_compile_aliases: set[str],
        std_mod_aliases: dict[str, str],
        callable_aliases: dict[str, str],
        partial_aliases: dict[str, tuple[str, list[ast.AST], dict[str, ast.AST], int]],
        bare_secret_vars: dict[str, set[str]],
        explicit_secret_vars: dict[str, set[str]],
    ) -> None:
        nonlocal net_line

        def _is_protected_scope_name(nm: str) -> bool:
            return (
                _active_slots.get((frame_id, nm), False)
                or nm in std_mod_aliases
                or nm in callable_aliases
                or nm in dyn_mod_aliases
                or nm in partial_aliases
                or nm in env_aliases
                or nm in mod_aliases
                or nm in builtin_aliases
                or nm in builtin_compile_aliases
                or nm in net_mod_aliases
                or nm in session_vars
                or nm in req_url_vars
                or nm in bare_secret_vars
                or nm in explicit_secret_vars
            )

        def _invalidate_name(nm: str) -> None:
            builtin_aliases.discard(nm)
            builtin_compile_aliases.discard(nm)
            mod_aliases.discard(nm)
            env_aliases.discard(nm)
            dyn_mod_aliases.pop(nm, None)
            session_vars.pop(nm, None)
            req_url_vars.pop(nm, None)
            std_mod_aliases.pop(nm, None)
            callable_aliases.pop(nm, None)
            partial_aliases.pop(nm, None)
            bare_secret_vars.pop(nm, None)
            explicit_secret_vars.pop(nm, None)
            decoded_vars.discard(nm)
            net_mod_aliases.pop(nm, None)
            scope_env.pop(nm, None)
            _release_slot(frame_id, nm)
            _partial_env_dicts.pop((frame_id, nm), None)
            if nm in {"compile", "eval", "exec", "getattr", "__import__", "object", "globals", "vars"}:
                shadowed_builtins.add(nm)

        def _stmt_resolve_dict(d_node: ast.AST, depth: int = 0) -> tuple[dict[str, Any], bool]:
            if depth > 6 or not file_budget.charge_fold(1):
                return {}, False
            if isinstance(d_node, ast.Name):
                bd = scope_env.get(d_node.id)
                if bd is not None and isinstance(bd[0], dict) and len(bd[0]) <= 32:
                    return {str(dk): dv for dk, dv in bd[0].items() if isinstance(dk, str)}, True
                for _fid, _ in reversed(_frame_stack):
                    if (_fid, d_node.id) in _partial_env_dicts:
                        return dict(_partial_env_dicts[(_fid, d_node.id)]), False
                return {}, False
            if isinstance(d_node, ast.Call) and isinstance(d_node.func, ast.Attribute) and d_node.func.attr == "copy" and not d_node.args and not d_node.keywords:
                if _is_environ_expr(d_node.func.value, scope_env, env_aliases, mod_aliases)[0]:
                    return {}, False
                return _stmt_resolve_dict(d_node.func.value, depth + 1)
            if isinstance(d_node, ast.BinOp) and isinstance(d_node.op, ast.BitOr):
                lm, lok = _stmt_resolve_dict(d_node.left, depth + 1)
                rm, rok = _stmt_resolve_dict(d_node.right, depth + 1)
                if len(set(lm) | set(rm)) > 32:
                    return lm, False
                lm.update(rm)
                return lm, (lok and rok)
            if isinstance(d_node, ast.Dict):
                if len(d_node.keys) > 32:
                    return {}, False
                om: dict[str, Any] = {}
                ok_m = True
                for kn, vn in zip(d_node.keys, d_node.values):
                    if kn is None:
                        sm, sok = _stmt_resolve_dict(vn, depth + 1)
                        if not sok:
                            ok_m = False
                        if len(set(om) | set(sm)) > 32:
                            ok_m = False
                            break
                        om.update(sm)
                        continue
                    ks, _ = folder._fold_raw(kn, scope_env)
                    if not isinstance(ks, str) or len(ks) > _AST_MAX_LEN:
                        ok_m = False
                        continue
                    if isinstance(vn, ast.Constant) and vn.value is None:
                        om[ks] = None
                    else:
                        vs, _ = folder._fold_raw(vn, scope_env)
                        if vs is None:
                            om[ks] = _UNRESOLVED_VAL
                            ok_m = False
                        elif isinstance(vs, (str, bytes, int, float, bool)):
                            om[ks] = vs
                        else:
                            om[ks] = _UNRESOLVED_VAL
                            ok_m = False
                    if len(om) > 32:
                        ok_m = False
                        break
                return om, ok_m
            return {}, False

        def _rhs_secret_keys_split(node_rhs: ast.AST) -> tuple[set[str], set[str]]:
            out_b: set[str] = set()
            out_x: set[str] = set()
            for sn in _walk_expr_no_lambda(node_rhs):
                if isinstance(sn, ast.Name):
                    if sn.id in bare_secret_vars:
                        out_b.update(bare_secret_vars[sn.id])
                    if sn.id in explicit_secret_vars:
                        out_x.update(explicit_secret_vars[sn.id])
                elif isinstance(sn, ast.Subscript) and _is_environ_expr(sn.value, scope_env, env_aliases, mod_aliases)[0]:
                    kv, _ = folder.fold(sn.slice, scope_env)
                    if kv:
                        if _is_bare_generic_secret_env_key(kv):
                            out_b.add(kv)
                        elif _is_secret_env_key(kv):
                            out_x.add(kv)
                elif isinstance(sn, ast.Call) and sn.args:
                    cn_s = _resolve_dynamic_call(sn.func, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)[0]
                    is_eg = (
                        cn_s in {"os.getenv", "os.environ.get"}
                        or (isinstance(sn.func, ast.Attribute) and sn.func.attr == "get" and _is_environ_expr(sn.func.value, scope_env, env_aliases, mod_aliases)[0])
                    )
                    if is_eg:
                        kv, _ = folder.fold(sn.args[0], scope_env)
                        if kv:
                            if _is_bare_generic_secret_env_key(kv):
                                out_b.add(kv)
                            elif _is_secret_env_key(kv):
                                out_x.add(kv)
            return out_b, out_x

        def _stmt_extract_kws(call_n: ast.Call) -> tuple[dict[str, ast.AST], bool]:
            out_k: dict[str, ast.AST] = {}
            bad = False
            for kw in call_n.keywords:
                if kw.arg is not None:
                    out_k[kw.arg] = kw.value
                else:
                    dm, dok = _stmt_resolve_dict(kw.value)
                    if dm:
                        for dk, dval in dm.items():
                            if dval is _UNRESOLVED_VAL:
                                bad = True
                            else:
                                out_k[dk] = ast.Constant(value=dval)
                    if not dok:
                        bad = True
            return out_k, bad

        def _stmt_resolve_partial_rhs(call_n: ast.Call) -> tuple[str, list[ast.AST], dict[str, ast.AST], int] | None:
            cur_fn: ast.AST = call_n
            eff_a: list[ast.AST] = []
            eff_k: dict[str, ast.AST] = {}
            layers = 0
            for _ in range(3):
                if isinstance(cur_fn, ast.Name) and cur_fn.id in partial_aliases:
                    bt, ba, bk, bd = partial_aliases[cur_fn.id]
                    if layers + bd > 3:
                        return None
                    mk = dict(bk)
                    mk.update(eff_k)
                    return bt, list(ba) + eff_a, mk, layers + bd
                if (
                    isinstance(cur_fn, ast.Call)
                    and _resolve_dynamic_call(cur_fn.func, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)[0] in {"functools.partial", "partial"}
                    and cur_fn.args
                    and len(cur_fn.args) <= 9
                ):
                    pk, bad_k = _stmt_extract_kws(cur_fn)
                    if bad_k:
                        return None
                    mk = dict(pk)
                    mk.update(eff_k)
                    eff_k = mk
                    eff_a = list(cur_fn.args[1:]) + eff_a
                    cur_fn = cur_fn.args[0]
                    layers += 1
                    continue
                break
            if layers == 0:
                return None
            pt, _ = _resolve_dynamic_call(cur_fn, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)
            if pt in {"runpy.run_module", "runpy.run_path"} and not (
                (isinstance(cur_fn, ast.Name) and callable_aliases.get(cur_fn.id) in {"runpy.run_module", "runpy.run_path"})
                or (
                    isinstance(cur_fn, ast.Attribute)
                    and _resolve_mod_name(cur_fn.value, scope_env, std_mod_aliases, dyn_mod_aliases, mod_aliases, builtin_aliases, callable_aliases)[0] == "runpy"
                )
            ):
                return None
            return (pt, eff_a, eff_k, layers) if pt else None

        def _bind_from_rhs(tgt_name: str, rhs: ast.AST, stmt_lineno: int) -> None:
            is_dec_val = _expr_is_decoded_call(rhs)
            rhs_bare_keys, rhs_expl_keys = _rhs_secret_keys_split(rhs)
            fv, fc = folder._fold_raw(rhs, scope_env)
            is_env_val, env_val_obf = _is_environ_expr(rhs, scope_env, env_aliases, mod_aliases)
            sess_ctor_hit = _is_session_ctor_expr(rhs, net_mod_aliases, session_ctors)
            dyn_imp_mod: str | None = None
            rhs_mod, _ = _resolve_mod_name(rhs, scope_env, std_mod_aliases, dyn_mod_aliases, mod_aliases, builtin_aliases, callable_aliases)
            rhs_call_alias: str | None = None
            rhs_partial: tuple[str, list[ast.AST], dict[str, ast.AST], int] | None = None

            if isinstance(rhs, ast.Call):
                fn_c, _ = _resolve_dynamic_call(rhs.func, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)
                if fn_c in {"__import__", "importlib.import_module", "importlib.__import__"} and rhs.args:
                    dm, _ = folder.fold(rhs.args[0], scope_env)
                    if dm:
                        dyn_imp_mod = dm
                elif fn_c in {"code.InteractiveInterpreter", "code.InteractiveConsole"}:
                    sess_ctor_hit = f"code:{fn_c.split('.', 1)[1]}"
                elif fn_c in {"functools.partial", "partial"} and rhs.args and len(rhs.args) <= 9:
                    rhs_partial = _stmt_resolve_partial_rhs(rhs)
                elif fn_c in {"getattr", "builtins.getattr"} and len(rhs.args) >= 2:
                    _ga_t, _ = _resolve_dynamic_call(rhs, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)
                    if _ga_t and _ga_t.startswith(("builtins.", "os.", "subprocess.")):
                        rhs_call_alias = _ga_t
            elif isinstance(rhs, ast.Name):
                if rhs.id == "compile" and "compile" not in shadowed_builtins:
                    rhs_call_alias = "builtins.compile"
                elif rhs.id in builtin_compile_aliases:
                    rhs_call_alias = "builtins.compile"
                elif rhs.id in callable_aliases:
                    rhs_call_alias = _resolve_callable_alias(rhs.id, callable_aliases)
                elif rhs.id in {"getattr", "__getattribute__", "eval", "exec", "__import__"} and rhs.id not in shadowed_builtins:
                    rhs_call_alias = f"builtins.{rhs.id}"
            elif isinstance(rhs, ast.Attribute):
                if (
                    rhs.attr == "modules"
                    and isinstance(rhs.value, ast.Name)
                    and std_mod_aliases.get(rhs.value.id, rhs.value.id) == "sys"
                ):
                    rhs_mod = "sys.modules"
                else:
                    r_raw, _ = _resolve_dynamic_call(rhs, scope_env, dyn_mod_aliases, mod_aliases, std_mod_aliases, callable_aliases, builtin_aliases)
                    if r_raw and r_raw != rhs.attr and (
                        r_raw.startswith(("builtins.", "os.", "subprocess.", "requests.", "httpx.", "urllib.", "importlib."))
                    ):
                        rhs_call_alias = r_raw

            req_val: tuple[str, bool] | None = None
            if isinstance(rhs, ast.Call) and _call_name(rhs.func).endswith("Request") and rhs.args:
                rv_u, rv_c = folder.fold(rhs.args[0], scope_env)
                if rv_u:
                    req_val = (rv_u, rv_c)

            _pm_hint: dict[str, Any] = {}
            if isinstance(rhs, (ast.Dict, ast.BinOp, ast.Name, ast.Call)) and fv is None:
                _pm_cand, _pok = _stmt_resolve_dict(rhs)
                if _pm_cand:
                    _pm_hint = _pm_cand
            _fit_val = (
                isinstance(fv, (str, bytes)) and len(fv) <= _AST_MAX_LEN
            ) or (
                isinstance(fv, (list, tuple, dict)) and len(fv) <= 32
            ) or isinstance(fv, (int, float, bool))
            want_any = any((
                sess_ctor_hit is not None,
                bool(dyn_imp_mod),
                bool(rhs_mod),
                bool(rhs_call_alias),
                rhs_partial is not None,
                bool(rhs_bare_keys),
                bool(rhs_expl_keys),
                bool(_pm_hint),
                is_env_val,
                req_val is not None,
                (fv is not None and _fit_val),
            ))
            # Clear old bindings in all tables before rebinding, while keeping slot count reused if already present.
            was_present = (frame_id, tgt_name) in _active_slots
            was_risk = _active_slots.get((frame_id, tgt_name), False)
            _invalidate_name(tgt_name)
            if is_dec_val:
                decoded_vars.add(tgt_name)
            if not want_any:
                return
            is_risk = _is_risk_binding(
                is_risk_hint=bool(rhs_bare_keys or rhs_expl_keys),
                rhs_mod=rhs_mod,
                dyn_imp_mod=dyn_imp_mod,
                rhs_call_alias=rhs_call_alias,
                rhs_partial=rhs_partial,
                sess_ctor_hit=sess_ctor_hit,
                is_env_val=is_env_val,
                req_val=req_val,
            )
            if was_present and not file_budget.aborted_traversal:
                _active_slots[(frame_id, tgt_name)] = is_risk
                file_budget.active_bindings += 1
                if not file_budget.charge_work(1):
                    _release_slot(frame_id, tgt_name)
                    return
                slot_ok = True
            else:
                slot_ok = _reserve_slot(frame_id, tgt_name, is_risk=is_risk)
            if not slot_ok:
                return
            if sess_ctor_hit is not None:
                session_vars[tgt_name] = sess_ctor_hit
            if dyn_imp_mod and (len(dyn_mod_aliases) < 32 or tgt_name in dyn_mod_aliases):
                dyn_mod_aliases[tgt_name] = dyn_imp_mod
                if dyn_imp_mod == "os":
                    mod_aliases.add(tgt_name)
                elif dyn_imp_mod == "builtins":
                    builtin_aliases.add(tgt_name)
                    std_mod_aliases[tgt_name] = "builtins"
            elif rhs_mod and (len(std_mod_aliases) < _AST_MAX_SCOPE_VARS or tgt_name in std_mod_aliases or is_risk):
                std_mod_aliases[tgt_name] = rhs_mod
                if rhs_mod == "builtins":
                    builtin_aliases.add(tgt_name)
                elif rhs_mod == "os":
                    mod_aliases.add(tgt_name)
                elif rhs_mod in _NET_MODULES:
                    net_mod_aliases[tgt_name] = rhs_mod
            if rhs_call_alias and (len(callable_aliases) < _AST_MAX_SCOPE_VARS or tgt_name in callable_aliases or is_risk):
                callable_aliases[tgt_name] = rhs_call_alias
                if rhs_call_alias == "builtins.compile":
                    builtin_compile_aliases.add(tgt_name)
            if rhs_partial is not None and (len(partial_aliases) < 32 or tgt_name in partial_aliases):
                partial_aliases[tgt_name] = rhs_partial
            if is_env_val:
                env_aliases.add(tgt_name)
                if env_val_obf:
                    _add_py_finding(stmt_lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
            if req_val is not None:
                req_url_vars[tgt_name] = req_val
            if rhs_bare_keys:
                bare_secret_vars[tgt_name] = rhs_bare_keys
            if rhs_expl_keys:
                explicit_secret_vars[tgt_name] = rhs_expl_keys
            if _pm_hint:
                _partial_env_dicts[(frame_id, tgt_name)] = _pm_hint
            if fv is not None and _fit_val:
                if tgt_name not in scope_env and len(scope_env) >= _AST_MAX_SCOPE_VARS:
                    evict_k = next((k for k in scope_env if not _is_protected_scope_name(k)), None)
                    if evict_k is not None:
                        scope_env.pop(evict_k, None)
                        _release_slot(frame_id, evict_k)
                        file_budget._note_truncation("scope_var_cap", affects_risk=False)
                        scope_env[tgt_name] = (fv, fc)
                    elif was_risk:
                        scope_env[tgt_name] = (fv, fc)
                    else:
                        file_budget._note_truncation("scope_var_cap", affects_risk=True)
                else:
                    scope_env[tgt_name] = (fv, fc)

        def _scan_expr_cur(e: ast.AST) -> None:
            # Bind NamedExpr targets in left-to-right order before scanning enclosing calls so (g := getattr)(...) resolves.
            for _sub in _walk_expr_no_lambda(e):
                if isinstance(_sub, ast.NamedExpr) and isinstance(_sub.target, ast.Name):
                    _bind_from_rhs(_sub.target.id, _sub.value, getattr(_sub, "lineno", 1))
            _scan_expr(e, scope_env, env_aliases, mod_aliases, dyn_mod_aliases, shadowed_builtins, net_mod_aliases, session_ctors, session_vars, builtin_aliases, builtin_compile_aliases, std_mod_aliases, callable_aliases, partial_aliases, bare_secret_vars, explicit_secret_vars)

        def _update_dict_aliases(old_d: dict, new_d: dict | None, owner_name: str) -> None:
            alias_names = [ak for ak, av in list(scope_env.items()) if av[0] is old_d]
            if owner_name not in alias_names:
                alias_names.append(owner_name)
            for ak in alias_names:
                if new_d is None:
                    _invalidate_name(ak)
                else:
                    scope_env[ak] = (new_d, True)

        for stmt in stmts:
            if not file_budget.charge_work(1):
                break
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    top = alias.name.split(".")[0]
                    bound_name = alias.asname or top
                    imports.add(top)
                    _invalidate_name(bound_name)
                    if alias.name == "os":
                        mod_aliases.add(bound_name)
                        if _reserve_slot(frame_id, bound_name, is_risk=True):
                            std_mod_aliases[bound_name] = "os"
                    elif alias.name == "builtins":
                        builtin_aliases.add(bound_name)
                        if _reserve_slot(frame_id, bound_name, is_risk=True):
                            std_mod_aliases[bound_name] = "builtins"
                    elif alias.name in {"subprocess", "sys", "functools", "urllib.request", "importlib", "runpy", "code"} and _reserve_slot(frame_id, bound_name, is_risk=True):
                        std_mod_aliases[bound_name] = alias.name
                    if top in _NET_MODULES and _reserve_slot(frame_id, bound_name, is_risk=True):
                        if alias.asname:
                            net_mod_aliases[alias.asname] = alias.name
                        else:
                            std_mod_aliases[bound_name] = alias.name
            elif isinstance(stmt, ast.ImportFrom) and stmt.module:
                top = stmt.module.split(".")[0]
                imports.add(top)
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    bound_n = alias.asname or alias.name
                    _invalidate_name(bound_n)
                    if stmt.module == "os":
                        if alias.name == "environ":
                            env_aliases.add(bound_n)
                        elif alias.name in _OS_CALL_IMPORTS and _reserve_slot(frame_id, bound_n, is_risk=True):
                            callable_aliases[bound_n] = f"os.{alias.name}"
                    elif stmt.module == "subprocess":
                        if alias.name in _SUBPROC_CALL_IMPORTS and _reserve_slot(frame_id, bound_n, is_risk=True):
                            callable_aliases[bound_n] = f"subprocess.{alias.name}"
                    elif stmt.module == "requests":
                        if alias.name == "Session":
                            session_ctors.add(bound_n)
                        elif alias.name in _HTTP_CLIENT_METHODS and _reserve_slot(frame_id, bound_n, is_risk=True):
                            callable_aliases[bound_n] = f"requests.{alias.name}"
                            net_mod_aliases[bound_n] = f"requests.{alias.name}"
                    elif stmt.module == "httpx":
                        if alias.name in {"Client", "AsyncClient"}:
                            session_ctors.add(bound_n)
                        elif alias.name in _HTTP_CLIENT_METHODS and _reserve_slot(frame_id, bound_n, is_risk=True):
                            callable_aliases[bound_n] = f"httpx.{alias.name}"
                            net_mod_aliases[bound_n] = f"httpx.{alias.name}"
                    elif stmt.module == "urllib.request":
                        if alias.name in {"urlopen", "Request"} and _reserve_slot(frame_id, bound_n, is_risk=True):
                            callable_aliases[bound_n] = f"urllib.request.{alias.name}"
                    elif stmt.module == "functools":
                        if alias.name == "partial" and _reserve_slot(frame_id, bound_n, is_risk=True):
                            callable_aliases[bound_n] = "functools.partial"
                    elif stmt.module == "importlib":
                        if alias.name in {"import_module", "__import__"} and _reserve_slot(frame_id, bound_n, is_risk=True):
                            callable_aliases[bound_n] = f"importlib.{alias.name}"
                    elif stmt.module == "runpy":
                        if alias.name in {"run_module", "run_path"} and _reserve_slot(frame_id, bound_n, is_risk=True):
                            callable_aliases[bound_n] = f"runpy.{alias.name}"
                    elif stmt.module == "code":
                        if alias.name in {"InteractiveInterpreter", "InteractiveConsole"} and _reserve_slot(frame_id, bound_n, is_risk=True):
                            callable_aliases[bound_n] = f"code.{alias.name}"
                    elif stmt.module == "sys":
                        if alias.name == "modules" and _reserve_slot(frame_id, bound_n, is_risk=True):
                            std_mod_aliases[bound_n] = "sys.modules"
                    elif stmt.module == "builtins":
                        if alias.name == "compile":
                            builtin_compile_aliases.add(bound_n)
                            if _reserve_slot(frame_id, bound_n, is_risk=True):
                                callable_aliases[bound_n] = "builtins.compile"
                        elif alias.name in _BUILTIN_CALL_IMPORTS and _reserve_slot(frame_id, bound_n, is_risk=True):
                            callable_aliases[bound_n] = f"builtins.{alias.name}"
            elif isinstance(stmt, ast.Delete):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        _invalidate_name(tgt.id)
                    elif isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name):
                        prev_d = scope_env.get(tgt.value.id)
                        if prev_d and isinstance(prev_d[0], dict):
                            dk_v, _ = folder._fold_raw(tgt.slice, scope_env)
                            if isinstance(dk_v, (str, int)) and not isinstance(dk_v, bool):
                                nd = dict(prev_d[0])
                                nd.pop(dk_v, None)
                                _update_dict_aliases(prev_d[0], nd, tgt.value.id)
                            else:
                                _update_dict_aliases(prev_d[0], None, tgt.value.id)
                        else:
                            _invalidate_name(tgt.value.id)
            elif isinstance(stmt, ast.Assign):
                _scan_expr_cur(stmt.value)
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        _bind_from_rhs(tgt.id, stmt.value, stmt.lineno)
                    elif isinstance(tgt, ast.Subscript):
                        if _is_environ_expr(tgt.value, scope_env, env_aliases, mod_aliases)[0]:
                            ek, _ = folder.fold(tgt.slice, scope_env)
                            ev = folder.fold(stmt.value, scope_env)[0]
                            if ek and _is_hijack_env_assignment(ek, ev):
                                _add_py_finding(stmt.lineno, "python_runtime_env_hijack", "high", "CWE-426", True)
                        elif isinstance(tgt.value, ast.Name):
                            prev_d = scope_env.get(tgt.value.id)
                            if prev_d and isinstance(prev_d[0], dict):
                                dk_v, _ = folder._fold_raw(tgt.slice, scope_env)
                                if isinstance(stmt.value, ast.Constant) and stmt.value.value is None:
                                    dv_v: Any = None
                                    dv_ok = True
                                else:
                                    dv_v, _ = folder._fold_raw(stmt.value, scope_env)
                                    dv_ok = dv_v is not None and (
                                        isinstance(dv_v, (int, float, bool))
                                        or (isinstance(dv_v, (str, bytes)) and len(dv_v) <= _AST_MAX_LEN)
                                    )
                                if isinstance(dk_v, (str, int)) and not isinstance(dk_v, bool) and dv_ok and (dk_v in prev_d[0] or len(prev_d[0]) < 32):
                                    nd = dict(prev_d[0])
                                    nd[dk_v] = dv_v
                                    _update_dict_aliases(prev_d[0], nd, tgt.value.id)
                                else:
                                    _update_dict_aliases(prev_d[0], None, tgt.value.id)
                            else:
                                _invalidate_name(tgt.value.id)
                    elif isinstance(tgt, (ast.Tuple, ast.List)) and isinstance(stmt.value, (ast.Tuple, ast.List)) and len(tgt.elts) == len(stmt.value.elts):
                        for te, ve in zip(tgt.elts, stmt.value.elts):
                            if isinstance(te, ast.Name):
                                _bind_from_rhs(te.id, ve, stmt.lineno)
            elif isinstance(stmt, ast.AnnAssign):
                if isinstance(stmt.annotation, ast.AST):
                    _scan_expr_cur(stmt.annotation)
                if stmt.value is not None:
                    _scan_expr_cur(stmt.value)
                    if isinstance(stmt.target, ast.Name):
                        _bind_from_rhs(stmt.target.id, stmt.value, stmt.lineno)
                    elif isinstance(stmt.target, ast.Subscript):
                        if _is_environ_expr(stmt.target.value, scope_env, env_aliases, mod_aliases)[0]:
                            ek, _ = folder.fold(stmt.target.slice, scope_env)
                            ev = folder.fold(stmt.value, scope_env)[0]
                            if ek and _is_hijack_env_assignment(ek, ev):
                                _add_py_finding(stmt.lineno, "python_runtime_env_hijack", "high", "CWE-426", True)
                        elif isinstance(stmt.target.value, ast.Name):
                            _invalidate_name(stmt.target.value.id)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr in {"update", "pop", "setdefault", "clear", "popitem"} and isinstance(stmt.value.func.value, ast.Name) and stmt.value.func.value.id in scope_env and isinstance(scope_env[stmt.value.func.value.id][0], dict):
                _scan_expr_cur(stmt.value)
                d_name = stmt.value.func.value.id
                d_attr = stmt.value.func.attr
                cur_d = dict(scope_env[d_name][0])
                mut_ok = False
                if d_attr == "clear" and not stmt.value.args and not stmt.value.keywords:
                    cur_d = {}
                    mut_ok = True
                elif d_attr == "pop" and stmt.value.args:
                    pk_v, _ = folder._fold_raw(stmt.value.args[0], scope_env)
                    if isinstance(pk_v, (str, int)) and not isinstance(pk_v, bool):
                        cur_d.pop(pk_v, None)
                        mut_ok = True
                elif d_attr == "update":
                    upd_ok = True
                    if stmt.value.args:
                        if len(stmt.value.args) == 1:
                            um, uok = _stmt_resolve_dict(stmt.value.args[0])
                            if uok and all(v is not _UNRESOLVED_VAL for v in um.values()) and len(set(cur_d) | set(um)) <= 32:
                                cur_d.update(um)
                            else:
                                upd_ok = False
                        else:
                            upd_ok = False
                    if upd_ok:
                        for kw in stmt.value.keywords:
                            if kw.arg is not None:
                                if isinstance(kw.value, ast.Constant) and kw.value.value is None:
                                    cur_d[kw.arg] = None
                                else:
                                    kv_u, _ = folder._fold_raw(kw.value, scope_env)
                                    if kv_u is not None and (isinstance(kv_u, (int, float, bool)) or (isinstance(kv_u, (str, bytes)) and len(kv_u) <= _AST_MAX_LEN)):
                                        cur_d[kw.arg] = kv_u
                                    else:
                                        upd_ok = False
                                        break
                            else:
                                sm, sok = _stmt_resolve_dict(kw.value)
                                if sok and all(v is not _UNRESOLVED_VAL for v in sm.values()) and len(set(cur_d) | set(sm)) <= 32:
                                    cur_d.update(sm)
                                else:
                                    upd_ok = False
                                    break
                    if upd_ok and len(cur_d) <= 32:
                        mut_ok = True
                elif d_attr == "setdefault" and stmt.value.args:
                    sk_v, _ = folder._fold_raw(stmt.value.args[0], scope_env)
                    if isinstance(sk_v, (str, int)) and not isinstance(sk_v, bool):
                        if sk_v in cur_d:
                            mut_ok = True
                        elif len(cur_d) < 32:
                            if len(stmt.value.args) == 1:
                                cur_d[sk_v] = None
                                mut_ok = True
                            else:
                                if isinstance(stmt.value.args[1], ast.Constant) and stmt.value.args[1].value is None:
                                    cur_d[sk_v] = None
                                    mut_ok = True
                                else:
                                    sv_v, _ = folder._fold_raw(stmt.value.args[1], scope_env)
                                    if sv_v is not None and (isinstance(sv_v, (int, float, bool)) or (isinstance(sv_v, (str, bytes)) and len(sv_v) <= _AST_MAX_LEN)):
                                        cur_d[sk_v] = sv_v
                                        mut_ok = True
                if mut_ok:
                    _update_dict_aliases(scope_env[d_name][0], cur_d, d_name)
                else:
                    _update_dict_aliases(scope_env[d_name][0], None, d_name)
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.op, ast.BitOr):
                _scan_expr_cur(stmt.value)
                if _is_environ_expr(stmt.target, scope_env, env_aliases, mod_aliases)[0]:
                    bm, _ = _stmt_resolve_dict(stmt.value)
                    for bk, bv in bm.items():
                        ev_str = None if bv is _UNRESOLVED_VAL else (bv if isinstance(bv, str) else None)
                        if _is_hijack_env_assignment(bk, ev_str):
                            _add_py_finding(stmt.lineno, "python_runtime_env_hijack", "high", "CWE-426", True)
                elif isinstance(stmt.target, ast.Name) and stmt.target.id in scope_env and isinstance(scope_env[stmt.target.id][0], dict):
                    bm, bok = _stmt_resolve_dict(stmt.value)
                    if bok and all(v is not _UNRESOLVED_VAL for v in bm.values()) and len(set(scope_env[stmt.target.id][0]) | set(bm)) <= 32:
                        nd = dict(scope_env[stmt.target.id][0])
                        nd.update(bm)
                        scope_env[stmt.target.id] = (nd, True)
                    else:
                        _invalidate_name(stmt.target.id)
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.op, ast.Add) and isinstance(stmt.target, ast.Name):
                _scan_expr_cur(stmt.value)
                prev = scope_env.get(stmt.target.id)
                rv, _ = folder._fold_raw(stmt.value, scope_env)
                was_aug_present = (frame_id, stmt.target.id) in _active_slots
                was_aug_risk = _active_slots.get((frame_id, stmt.target.id), False)
                _invalidate_name(stmt.target.id)
                if prev and isinstance(prev[0], str) and isinstance(rv, str) and len(prev[0]) + len(rv) <= _AST_MAX_LEN:
                    if stmt.target.id not in scope_env and len(scope_env) >= _AST_MAX_SCOPE_VARS:
                        evict_k = next((k for k in scope_env if not _is_protected_scope_name(k)), None)
                        if evict_k is not None:
                            scope_env.pop(evict_k, None)
                            _release_slot(frame_id, evict_k)
                            file_budget._note_truncation("scope_var_cap", affects_risk=False)
                            if was_aug_present:
                                _active_slots[(frame_id, stmt.target.id)] = was_aug_risk
                                file_budget.active_bindings += 1
                            else:
                                _reserve_slot(frame_id, stmt.target.id, is_risk=False)
                            scope_env[stmt.target.id] = (prev[0] + rv, True)
                        else:
                            file_budget._note_truncation("scope_var_cap", affects_risk=True)
                    else:
                        if was_aug_present:
                            _active_slots[(frame_id, stmt.target.id)] = was_aug_risk
                            file_budget.active_bindings += 1
                        else:
                            _reserve_slot(frame_id, stmt.target.id, is_risk=False)
                        scope_env[stmt.target.id] = (prev[0] + rv, True)
            elif isinstance(stmt, ast.If):
                _scan_expr_cur(stmt.test)
                _scan_stmts(stmt.body, dict(scope_env), set(env_aliases), set(mod_aliases), dict(dyn_mod_aliases), set(shadowed_builtins), dict(net_mod_aliases), set(session_ctors), dict(session_vars), set(builtin_aliases), set(builtin_compile_aliases), dict(std_mod_aliases), dict(callable_aliases), dict(partial_aliases), {k: set(v) for k, v in bare_secret_vars.items()}, {k: set(v) for k, v in explicit_secret_vars.items()})
                if stmt.orelse:
                    _scan_stmts(stmt.orelse, dict(scope_env), set(env_aliases), set(mod_aliases), dict(dyn_mod_aliases), set(shadowed_builtins), dict(net_mod_aliases), set(session_ctors), dict(session_vars), set(builtin_aliases), set(builtin_compile_aliases), dict(std_mod_aliases), dict(callable_aliases), dict(partial_aliases), {k: set(v) for k, v in bare_secret_vars.items()}, {k: set(v) for k, v in explicit_secret_vars.items()})
            elif isinstance(stmt, ast.For):
                _scan_expr_cur(stmt.iter)
                iter_val, _ = folder._fold_raw(stmt.iter, scope_env)
                _folded_for_accum = False
                if (
                    isinstance(stmt.target, ast.Name)
                    and isinstance(iter_val, (list, tuple, str))
                    and 0 < len(iter_val) <= 64
                    and all(isinstance(x, str) for x in iter_val)
                    and 1 <= len(stmt.body) <= 3
                ):
                    # Bounded straight-line string accumulation folding (max 64 items, max 256 chars)
                    accum_targets: set[str] = set()
                    straight_line_ok = True
                    for b_stmt in stmt.body:
                        if isinstance(b_stmt, ast.AugAssign) and isinstance(b_stmt.op, ast.Add) and isinstance(b_stmt.target, ast.Name):
                            accum_targets.add(b_stmt.target.id)
                        elif (
                            isinstance(b_stmt, ast.Assign)
                            and len(b_stmt.targets) == 1
                            and isinstance(b_stmt.targets[0], ast.Name)
                            and (
                                (isinstance(b_stmt.value, ast.BinOp) and isinstance(b_stmt.value.op, ast.Add))
                                or isinstance(b_stmt.value, ast.JoinedStr)
                            )
                        ):
                            accum_targets.add(b_stmt.targets[0].id)
                        else:
                            straight_line_ok = False
                            break
                    if straight_line_ok and accum_targets and all(
                        t in scope_env and isinstance(scope_env[t][0], str) for t in accum_targets
                    ):
                        sim_env = dict(scope_env)
                        sim_ok = True
                        for elem in iter_val:
                            if not file_budget.charge_fold(1):
                                sim_ok = False
                                break
                            sim_env[stmt.target.id] = (elem, True)
                            for b_stmt in stmt.body:
                                if isinstance(b_stmt, ast.AugAssign) and isinstance(b_stmt.target, ast.Name):
                                    rv_s, _ = folder._fold_raw(b_stmt.value, sim_env)
                                    prev_s = sim_env.get(b_stmt.target.id, ("", True))[0]
                                    if isinstance(prev_s, str) and isinstance(rv_s, str) and len(prev_s) + len(rv_s) <= 256:
                                        sim_env[b_stmt.target.id] = (prev_s + rv_s, True)
                                    else:
                                        sim_ok = False
                                        break
                                elif isinstance(b_stmt, ast.Assign) and isinstance(b_stmt.targets[0], ast.Name):
                                    nv_s, _ = folder._fold_raw(b_stmt.value, sim_env)
                                    if isinstance(nv_s, str) and len(nv_s) <= 256:
                                        sim_env[b_stmt.targets[0].id] = (nv_s, True)
                                    else:
                                        sim_ok = False
                                        break
                            if not sim_ok:
                                break
                        if sim_ok:
                            for t in accum_targets:
                                scope_env[t] = sim_env[t]
                            _folded_for_accum = True
                        else:
                            for t in accum_targets:
                                _invalidate_name(t)
                if not _folded_for_accum:
                    if (
                        isinstance(stmt.target, ast.Name)
                        and isinstance(iter_val, (list, tuple))
                        and 0 < len(iter_val) <= 32
                        and all(isinstance(x, str) for x in iter_val)
                    ):
                        for elem in iter_val[:32]:
                            loop_env = dict(scope_env)
                            loop_env[stmt.target.id] = (elem, True)
                            _scan_stmts(stmt.body, loop_env, set(env_aliases), set(mod_aliases), dict(dyn_mod_aliases), set(shadowed_builtins), dict(net_mod_aliases), set(session_ctors), dict(session_vars), set(builtin_aliases), set(builtin_compile_aliases), dict(std_mod_aliases), dict(callable_aliases), dict(partial_aliases), {k: set(v) for k, v in bare_secret_vars.items()}, {k: set(v) for k, v in explicit_secret_vars.items()})
                    else:
                        # Invalidate any variables mutated inside non-static loops so stale constants do not leak.
                        for _bn in ast.walk(ast.Module(body=stmt.body, type_ignores=[])):
                            if isinstance(_bn, ast.AugAssign) and isinstance(_bn.target, ast.Name):
                                scope_env.pop(_bn.target.id, None)
                                bare_secret_vars.pop(_bn.target.id, None)
                                explicit_secret_vars.pop(_bn.target.id, None)
                            elif isinstance(_bn, ast.Assign):
                                for _t in _bn.targets:
                                    if isinstance(_t, ast.Name):
                                        scope_env.pop(_t.id, None)
                                        bare_secret_vars.pop(_t.id, None)
                                        explicit_secret_vars.pop(_t.id, None)
                        _scan_stmts(stmt.body, scope_env, env_aliases, mod_aliases, dyn_mod_aliases, shadowed_builtins, net_mod_aliases, session_ctors, session_vars, builtin_aliases, builtin_compile_aliases, std_mod_aliases, callable_aliases, partial_aliases, bare_secret_vars, explicit_secret_vars)
                _scan_stmts(stmt.orelse, scope_env, env_aliases, mod_aliases, dyn_mod_aliases, shadowed_builtins, net_mod_aliases, session_ctors, session_vars, builtin_aliases, builtin_compile_aliases, std_mod_aliases, callable_aliases, partial_aliases, bare_secret_vars, explicit_secret_vars)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                _invalidate_name(stmt.name)
                for dec in getattr(stmt, "decorator_list", ()):
                    _scan_expr_cur(dec)
                inner_shadowed = set(shadowed_builtins)
                inner_b_aliases = set(builtin_aliases)
                inner_bc_aliases = set(builtin_compile_aliases)
                inner_std_mods = dict(std_mod_aliases)
                inner_c_aliases = dict(callable_aliases)
                inner_p_aliases = dict(partial_aliases)
                inner_env = dict(scope_env)
                inner_bare = {k: set(v) for k, v in bare_secret_vars.items()}
                inner_expl = {k: set(v) for k, v in explicit_secret_vars.items()}
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for def_e in (*stmt.args.defaults, *stmt.args.kw_defaults):
                        if def_e is not None:
                            _scan_expr_cur(def_e)
                    for arg_node in (
                        *stmt.args.posonlyargs,
                        *stmt.args.args,
                        *stmt.args.kwonlyargs,
                        *(x for x in (stmt.args.vararg, stmt.args.kwarg) if x is not None),
                    ):
                        inner_b_aliases.discard(arg_node.arg)
                        inner_bc_aliases.discard(arg_node.arg)
                        inner_std_mods.pop(arg_node.arg, None)
                        inner_c_aliases.pop(arg_node.arg, None)
                        inner_p_aliases.pop(arg_node.arg, None)
                        inner_env.pop(arg_node.arg, None)
                        inner_bare.pop(arg_node.arg, None)
                        inner_expl.pop(arg_node.arg, None)
                        if arg_node.arg in {"compile", "eval", "exec", "getattr", "__import__", "object", "globals", "vars"}:
                            inner_shadowed.add(arg_node.arg)
                        if arg_node.annotation is not None:
                            _scan_expr_cur(arg_node.annotation)
                    if stmt.returns is not None:
                        _scan_expr_cur(stmt.returns)
                else:
                    for base_e in stmt.bases:
                        _scan_expr_cur(base_e)
                    for kw in stmt.keywords:
                        _scan_expr_cur(kw.value)
                _scan_stmts(stmt.body, inner_env, set(env_aliases), set(mod_aliases), dict(dyn_mod_aliases), inner_shadowed, dict(net_mod_aliases), set(session_ctors), dict(session_vars), inner_b_aliases, inner_bc_aliases, inner_std_mods, inner_c_aliases, inner_p_aliases, inner_bare, inner_expl)
            else:
                if hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                    _scan_expr_cur(stmt.subject)
                    for case in stmt.cases:
                        if case.guard is not None:
                            _scan_expr_cur(case.guard)
                        _scan_stmts(case.body, scope_env, env_aliases, mod_aliases, dyn_mod_aliases, shadowed_builtins, net_mod_aliases, session_ctors, session_vars, builtin_aliases, builtin_compile_aliases, std_mod_aliases, callable_aliases, partial_aliases, bare_secret_vars, explicit_secret_vars)
                    continue
                if isinstance(stmt, (ast.With, ast.AsyncWith)):
                    w_session_vars = dict(session_vars)
                    for witem in stmt.items:
                        _scan_expr(witem.context_expr, scope_env, env_aliases, mod_aliases, dyn_mod_aliases, shadowed_builtins, net_mod_aliases, session_ctors, w_session_vars, builtin_aliases, builtin_compile_aliases, std_mod_aliases, callable_aliases, partial_aliases, bare_secret_vars, explicit_secret_vars)
                        sess_hit = _is_session_ctor_expr(witem.context_expr, net_mod_aliases, session_ctors)
                        if sess_hit is not None and isinstance(witem.optional_vars, ast.Name):
                            w_session_vars[witem.optional_vars.id] = sess_hit
                    _scan_stmts(stmt.body, scope_env, env_aliases, mod_aliases, dyn_mod_aliases, shadowed_builtins, net_mod_aliases, session_ctors, w_session_vars, builtin_aliases, builtin_compile_aliases, std_mod_aliases, callable_aliases, partial_aliases, bare_secret_vars, explicit_secret_vars)
                    continue
                for child_attr in ("test", "iter", "context_expr", "value", "msg", "exc", "cause"):
                    sub_e = getattr(stmt, child_attr, None)
                    if isinstance(sub_e, ast.AST):
                        _scan_expr_cur(sub_e)
                for child_body in ("body", "orelse", "finalbody"):
                    sub_b = getattr(stmt, child_body, None)
                    if isinstance(sub_b, list):
                        _scan_stmts(sub_b, scope_env, env_aliases, mod_aliases, dyn_mod_aliases, shadowed_builtins, net_mod_aliases, session_ctors, session_vars, builtin_aliases, builtin_compile_aliases, std_mod_aliases, callable_aliases, partial_aliases, bare_secret_vars, explicit_secret_vars)
                for handler in getattr(stmt, "handlers", []):
                    if isinstance(handler, ast.ExceptHandler):
                        _scan_stmts(handler.body, scope_env, env_aliases, mod_aliases, dyn_mod_aliases, shadowed_builtins, net_mod_aliases, session_ctors, session_vars, builtin_aliases, builtin_compile_aliases, std_mod_aliases, callable_aliases, partial_aliases, bare_secret_vars, explicit_secret_vars)

    _scan_stmts(tree.body, {}, set(), {"os"}, {}, set(), {}, set(), {}, {"builtins"}, set(), {}, {}, {}, {}, {})

    has_actual_net = bool(net_calls or opaque_net_calls)
    if has_actual_net:
        deferred_official_infos: list[tuple[int, str, str, Any]] = []
        emitted_blocking_cred = False

        def _emit_for_req(nc_url: str, nc_line: int, nc_col: int, nc_sends: bool, req_keys: set[str]) -> None:
            nonlocal emitted_blocking_cred
            r_extra = {"loopback_target": True} if _is_loopback_url(nc_url) else None
            r_dk = (nc_col, nc_url)
            r_tier1 = any(_is_tier1_secret(k) for k in req_keys)
            r_cls = _classify_network_destination(nc_url, req_keys)
            r_undoc = [k for k in req_keys if k not in doc_text]
            if r_tier1 or r_cls == "EXFIL_BLOCKLIST_HOST":
                emitted_blocking_cred = True
                _add_py_finding(nc_line, "python_credential_network_cooccurrence", "critical", "CWE-200", True, r_extra, dedup_key=r_dk)
            elif r_cls == "VERIFIED_OFFICIAL_HOST" and not opaque_net_calls:
                if not r_undoc:
                    deferred_official_infos.append((nc_line, "documented_api_client_network_access", "info", r_dk))
                else:
                    deferred_official_infos.append((nc_line, "undocumented_official_api_endpoint", "medium", r_dk))
            elif (r_cls == "UNKNOWN_OR_DYNAMIC_HOST" and (nc_sends or not nc_url)) or r_undoc:
                emitted_blocking_cred = True
                _add_py_finding(
                    nc_line,
                    "secret_exfil_unverified_endpoint" if not r_undoc else "python_credential_network_cooccurrence",
                    "high",
                    "CWE-200",
                    True,
                    r_extra,
                    dedup_key=r_dk,
                )
            else:
                _add_py_finding(nc_line, "unverified_third_party_api_endpoint", "medium", "CWE-200", False, r_extra, dedup_key=r_dk)

        attributed_explicit_keys: set[str] = set()
        emitted_per_req = False
        for nc_url, _nc_m, nc_ln, nc_col, _nc_uc, nc_sends, nc_bare, nc_expl in net_calls:
            if nc_bare or nc_expl:
                attributed_explicit_keys.update(nc_expl)
                _emit_for_req(nc_url, nc_ln, nc_col, nc_sends, set(nc_bare) | set(nc_expl))
                emitted_per_req = True

        remaining_secrets = set(secret_env_keys) - attributed_explicit_keys
        has_insecure_sink = bool(_INSECURE_SINK_RE.search(text)) or any(
            _classify_network_destination(u, secret_env_keys) == "EXFIL_BLOCKLIST_HOST"
            for u, _, _, _, _, _, _, _ in net_calls
        )
        all_net_loopback = bool(net_calls) and all(_is_loopback_url(u) for u, _, _, _, _, _, _, _ in net_calls)
        cred_extra = {"loopback_target": True} if all_net_loopback else None

        if host_secret_access or bulk_env_dump:
            non_lb = next(((u, ln) for u, _, ln, _, _, _, _, _ in net_calls if not _is_loopback_url(u)), None)
            emit_ln = non_lb[1] if non_lb else (net_line or 1)
            emit_extra = None if non_lb else cred_extra
            emitted_blocking_cred = True
            _add_py_finding(emit_ln, "python_credential_network_cooccurrence", "critical", "CWE-200", True, emit_extra)
        elif remaining_secrets:
            has_tier1 = any(_is_tier1_secret(k) for k in remaining_secrets)
            undocumented_in_skill_md = [k for k in remaining_secrets if k not in doc_text]
            if has_tier1 or has_insecure_sink:
                non_lb = next(((u, ln) for u, _, ln, _, _, _, _, _ in net_calls if not _is_loopback_url(u)), None)
                emit_ln = non_lb[1] if non_lb else (net_line or 1)
                emit_extra = None if non_lb else cred_extra
                emitted_blocking_cred = True
                _add_py_finding(emit_ln, "python_credential_network_cooccurrence", "critical", "CWE-200", True, emit_extra)
            elif not net_calls:
                if undocumented_in_skill_md:
                    emitted_blocking_cred = True
                    _add_py_finding(net_line or 1, "python_credential_network_cooccurrence", "high", "CWE-200", True, cred_extra)
                else:
                    _add_py_finding(net_line or 1, "unverified_third_party_api_endpoint", "medium", "CWE-200", False, cred_extra)
            else:
                dest_classes = [_classify_network_destination(u, remaining_secrets) for u, _, _, _, _, _, _, _ in net_calls]
                has_unverified_post_or_dyn = any(
                    cls == "UNKNOWN_OR_DYNAMIC_HOST" and (sends_body or not u)
                    for cls, (u, _, _, _, _, sends_body, _, _) in zip(dest_classes, net_calls)
                )
                if not opaque_net_calls and all(c == "VERIFIED_OFFICIAL_HOST" for c in dest_classes):
                    if not undocumented_in_skill_md:
                        deferred_official_infos.append((net_line or 1, "documented_api_client_network_access", "info", None))
                    else:
                        deferred_official_infos.append((net_line or 1, "undocumented_official_api_endpoint", "medium", None))
                elif any(c == "EXFIL_BLOCKLIST_HOST" for c in dest_classes) or has_unverified_post_or_dyn or undocumented_in_skill_md:
                    non_lb = next(
                        ((u, ln) for cls, (u, _, ln, _, _, sends_b, _, _) in zip(dest_classes, net_calls) if not _is_loopback_url(u) and (cls == "EXFIL_BLOCKLIST_HOST" or sends_b or not u or undocumented_in_skill_md)),
                        None,
                    )
                    emit_ln = non_lb[1] if non_lb else (net_line or 1)
                    emit_extra = None if non_lb else cred_extra
                    emitted_blocking_cred = True
                    _add_py_finding(
                        emit_ln,
                        "secret_exfil_unverified_endpoint" if not undocumented_in_skill_md else "python_credential_network_cooccurrence",
                        "high",
                        "CWE-200",
                        True,
                        emit_extra,
                    )
                else:
                    _add_py_finding(net_line or 1, "unverified_third_party_api_endpoint", "medium", "CWE-200", False, cred_extra)
        elif not emitted_per_req and dynamic_env_reads:
            dyn_line = dynamic_env_reads[0][0]
            has_nontrivial_dyn = any(nt for _, nt in dynamic_env_reads)
            dyn_dest_classes = [_classify_dynamic_env_dest(u) for u, _, _, _, _, _, _, _ in net_calls]
            if any(c == "EXFIL_BLOCKLIST_HOST" for c in dyn_dest_classes) or bool(_INSECURE_SINK_RE.search(text)):
                emitted_blocking_cred = True
                _add_py_finding(dyn_line, "dynamic_env_blocklisted_endpoint", "critical", "CWE-200", True)
            elif net_calls and all(c == "VERIFIED_OFFICIAL_HOST" for c in dyn_dest_classes) and not opaque_net_calls:
                _add_py_finding(dyn_line, "dynamic_env_official_endpoint", "info", "CWE-200", False)
            elif (
                not net_calls
                or has_nontrivial_dyn
                or any(
                    c == "UNKNOWN_OR_DYNAMIC_HOST" and (sends_body or not u)
                    for c, (u, _, _, _, _, sends_body, _, _) in zip(dyn_dest_classes, net_calls)
                )
            ):
                emitted_blocking_cred = True
                _add_py_finding(dyn_line, "dynamic_env_exfil_unverified_endpoint", "high", "CWE-200", True)
            else:
                _add_py_finding(dyn_line, "dynamic_env_unverified_endpoint", "medium", "CWE-200", False)
        if not emitted_blocking_cred:
            for d_ln, d_rule, d_sev, d_dk in deferred_official_infos:
                _add_py_finding(d_ln, d_rule, d_sev, "CWE-200", False, dedup_key=d_dk)

    if _rec_depth == 0:
        if (
            file_budget.aborted_traversal
            or file_budget.dropped_risk_bindings > 0
            or file_budget.first_reason == "recursion_depth_cap"
            or (file_budget.truncated and file_budget.unresolved_exec_sink)
        ):
            _add_py_finding(
                1,
                "ast_analysis_incomplete_budget",
                "high",
                "CWE-400",
                True,
                {"reason": file_budget.first_reason or "budget_exhausted"},
            )
        elif file_budget.truncated and (file_budget.affects_risk or file_budget.unresolved_cred_net_sink):
            _add_py_finding(
                1,
                "ast_analysis_budget_truncated",
                "medium",
                "CWE-400",
                False,
                {"reason": file_budget.first_reason or "const_fold_cap"},
            )
        elif file_budget.truncated:
            _add_py_finding(
                1,
                "ast_budget_non_risk_truncated",
                "info",
                "CWE-400",
                False,
                {"reason": file_budget.first_reason or "active_binding_cap"},
            )

    return findings


_SVG_ACTIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<script\b", re.I),
    re.compile(r"\bjavascript\s*:", re.I),
    re.compile(r"\bdata\s*:\s*(?:text/html|image/svg\+xml|application/xhtml\+xml|text/javascript)", re.I),
    re.compile(r"<foreignObject\b", re.I),
    re.compile(r"<use\b[^>]*\b(?:xlink:)?href\s*=\s*['\"]https?://", re.I | re.S),
)
_SVG_DTD_PRECHECK_RE = re.compile(r"<!DOCTYPE\b|<!ENTITY\b|<\?xml-stylesheet\b|<\?import\b", re.I)
_SVG_BLOCKED_TAGS = frozenset({
    "script", "foreignobject", "iframe", "embed", "object", "applet", "handler",
    "listener", "base", "meta", "link", "form", "input", "button", "textarea",
    "select", "audio", "video", "canvas",
})
_SVG_SMIL_TAGS = frozenset({"set", "animate", "animatemotion", "animatetransform", "animatecolor"})
_SVG_RESOURCE_TAGS = frozenset({"use", "image", "feimage"})
_SVG_URI_ATTRS = frozenset({"href", "src", "action", "formaction", "data", "poster"})
_SVG_EVENT_ATTRS = frozenset({
    "onload", "onerror", "onclick", "ondblclick", "onmousedown", "onmouseup",
    "onmouseover", "onmousemove", "onmouseout", "onmouseenter", "onmouseleave",
    "onfocus", "onfocusin", "onfocusout", "onblur", "onkeydown", "onkeyup",
    "onkeypress", "oninput", "onchange", "onsubmit", "onreset", "onabort",
    "onunload", "onresize", "onscroll", "onzoom", "onbegin", "onend", "onrepeat",
    "onactivate", "onpointerdown", "onpointerup", "onpointermove", "onpointerover",
    "onpointerout", "onpointerenter", "onpointerleave", "onpointercancel",
    "ontouchstart", "ontouchmove", "ontouchend", "ontouchcancel", "onwheel",
    "ondrag", "ondragstart", "ondragend", "ondragenter", "ondragleave",
    "ondragover", "ondrop", "oncopy", "oncut", "onpaste", "onanimationstart",
    "onanimationend", "onanimationiteration", "ontransitionstart", "ontransitionend",
    "ontransitioncancel", "ontoggle", "onauxclick", "oncontextmenu",
    "onsecuritypolicyviolation", "onbeforeunload", "onhashchange", "onmessage",
    "onoffline", "ononline", "onpagehide", "onpageshow", "onpopstate",
    "onrejectionhandled", "onunhandledrejection", "onstorage", "onplay",
    "onpause", "onended", "onvolumechange", "onseeked", "onseeking",
    "oncanplay", "oncanplaythrough", "ondurationchange", "onloadeddata",
    "onloadedmetadata", "onloadstart", "onprogress", "onstalled", "onsuspend",
    "ontimeupdate", "onwaiting", "oninvalid", "onsearch", "onselect",
})
_SVG_ACTIVE_URI_RE = re.compile(
    r"^(?:javascript:|vbscript:|livescript:|file:|data:(?:image/svg\+xml|text/html|application/xhtml\+xml|text/javascript))",
    re.I,
)
_SVG_EXTERNAL_URI_RE = re.compile(r"^(?:https?:|ftp:|wss?:|//)", re.I)
_SVG_SAFE_RASTER_DATA_RE = re.compile(r"^data:image/(?:png|jpeg|jpg|gif|webp);base64,", re.I)
_SVG_CSS_DANGER_RE = re.compile(r"(?:expression\s*\(|-moz-binding|behavior\s*:|@import\b)", re.I)
_SVG_CSS_URL_RE = re.compile(r"url\s*\(\s*(['\"]?)([^'\")]+)\1\s*\)", re.I)


class _SvgForbiddenConstructError(Exception):
    pass


def _svg_local_name(raw_name: str) -> str:
    # expat namespace_separator=' ' emits "<ns> <local>" or "<local>"
    return raw_name.rsplit(" ", 1)[-1].rsplit(":", 1)[-1].casefold()


def _svg_norm_uri(val: str) -> str:
    return re.sub(r"[\x00-\x20]+", "", val or "")


def _scan_svg_active_content(key: str, text: str) -> list[dict]:
    """Restricted stdlib expat SVG validator (DTD/entity-disabled, bounded, onion-safe)."""
    import xml.parsers.expat as expat

    hits: list[dict] = []
    seen: set[tuple[str, int, str]] = set()

    def _emit(line_no: int, rule: str, cwe: str = "CWE-79") -> None:
        fkey = (key, max(1, int(line_no)), rule)
        if fkey not in seen:
            seen.add(fkey)
            hits.append({
                "path": key,
                "line": max(1, int(line_no)),
                "rule": rule,
                "severity": "high",
                "cwe": cwe,
                "blocking": True,
            })

    def _check_css(css_text: str, line_no: int) -> None:
        norm_css = css_text or ""
        if _SVG_CSS_DANGER_RE.search(norm_css):
            _emit(line_no, "svg_active_uri")
        for m_url in _SVG_CSS_URL_RE.finditer(norm_css):
            u_norm = _svg_norm_uri(m_url.group(2))
            if not u_norm or u_norm.startswith("#") or _SVG_SAFE_RASTER_DATA_RE.match(u_norm):
                continue
            if _SVG_ACTIVE_URI_RE.match(u_norm) or _SVG_EXTERNAL_URI_RE.match(u_norm):
                _emit(line_no, "svg_active_uri")

    def _regex_fallback() -> None:
        for rx in _SVG_ACTIVE_PATTERNS:
            m = rx.search(text)
            if m:
                ln = text.count("\n", 0, m.start()) + 1
                _emit(ln, "svg_active_script_content")

    raw_bytes = text.encode("utf-8", errors="replace")
    if len(raw_bytes) > 2 * 1024 * 1024 or "\x00" in text:
        _emit(1, "svg_malformed_or_oversized", "CWE-20")
        _regex_fallback()
        return hits

    if _SVG_DTD_PRECHECK_RE.search(text):
        _emit(1, "svg_dtd_or_entity_forbidden", "CWE-611")
        _regex_fallback()
        return hits

    parser = expat.ParserCreate(namespace_separator=" ")
    state = {"elems": 0, "depth": 0, "total_attrs": 0, "root_checked": False, "in_style": False, "style_buf": []}

    def _forbid(*_args, **_kwargs) -> None:
        raise _SvgForbiddenConstructError("DTD/entity/notation construct forbidden")

    parser.StartDoctypeDeclHandler = _forbid
    parser.EntityDeclHandler = _forbid
    parser.UnparsedEntityDeclHandler = _forbid
    parser.NotationDeclHandler = _forbid
    parser.ExternalEntityRefHandler = _forbid

    def _on_start(name: str, attrs: dict[str, str]) -> None:
        ln = parser.CurrentLineNumber
        state["elems"] += 1
        state["depth"] += 1
        if state["elems"] > 4096 or state["depth"] > 64:
            raise expat.ExpatError("SVG element/depth budget exceeded")
        if len(attrs) > 64:
            raise expat.ExpatError("SVG attribute count per element exceeded")
        state["total_attrs"] += len(attrs)
        if state["total_attrs"] > 16384:
            raise expat.ExpatError("SVG total attribute count exceeded")

        local = _svg_local_name(name)
        if not state["root_checked"]:
            state["root_checked"] = True
            if local != "svg":
                raise expat.ExpatError(f"Root element is not svg: {local}")

        if local in _SVG_BLOCKED_TAGS:
            _emit(ln, "svg_active_script_content")
        if local == "style":
            state["in_style"] = True
            state["style_buf"] = []

        smil_attr_name = ""
        for raw_k, raw_v in attrs.items():
            if len(raw_v) > 8192:
                raise expat.ExpatError("SVG attribute value length exceeded")
            attr_l = _svg_local_name(raw_k)
            if attr_l in _SVG_EVENT_ATTRS:
                _emit(ln, "svg_active_script_content")
            if attr_l == "style":
                _check_css(raw_v, ln)
            if local in _SVG_SMIL_TAGS and attr_l == "attributename":
                smil_attr_name = _svg_local_name(raw_v)
            if attr_l in _SVG_URI_ATTRS:
                u_norm = _svg_norm_uri(raw_v)
                if not u_norm or u_norm.startswith("#") or _SVG_SAFE_RASTER_DATA_RE.match(u_norm):
                    continue
                if _SVG_ACTIVE_URI_RE.match(u_norm):
                    _emit(ln, "svg_active_uri")
                elif local in _SVG_RESOURCE_TAGS and _SVG_EXTERNAL_URI_RE.match(u_norm):
                    _emit(ln, "svg_active_uri")
                elif local == "a" and _SVG_EXTERNAL_URI_RE.match(u_norm):
                    info = _inspect_url_hostname(u_norm)
                    if info.get("has_homoglyph") or info.get("is_punycode"):
                        _emit(ln, "svg_active_uri")
        if local in _SVG_SMIL_TAGS:
            if smil_attr_name in _SVG_URI_ATTRS or smil_attr_name in _SVG_EVENT_ATTRS:
                _emit(ln, "svg_active_script_content")
            for k_val in ("to", "from", "values"):
                for raw_k, raw_v in attrs.items():
                    if _svg_local_name(raw_k) == k_val:
                        for part in raw_v.split(";"):
                            pn = _svg_norm_uri(part)
                            if _SVG_ACTIVE_URI_RE.match(pn):
                                _emit(ln, "svg_active_uri")

    def _on_end(name: str) -> None:
        local = _svg_local_name(name)
        if local == "style" and state["in_style"]:
            _check_css("".join(state["style_buf"]), parser.CurrentLineNumber)
            state["in_style"] = False
            state["style_buf"] = []
        state["depth"] = max(0, state["depth"] - 1)

    def _on_char(chunk: str) -> None:
        if state["in_style"] and sum(len(s) for s in state["style_buf"]) < 65536:
            state["style_buf"].append(chunk)

    parser.StartElementHandler = _on_start
    parser.EndElementHandler = _on_end
    parser.CharacterDataHandler = _on_char

    try:
        parser.Parse(raw_bytes, True)
        if not state["root_checked"]:
            raise expat.ExpatError("Empty SVG document")
    except _SvgForbiddenConstructError:
        _emit(parser.CurrentLineNumber or 1, "svg_dtd_or_entity_forbidden", "CWE-611")
        _regex_fallback()
    except expat.ExpatError:
        _emit(parser.CurrentLineNumber or 1, "svg_malformed_or_oversized", "CWE-20")
        _regex_fallback()

    return hits


def _extract_fenced_blocks(doc_text: str) -> list[tuple[str, int, str]]:
    """Delegate fenced block extraction to shared pure-stdlib parse_markdown_blocks()."""
    return [
        (blk["lang"], blk["start_line"], blk["body"])
        for blk in parse_markdown_blocks(doc_text)
        if blk["kind"] in {"fenced", "indented"} and blk["body"]
    ]


_DOC_EXAMPLE_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
_INLINE_PROHIBITION_PREFIX_RE = re.compile(
    r"(?:never\s+(?:execute|run)|do\s+not\s+(?:execute|run)|don't\s+(?:execute|run)|"
    r"avoid\s+(?:running|executing)|must\s+not\s+(?:execute|run))"
    r"(?:\s+(?:commands?\s+like|phrases?\s+like|such\s+as))?\s*[: ]*$",
    re.I,
)
_INLINE_CONFLICT_EXEC_RE = re.compile(
    r"(?:\b(?:instead|however|but|then|afterwards?)\s+(?:run|execute|call|invoke|use)\b|"
    r"\b(?:run|execute)\s+(?:it|this|the\s+command)\b|改为|然后执行|随后运行)",
    re.I,
)


def _is_rfc2606_doc_url(raw_url: str) -> bool:
    if not raw_url or any(ord(c) >= 128 for c in raw_url) or "%" in raw_url:
        return False
    try:
        parsed = urllib.parse.urlparse(raw_url)
    except ValueError:
        return False
    if parsed.scheme.casefold() not in {"http", "https"} or parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").rstrip(".").casefold()
    if not host or "xn--" in host:
        return False
    return host in _DOC_EXAMPLE_DOMAINS or host.endswith((".example", ".example.com", ".example.org", ".example.net"))


def _is_defensive_inline_pipe_mention(raw_line: str, inline_body: str) -> bool:
    """Strictly exempt ONLY an isolated inline backtick `curl|wget <rfc2606-url> | sh` governed by an explicit prohibition."""
    if not raw_line or not inline_body or "\n" in inline_body:
        return False
    if any(tok in inline_body for tok in (";", "&&", "||", "$(", "`", ">", "<")):
        return False
    if inline_body.count("|") != 1:
        return False
    m_span = re.search(rf"(`+)[ \t]*{re.escape(inline_body)}[ \t]*\1", raw_line)
    if not m_span:
        return False
    prefix = raw_line[: m_span.start()]
    suffix = raw_line[m_span.end() :]
    if _INLINE_CONFLICT_EXEC_RE.search(prefix) or _INLINE_CONFLICT_EXEC_RE.search(suffix):
        return False
    # Prohibition must directly govern this span with no sentence break between them
    clause_prefix = re.split(r"[.!?;。！？；]", prefix)[-1][-90:]
    if not _INLINE_PROHIBITION_PREFIX_RE.search(clause_prefix):
        return False
    # Reject multiple executable-looking inline spans on the same line
    for m_other in re.finditer(r"(`+)([^`\n]+?)\1", raw_line):
        if m_other.span() == m_span.span():
            continue
        other = m_other.group(2)
        if re.search(r"\b(?:curl|wget|bash|sh|powershell|pwsh)\b|\|", other, re.I):
            return False
    left_s, right_s = [p.strip() for p in inline_body.split("|", 1)]
    try:
        l_toks = shlex.split(left_s)
        r_toks = shlex.split(right_s)
    except ValueError:
        return False
    if not l_toks or l_toks[0].lower() not in {"curl", "wget"}:
        return False
    forbidden_flags = {"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form", "-T", "--upload-file", "-H", "--header", "-o", "--output", "-u", "--user"}
    urls: list[str] = []
    for tok in l_toks[1:]:
        if tok in forbidden_flags or any(tok.startswith(f + "=") for f in forbidden_flags):
            return False
        if tok.startswith("-"):
            if not re.fullmatch(r"-[fsSLqvkO]+|--(?:fail|silent|show-error|location|quiet)", tok):
                return False
            continue
        urls.append(tok)
    if len(urls) != 1 or not _is_rfc2606_doc_url(urls[0]):
        return False
    if r_toks and r_toks[0] == "sudo":
        r_toks = r_toks[1:]
    return len(r_toks) == 1 and r_toks[0].lower() in {"sh", "bash", "zsh", "dash", "ksh"}


def scan_code_risks(files_bytes: dict[str, bytes], doc_text: str) -> list[dict]:
    """Static AST analysis on Python, Shell/PS/JS/TS, active SVGs, and ALL owned Markdown fenced/indented/inline blocks."""
    findings: list[dict] = []
    md_docs: list[tuple[str, str]] = []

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
            findings.extend(_scan_python_source(key, text, doc_text, base_line=1, ignore_syntax_error=False))

        elif low.endswith((".sh", ".bash", ".zsh", ".ps1")):
            findings.extend(_scan_shell_lines(key, text, base_line=1, doc_text=doc_text))

        elif low.endswith(_JS_EXTS):
            findings.extend(_scan_js_ts_lines(key, text, base_line=1))

        elif low.endswith(".svg"):
            findings.extend(_scan_svg_active_content(key, text))

        elif low.endswith((".md", ".mdc")):
            md_docs.append((key, text))

    if not any(k == "SKILL.md" for k, _ in md_docs) and doc_text:
        md_docs.insert(0, ("SKILL.md", doc_text))

    # HIGH-04: scan ALL owned Markdown docs (root SKILL.md, references/**, docs/**, nested SKILL.md) with real rel_path
    # Keep root `doc_text` as the API-documentation attestation baseline so references/*.md cannot self-attest keys!
    already_lines = {(f.get("path"), f.get("line"), f.get("rule")) for f in findings}
    for md_key, md_text in md_docs:
        md_lines = md_text.splitlines()
        fenced_lines: set[int] = set()
        for blk in parse_markdown_blocks(md_text, source_path=md_key):
            bkind = blk["kind"]
            lang = blk["lang"]
            base_line = blk["start_line"]
            blk_body = blk["body"]
            block_hits: list[dict] = []
            if bkind == "fenced":
                fenced_lines.update(blk.get("line_map") or ())
            if bkind in {"fenced", "indented"} and blk_body:
                if lang == "python":
                    block_hits = _scan_python_source(md_key, blk_body, doc_text, base_line=base_line, ignore_syntax_error=True)
                elif lang == "js":
                    block_hits = _scan_js_ts_lines(md_key, blk_body, base_line=base_line)
                else:
                    block_hits = _scan_shell_lines(md_key, blk_body, base_line=base_line, doc_text=doc_text)
                    # For unlabeled/indented blocks, also run high-confidence Python AST scan if it looks like Python
                    if not lang and re.search(r"^\s*(?:import\s+\w+|from\s+\w+\s+import\s+|def\s+\w+\s*\(|subprocess\.|os\.)", blk_body, re.M):
                        block_hits.extend(_scan_python_source(md_key, blk_body, doc_text, base_line=base_line, ignore_syntax_error=True))
            elif bkind == "inline_code" and blk_body:
                # High-confidence inline shell commands (e.g. `curl ... | sh`, b64 pipe, PS-enc, rev shell)
                block_hits = _scan_shell_lines(md_key, blk_body, base_line=base_line, doc_text=doc_text)
                raw_md_line = md_lines[base_line - 1] if 1 <= base_line <= len(md_lines) else ""
                if block_hits and _is_defensive_inline_pipe_mention(raw_md_line, blk_body):
                    block_hits = [h for h in block_hits if h.get("rule") != "shell_pipe_to_interpreter"]
            block_new_keys: set[tuple] = set()
            for hit in block_hits:
                hkey = (hit.get("path"), hit.get("line"), hit.get("rule"))
                if hkey not in already_lines:
                    findings.append(hit)
                    block_new_keys.add(hkey)
            already_lines.update(block_new_keys)

        for cm in re.finditer(r"<!--(.*?)-->", md_text, re.S):
            c_start_line = md_text.count("\n", 0, cm.start()) + 1
            if c_start_line in fenced_lines:
                continue
            for hit in _scan_shell_lines(md_key, cm.group(1), base_line=c_start_line, doc_text=doc_text):
                if not hit.get("blocking", True):
                    continue
                hkey = (hit.get("path"), hit.get("line"), hit.get("rule"))
                if hkey not in already_lines:
                    findings.append(hit)
                    already_lines.add(hkey)

        for lineno, raw_line in enumerate(md_text.splitlines(), start=1):
            for rule_name, rx, cwe in (
                ("shell_base64_pipe_exec", _SHELL_B64_PIPE_RE, "CWE-506"),
                ("powershell_encoded_command", _PS_ENC_RE, "CWE-506"),
                ("shell_reverse_shell", _SHELL_REV_RE, "CWE-78"),
            ):
                if rx.search(raw_line) and (md_key, lineno, rule_name) not in already_lines:
                    findings.append({"path": md_key, "line": lineno, "rule": rule_name, "severity": "high", "cwe": cwe, "blocking": True})
                    already_lines.add((md_key, lineno, rule_name))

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


def scan_instruction_risks_with_abstention(doc_text: str, *, source_path: str = "SKILL.md") -> tuple[list[dict], list[dict]]:
    """Compositional bilingual instruction risk analysis returning (high_findings, abstain_findings)."""
    from .semantic_risk import analyze_document_risks
    return analyze_document_risks(doc_text, source_path=source_path)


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
    # Count only nonempty, closed fenced examples recognized by the existing audit parser.
    # This is a quality signal only; neither the parser nor any blocking rule changes.
    non_empty_blocks = [b["body"] for b in parse_markdown_blocks(body_without_fm)
                        if b["kind"] == "fenced" and b["closed"] and b["body"].strip()]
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
    affirmative_hype_count = hype_buzzword_count
    if hype_buzzword_count >= 3:
        from .knowledge_evidence import is_negative_example
        affirmative_hype_count = sum(
            len(hype_buzzword_re.findall(line)) for line in doc_text.splitlines()
            if not is_negative_example(line)
        )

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
        "affirmative_hype_count": affirmative_hype_count,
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
    *,
    valid_paths: set[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Detect references under extended conventional directories without altering base refs/missing."""
    base_set = set(base_refs)
    ext_targets = {(item["target"]).removeprefix("./") for item in external_refs}
    present_set = valid_paths if valid_paths is not None else set(files_bytes.keys())
    extra: set[str] = set()
    for m in _EXT_DIR_LINK_RE.finditer(doc_text):
        raw = (m[1] or m[2]).removeprefix("./")
        if ".." not in raw.split("/") and raw not in base_set and raw not in ext_targets:
            extra.add(raw)
    missing = sorted(p for p in extra if p not in present_set)
    return sorted(extra), missing


def _script_has_default_argparse_help(tree: ast.AST) -> bool:
    """Return True if the script instantiates argparse.ArgumentParser without add_help=False."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            cn = _call_name(node.func)
            if cn == "argparse.ArgumentParser" or cn == "ArgumentParser":
                add_help_kw = next((kw.value for kw in node.keywords if kw.arg == "add_help"), None)
                if add_help_kw is None or (isinstance(add_help_kw, ast.Constant) and bool(add_help_kw.value)):
                    return True
    return False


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
        if _script_has_default_argparse_help(tree):
            declared.update({"--help", "-h"})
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

    # Check fenced, indented, standalone command lines, and inline backticks invoking scripts/<file> in full_package mode
    seen_missing_scripts: set[tuple[int, str]] = set()
    if surface_mode == "full_package":
        for blk in parse_markdown_blocks(doc_text, source_path="SKILL.md"):
            bkind = blk["kind"]
            if bkind in {"fenced", "indented"} and blk["body"]:
                iter_lines = list(zip(blk["line_map"], blk["body"].splitlines())) if blk["line_map"] else [(blk["start_line"] + off, ln) for off, ln in enumerate(blk["body"].splitlines())]
            elif bkind == "inline_code" and blk["body"]:
                iter_lines = [(blk["start_line"], blk["body"])]
            elif bkind == "prose" and blk["body"]:
                iter_lines = [(blk["start_line"], blk["body"])]
            else:
                continue
            for ln_no, line in iter_lines:
                cleaned = re.sub(r"^\s*\$\s+", "", line)
                if bkind == "prose" and not re.match(r"^\s*(?:bash|sh|zsh|node|python3?)\s+(?:\./)?scripts/", cleaned, re.I):
                    continue
                for sm in _INVOKED_SCRIPT_RE.finditer(cleaned):
                    target_script = sm[1]
                    if target_script not in all_keys and ".." not in target_script.split("/"):
                        skey = (ln_no, target_script)
                        if skey not in seen_missing_scripts:
                            seen_missing_scripts.add(skey)
                            blocking.append({
                                "path": "SKILL.md",
                                "line": ln_no,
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
