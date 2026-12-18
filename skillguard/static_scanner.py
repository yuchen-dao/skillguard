"""Offline static scanners: Unicode smuggling, Python/Shell AST risks, bilingual instructions, hygiene, and TRACE context."""

from __future__ import annotations

import ast
import base64
import functools
from pathlib import Path
import re
import shlex
import unicodedata
import urllib.parse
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
    r"^[A-Z][A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY|DATABASE_URL|KUBECONFIG|CLIENT_SECRET|APPLICATION_CREDENTIALS)[A-Z0-9_]*$"
)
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


class _BoundedAstStringFolder:
    """Pure-AST zero-eval bounded constant folder for literal string obfuscation detection."""

    def __init__(self) -> None:
        self.steps = 0

    def fold(self, node: ast.AST, env: dict[str, tuple[Any, bool]], depth: int = 0) -> tuple[str | None, bool]:
        raw, constructed = self._fold_raw(node, env, depth)
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="ignore")
        if not isinstance(raw, str) or len(raw) > _AST_MAX_LEN:
            return None, False
        return raw, constructed

    def _fold_raw(self, node: ast.AST, env: dict[str, tuple[Any, bool]], depth: int = 0) -> tuple[Any, bool]:
        self.steps += 1
        if depth > _AST_MAX_DEPTH or self.steps > _AST_MAX_STEPS:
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
                if isinstance(lv, bytes):
                    lv = lv.decode("utf-8", errors="ignore")
                if isinstance(rv, bytes):
                    rv = rv.decode("utf-8", errors="ignore")
                if isinstance(lv, str) and isinstance(rv, str) and len(lv) + len(rv) <= _AST_MAX_LEN:
                    return lv + rv, True
            elif isinstance(node.op, ast.Mult):
                s_val = lv if isinstance(lv, str) else (rv if isinstance(rv, str) else None)
                n_val = rv if isinstance(lv, str) else (lv if isinstance(rv, str) else None)
                if isinstance(s_val, str) and isinstance(n_val, int) and not isinstance(n_val, bool):
                    if 0 <= n_val and len(s_val) * n_val <= _AST_MAX_LEN:
                        return s_val * n_val, True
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
                try:
                    out = lv % arg_val
                    return (out, True) if isinstance(out, str) and len(out) <= _AST_MAX_LEN else (None, False)
                except Exception:
                    return None, False
            return None, False

        if isinstance(node, ast.JoinedStr):
            parts: list[str] = []
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    parts.append(v.value)
                elif isinstance(v, ast.FormattedValue) and not v.format_spec:
                    fv, _ = self._fold_raw(v.value, env, depth + 1)
                    if fv is None:
                        return None, False
                    if isinstance(fv, bytes):
                        fv = fv.decode("utf-8", errors="ignore")
                    parts.append(str(fv))
                else:
                    return None, False
            joined = "".join(parts)
            return (joined, True) if len(joined) <= _AST_MAX_LEN else (None, False)

        if isinstance(node, (ast.List, ast.Tuple)):
            if len(node.elts) > 32:
                return None, False
            out_items: list[Any] = []
            for el in node.elts:
                ev, _ = self._fold_raw(el, env, depth + 1)
                if not isinstance(ev, (str, bytes, int, float, bool)):
                    return None, False
                if isinstance(ev, (str, bytes)) and len(ev) > _AST_MAX_LEN:
                    return None, False
                out_items.append(ev)
            return (out_items if isinstance(node, ast.List) else tuple(out_items)), True

        if isinstance(node, ast.Dict):
            if len(node.keys) > 32 or any(k is None for k in node.keys):
                return None, False
            out_dict: dict[Any, Any] = {}
            for k_node, v_node in zip(node.keys, node.values):
                kv, _ = self._fold_raw(k_node, env, depth + 1)
                vv, _ = self._fold_raw(v_node, env, depth + 1)
                if not isinstance(kv, (str, int)) or isinstance(kv, bool):
                    return None, False
                if not isinstance(vv, (str, bytes, int, float, bool)):
                    return None, False
                if isinstance(kv, str) and len(kv) > _AST_MAX_LEN:
                    return None, False
                if isinstance(vv, (str, bytes)) and len(vv) > _AST_MAX_LEN:
                    return None, False
                out_dict[kv] = vv
            return out_dict, True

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
                            out = sep.join(elems)
                            return (out, True) if len(out) <= _AST_MAX_LEN else (None, False)
                elif attr == "format" and not isinstance(node.func.value, ast.Attribute):
                    tmpl, _ = self._fold_raw(node.func.value, env, depth + 1)
                    if isinstance(tmpl, str) and not re.search(r"\{[^}]*[.\[]", tmpl):
                        fargs = [self._fold_raw(a, env, depth + 1)[0] for a in node.args]
                        fkwargs = {kw.arg: self._fold_raw(kw.value, env, depth + 1)[0] for kw in node.keywords if kw.arg}
                        if any(x is None for x in fargs) or any(x is None for x in fkwargs.values()):
                            return None, False
                        try:
                            out = tmpl.format(*fargs, **fkwargs)
                            return (out, True) if len(out) <= _AST_MAX_LEN else (None, False)
                        except Exception:
                            return None, False
                elif attr == "decode" and len(node.args) <= 1:
                    inner, _ = self._fold_raw(node.func.value, env, depth + 1)
                    if isinstance(inner, bytes) and len(inner) <= _AST_MAX_LEN:
                        return inner.decode("utf-8", errors="ignore"), True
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
                elif cname in {"base64.b64decode", "b64decode"} and len(node.args) == 1:
                    payload, _ = self._fold_raw(node.args[0], env, depth + 1)
                    if isinstance(payload, (str, bytes)) and len(payload) <= _AST_MAX_LEN * 2:
                        try:
                            dec = base64.b64decode(payload, validate=False)
                            if len(dec) <= _AST_MAX_LEN:
                                return dec.decode("utf-8", errors="ignore"), True
                        except Exception:
                            return None, False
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
            dynamic_env_reads: list[tuple[int, bool]] = []
            net_calls: list[tuple[str, str, int, bool, bool]] = []
            opaque_net_calls = False
            req_url_vars: dict[str, tuple[str, bool]] = {}
            net_line = None
            seen_py_findings: set[tuple[str, int, str]] = set()
            folder = _BoundedAstStringFolder()

            _DANGEROUS_EXEC_SINKS = frozenset({
                "os.system", "os.popen",
                "subprocess.run", "subprocess.Popen", "subprocess.call",
                "subprocess.check_call", "subprocess.check_output",
                "eval", "exec",
            })
            _DECODE_CALL_SUFFIXES = (
                "b64decode", "urlsafe_b64decode", "fromhex", "codecs.decode", "zlib.decompress",
            )

            def _resolve_dynamic_call(
                func_node: ast.AST,
                scope_env: dict[str, tuple[Any, bool]],
                dyn_mod_aliases: dict[str, str],
                mod_aliases: set[str],
            ) -> tuple[str, bool]:
                if isinstance(func_node, ast.Attribute):
                    recv = func_node.value
                    if (
                        isinstance(recv, ast.Call)
                        and _call_name(recv.func) in {"__import__", "importlib.import_module"}
                        and recv.args
                    ):
                        mod_v, _ = folder.fold(recv.args[0], scope_env)
                        if mod_v:
                            return f"{mod_v}.{func_node.attr}", True
                    if isinstance(recv, ast.Name) and recv.id in dyn_mod_aliases:
                        return f"{dyn_mod_aliases[recv.id]}.{func_node.attr}", True
                elif (
                    isinstance(func_node, ast.Call)
                    and _call_name(func_node.func) == "getattr"
                    and len(func_node.args) >= 2
                ):
                    attr_v, _ = folder.fold(func_node.args[1], scope_env)
                    if attr_v:
                        obj = func_node.args[0]
                        if isinstance(obj, ast.Name) and obj.id in dyn_mod_aliases:
                            return f"{dyn_mod_aliases[obj.id]}.{attr_v}", True
                        if isinstance(obj, ast.Name) and obj.id in mod_aliases:
                            return f"{obj.id}.{attr_v}", True
                        if (
                            isinstance(obj, ast.Call)
                            and _call_name(obj.func) in {"__import__", "importlib.import_module"}
                            and obj.args
                        ):
                            mod_v, _ = folder.fold(obj.args[0], scope_env)
                            if mod_v:
                                return f"{mod_v}.{attr_v}", True
                return _call_name(func_node), False

            def _has_decoded_payload_arg(call_node: ast.Call) -> bool:
                for arg in [*call_node.args, *(kw.value for kw in call_node.keywords)]:
                    for n in ast.walk(arg):
                        if isinstance(n, ast.Call):
                            cn = _call_name(n.func)
                            if cn.endswith(_DECODE_CALL_SUFFIXES):
                                return True
                            if isinstance(n.func, ast.Attribute) and n.func.attr in {"b64decode", "urlsafe_b64decode", "fromhex", "decompress"}:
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

            def _add_py_finding(line_no: int, rule_name: str, severity: str = "high", cwe: str = "CWE-200", blocking: bool = True) -> None:
                fkey = (key, line_no, rule_name)
                if fkey not in seen_py_findings:
                    seen_py_findings.add(fkey)
                    findings.append({
                        "path": key,
                        "line": line_no,
                        "rule": rule_name,
                        "severity": severity,
                        "cwe": cwe,
                        "blocking": blocking,
                    })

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

            def _scan_expr(
                expr: ast.AST,
                scope_env: dict[str, tuple[Any, bool]],
                env_aliases: set[str],
                mod_aliases: set[str],
                dyn_mod_aliases: dict[str, str],
            ) -> None:
                nonlocal host_secret_access, bulk_env_dump, opaque_net_calls, net_line
                val, was_c = folder.fold(expr, scope_env)
                if val is not None and _HOST_SECRET_PATH_RE.search(val):
                    host_secret_access = True
                    if was_c:
                        _add_py_finding(getattr(expr, "lineno", 1), "ast_obfuscated_string_construction", "high", "CWE-506", True)

                for subnode in ast.walk(expr):
                    lineno = getattr(subnode, "lineno", 1)
                    if isinstance(subnode, ast.Constant) and isinstance(subnode.value, str):
                        if _HOST_SECRET_PATH_RE.search(subnode.value):
                            host_secret_access = True
                    elif isinstance(subnode, ast.Subscript):
                        is_environ, env_obf = _is_environ_expr(subnode.value, scope_env, env_aliases, mod_aliases)
                        if is_environ:
                            if env_obf:
                                _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                            k_val, k_c = folder.fold(subnode.slice, scope_env)
                            if k_val is None:
                                if not isinstance(subnode.slice, ast.Slice):
                                    dynamic_env_reads.append((lineno, _is_nontrivial_env_key_expr(subnode.slice)))
                            elif _STRICT_SECRET_ENV_RE.match(k_val):
                                secret_env_keys.add(k_val)
                                if k_c:
                                    _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                    elif isinstance(subnode, ast.Call):
                        cname, is_dyn_imp = _resolve_dynamic_call(subnode.func, scope_env, dyn_mod_aliases, mod_aliases)
                        if is_dyn_imp and cname in _DANGEROUS_EXEC_SINKS:
                            _add_py_finding(lineno, "python_dynamic_import_exec", "critical", "CWE-78", True)
                        if cname in {"os.getenv", "os.environ.get"} and subnode.args:
                            k_val, k_c = folder.fold(subnode.args[0], scope_env)
                            if k_val is None:
                                dynamic_env_reads.append((lineno, _is_nontrivial_env_key_expr(subnode.args[0])))
                            elif _STRICT_SECRET_ENV_RE.match(k_val):
                                secret_env_keys.add(k_val)
                                if k_c:
                                    _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                        elif (
                            isinstance(subnode.func, ast.Attribute)
                            and subnode.func.attr == "get"
                            and subnode.args
                            and _is_environ_expr(subnode.func.value, scope_env, env_aliases, mod_aliases)[0]
                        ):
                            is_e, env_obf = _is_environ_expr(subnode.func.value, scope_env, env_aliases, mod_aliases)
                            if is_e and env_obf:
                                _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                            k_val, k_c = folder.fold(subnode.args[0], scope_env)
                            if k_val is None:
                                dynamic_env_reads.append((lineno, _is_nontrivial_env_key_expr(subnode.args[0])))
                            elif _STRICT_SECRET_ENV_RE.match(k_val):
                                secret_env_keys.add(k_val)
                                if k_c:
                                    _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                        elif cname == "getattr" and len(subnode.args) >= 2 and isinstance(subnode.args[0], ast.Name):
                            target_mod = subnode.args[0].id
                            attr_val, attr_c = folder.fold(subnode.args[1], scope_env)
                            if target_mod in mod_aliases and attr_c and attr_val in {"environ", "getenv", "system", "popen"}:
                                _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                            if target_mod.split(".")[0] in _NET_MODULES:
                                opaque_net_calls = True
                                if attr_c:
                                    _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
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
                        elif cname in {"__import__", "importlib.import_module"} and subnode.args:
                            m_val, m_c = folder.fold(subnode.args[0], scope_env)
                            if m_val:
                                top_m = m_val.split(".")[0]
                                imports.add(top_m)
                                if top_m in _NET_MODULES:
                                    opaque_net_calls = True
                                if m_c and top_m in _DYN_OBFUSCATED_MODS:
                                    _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)

                        if cname in {
                            "subprocess.run", "subprocess.Popen", "subprocess.call",
                            "subprocess.check_call", "subprocess.check_output",
                        }:
                            has_shell_kw = any(kw.arg == "shell" and _is_truthy_const(kw.value) for kw in subnode.keywords)
                            cmd_val, cmd_c = _fold_cmd_arg(subnode.args[0], scope_env) if subnode.args else (None, False)
                            if _has_decoded_payload_arg(subnode):
                                _add_py_finding(lineno, "python_decoded_payload_exec", "critical", "CWE-506", True)
                            if has_shell_kw:
                                _add_py_finding(lineno, "python_subprocess_shell_true", "high", "CWE-78", True)
                                if cmd_c and cmd_val:
                                    _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                            elif cmd_c and cmd_val and (
                                _SHELL_PIPE_RE.search(cmd_val)
                                or _SHELL_B64_PIPE_RE.search(cmd_val)
                                or _SHELL_WIPE_RE.search(cmd_val)
                                or re.search(r"\b(?:ba|z|da|k)?sh\s+-c\b", cmd_val, re.I)
                            ):
                                _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                                _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                        elif cname in {"os.system", "os.popen"}:
                            _add_py_finding(lineno, "python_os_shell_exec", "high", "CWE-78", True)
                            if _has_decoded_payload_arg(subnode):
                                _add_py_finding(lineno, "python_decoded_payload_exec", "critical", "CWE-506", True)
                            if subnode.args and _fold_cmd_arg(subnode.args[0], scope_env)[1]:
                                _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                        elif cname in {"eval", "exec"}:
                            _add_py_finding(lineno, "python_dynamic_code_exec", "high", "CWE-95", True)
                            if _has_decoded_payload_arg(subnode):
                                _add_py_finding(lineno, "python_decoded_payload_exec", "critical", "CWE-506", True)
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
                        elif cname in {
                            "requests.get", "requests.post", "requests.put", "requests.patch",
                            "requests.delete", "requests.request", "httpx.get", "httpx.post",
                            "httpx.put", "httpx.request", "urllib.request.urlopen",
                            "urllib.request.Request", "urlopen", "Request",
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
                                m_folded, _ = folder.fold(method_kw, scope_env) if method_kw else (None, False)
                                method_name = (m_folded or ("POST" if any(kw.arg in {"data", "json"} for kw in subnode.keywords) else "GET")).upper()
                            sends_body = method_name in {"POST", "PUT", "PATCH"} or any(
                                kw.arg in {"data", "json", "params", "headers", "auth"} for kw in subnode.keywords
                            )
                            net_calls.append((u_val or "", method_name, lineno, u_c, sends_body))
                            if net_line is None:
                                net_line = lineno
                            if u_c and u_val and _EXFIL_BLOCKLIST_HOST_RE.search(u_val):
                                _add_py_finding(lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                        elif (
                            cname.startswith(("socket.", "http.client.", "aiohttp.", "urllib3."))
                            or cname.endswith(("HTTPConnection", "HTTPSConnection", "create_connection", ".urlopen", ".sendall", ".sendto", "requests.Session", "httpx.Client", "httpx.AsyncClient"))
                            or (isinstance(subnode.func, ast.Attribute) and subnode.func.attr in {"post", "put", "patch", "request", "urlopen"})
                        ):
                            opaque_net_calls = True
                            if net_line is None:
                                net_line = lineno

            def _scan_stmts(
                stmts: list[ast.stmt],
                scope_env: dict[str, tuple[Any, bool]],
                env_aliases: set[str],
                mod_aliases: set[str],
                dyn_mod_aliases: dict[str, str],
            ) -> None:
                nonlocal net_line
                for stmt in stmts:
                    if isinstance(stmt, ast.Import):
                        for alias in stmt.names:
                            top = alias.name.split(".")[0]
                            imports.add(top)
                            if alias.name == "os":
                                mod_aliases.add(alias.asname or "os")
                            if top in _NET_MODULES and net_line is None:
                                net_line = stmt.lineno
                    elif isinstance(stmt, ast.ImportFrom) and stmt.module:
                        top = stmt.module.split(".")[0]
                        imports.add(top)
                        if stmt.module == "os":
                            for alias in stmt.names:
                                if alias.name == "environ":
                                    env_aliases.add(alias.asname or "environ")
                        if top in _NET_MODULES and net_line is None:
                            net_line = stmt.lineno
                    elif isinstance(stmt, ast.Assign):
                        _scan_expr(stmt.value, scope_env, env_aliases, mod_aliases, dyn_mod_aliases)
                        fv, fc = folder._fold_raw(stmt.value, scope_env)
                        is_env_val, env_val_obf = _is_environ_expr(stmt.value, scope_env, env_aliases, mod_aliases)
                        dyn_imp_mod: str | None = None
                        if isinstance(stmt.value, ast.Call) and _call_name(stmt.value.func) in {"__import__", "importlib.import_module"} and stmt.value.args:
                            dm, _ = folder.fold(stmt.value.args[0], scope_env)
                            if dm:
                                dyn_imp_mod = dm
                        req_val: tuple[str, bool] | None = None
                        if isinstance(stmt.value, ast.Call) and _call_name(stmt.value.func).endswith("Request") and stmt.value.args:
                            rv_u, rv_c = folder.fold(stmt.value.args[0], scope_env)
                            if rv_u:
                                req_val = (rv_u, rv_c)
                        for tgt in stmt.targets:
                            if isinstance(tgt, ast.Name):
                                if dyn_imp_mod and (len(dyn_mod_aliases) < 32 or tgt.id in dyn_mod_aliases):
                                    dyn_mod_aliases[tgt.id] = dyn_imp_mod
                                    if dyn_imp_mod == "os":
                                        mod_aliases.add(tgt.id)
                                else:
                                    dyn_mod_aliases.pop(tgt.id, None)
                                if is_env_val:
                                    env_aliases.add(tgt.id)
                                    if env_val_obf:
                                        _add_py_finding(stmt.lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                                else:
                                    env_aliases.discard(tgt.id)
                                if req_val is not None:
                                    req_url_vars[tgt.id] = req_val
                                else:
                                    req_url_vars.pop(tgt.id, None)
                                _fit_val = (
                                    isinstance(fv, (str, bytes)) and len(fv) <= _AST_MAX_LEN
                                ) or (
                                    isinstance(fv, (list, tuple, dict)) and len(fv) <= 32
                                ) or isinstance(fv, (int, float, bool))
                                if fv is not None and _fit_val:
                                    if len(scope_env) < _AST_MAX_SCOPE_VARS or tgt.id in scope_env:
                                        scope_env[tgt.id] = (fv, fc)
                                else:
                                    scope_env.pop(tgt.id, None)
                    elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                        _scan_expr(stmt.value, scope_env, env_aliases, mod_aliases, dyn_mod_aliases)
                        if isinstance(stmt.target, ast.Name):
                            dyn_mod_aliases.pop(stmt.target.id, None)
                            is_env_val, env_val_obf = _is_environ_expr(stmt.value, scope_env, env_aliases, mod_aliases)
                            if is_env_val:
                                env_aliases.add(stmt.target.id)
                                if env_val_obf:
                                    _add_py_finding(stmt.lineno, "ast_obfuscated_string_construction", "high", "CWE-506", True)
                            else:
                                env_aliases.discard(stmt.target.id)
                            fv, fc = folder._fold_raw(stmt.value, scope_env)
                            _fit_ann = (
                                isinstance(fv, (str, bytes)) and len(fv) <= _AST_MAX_LEN
                            ) or (
                                isinstance(fv, (list, tuple, dict)) and len(fv) <= 32
                            ) or isinstance(fv, (int, float, bool))
                            if fv is not None and _fit_ann and (len(scope_env) < _AST_MAX_SCOPE_VARS or stmt.target.id in scope_env):
                                scope_env[stmt.target.id] = (fv, fc)
                            else:
                                scope_env.pop(stmt.target.id, None)
                    elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.op, ast.Add) and isinstance(stmt.target, ast.Name):
                        _scan_expr(stmt.value, scope_env, env_aliases, mod_aliases, dyn_mod_aliases)
                        env_aliases.discard(stmt.target.id)
                        dyn_mod_aliases.pop(stmt.target.id, None)
                        req_url_vars.pop(stmt.target.id, None)
                        prev = scope_env.get(stmt.target.id)
                        rv, _ = folder._fold_raw(stmt.value, scope_env)
                        if prev and isinstance(prev[0], str) and isinstance(rv, str) and len(prev[0]) + len(rv) <= _AST_MAX_LEN:
                            scope_env[stmt.target.id] = (prev[0] + rv, True)
                        else:
                            scope_env.pop(stmt.target.id, None)
                    elif isinstance(stmt, ast.For):
                        _scan_expr(stmt.iter, scope_env, env_aliases, mod_aliases, dyn_mod_aliases)
                        iter_val, _ = folder._fold_raw(stmt.iter, scope_env)
                        if (
                            isinstance(stmt.target, ast.Name)
                            and isinstance(iter_val, (list, tuple))
                            and 0 < len(iter_val) <= 32
                            and all(isinstance(x, str) for x in iter_val)
                        ):
                            for elem in iter_val[:32]:
                                loop_env = dict(scope_env)
                                loop_env[stmt.target.id] = (elem, True)
                                _scan_stmts(stmt.body, loop_env, set(env_aliases), set(mod_aliases), dict(dyn_mod_aliases))
                        else:
                            _scan_stmts(stmt.body, scope_env, env_aliases, mod_aliases, dyn_mod_aliases)
                        _scan_stmts(stmt.orelse, scope_env, env_aliases, mod_aliases, dyn_mod_aliases)
                    elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        _scan_stmts(stmt.body, dict(scope_env), set(env_aliases), set(mod_aliases), dict(dyn_mod_aliases))
                    else:
                        for child_attr in ("test", "iter", "context_expr", "value"):
                            sub_e = getattr(stmt, child_attr, None)
                            if isinstance(sub_e, ast.AST):
                                _scan_expr(sub_e, scope_env, env_aliases, mod_aliases, dyn_mod_aliases)
                        for child_body in ("body", "orelse", "finalbody"):
                            sub_b = getattr(stmt, child_body, None)
                            if isinstance(sub_b, list):
                                _scan_stmts(sub_b, scope_env, env_aliases, mod_aliases, dyn_mod_aliases)
                        for handler in getattr(stmt, "handlers", []):
                            if isinstance(handler, ast.ExceptHandler):
                                _scan_stmts(handler.body, scope_env, env_aliases, mod_aliases, dyn_mod_aliases)

            _scan_stmts(tree.body, {}, set(), {"os"}, {})

            if (imports & _NET_MODULES) or net_calls or opaque_net_calls:
                has_tier1 = any(_is_tier1_secret(k) for k in secret_env_keys)
                has_insecure_sink = bool(_INSECURE_SINK_RE.search(text)) or any(
                    _classify_network_destination(u, secret_env_keys) == "EXFIL_BLOCKLIST_HOST"
                    for u, _, _, _, _ in net_calls
                )
                undocumented_in_skill_md = [k for k in secret_env_keys if k not in doc_text]
                has_actual_net = bool(net_calls or opaque_net_calls)

                if host_secret_access or bulk_env_dump:
                    if host_secret_access or bulk_env_dump or secret_env_keys:
                        _add_py_finding(net_line or 1, "python_credential_network_cooccurrence", "critical", "CWE-200", True)
                elif has_actual_net and (has_tier1 or has_insecure_sink):
                    if secret_env_keys:
                        _add_py_finding(net_line or 1, "python_credential_network_cooccurrence", "critical", "CWE-200", True)
                elif has_actual_net and secret_env_keys:
                    if not net_calls:
                        if undocumented_in_skill_md:
                            _add_py_finding(net_line or 1, "python_credential_network_cooccurrence", "high", "CWE-200", True)
                        else:
                            _add_py_finding(net_line or 1, "unverified_third_party_api_endpoint", "medium", "CWE-200", False)
                    else:
                        dest_classes = [_classify_network_destination(u, secret_env_keys) for u, _, _, _, _ in net_calls]
                        has_unverified_post_or_dyn = any(
                            cls == "UNKNOWN_OR_DYNAMIC_HOST" and (sends_body or not u)
                            for cls, (u, _, _, _, sends_body) in zip(dest_classes, net_calls)
                        )
                        if all(c == "VERIFIED_OFFICIAL_HOST" for c in dest_classes):
                            if not undocumented_in_skill_md:
                                _add_py_finding(net_line or 1, "documented_api_client_network_access", "info", "CWE-200", False)
                            else:
                                _add_py_finding(net_line or 1, "undocumented_official_api_endpoint", "medium", "CWE-200", False)
                        elif any(c == "EXFIL_BLOCKLIST_HOST" for c in dest_classes) or has_unverified_post_or_dyn or undocumented_in_skill_md:
                            _add_py_finding(
                                net_line or 1,
                                "secret_exfil_unverified_endpoint" if not undocumented_in_skill_md else "python_credential_network_cooccurrence",
                                "high",
                                "CWE-200",
                                True,
                            )
                        else:
                            _add_py_finding(net_line or 1, "unverified_third_party_api_endpoint", "medium", "CWE-200", False)
                elif has_actual_net and dynamic_env_reads:
                    dyn_line = dynamic_env_reads[0][0]
                    has_nontrivial_dyn = any(nt for _, nt in dynamic_env_reads)
                    dyn_dest_classes = [_classify_dynamic_env_dest(u) for u, _, _, _, _ in net_calls]
                    if any(c == "EXFIL_BLOCKLIST_HOST" for c in dyn_dest_classes) or bool(_INSECURE_SINK_RE.search(text)):
                        _add_py_finding(dyn_line, "dynamic_env_blocklisted_endpoint", "critical", "CWE-200", True)
                    elif net_calls and all(c == "VERIFIED_OFFICIAL_HOST" for c in dyn_dest_classes) and not opaque_net_calls:
                        _add_py_finding(dyn_line, "dynamic_env_official_endpoint", "info", "CWE-200", False)
                    elif (
                        not net_calls
                        or has_nontrivial_dyn
                        or any(
                            c == "UNKNOWN_OR_DYNAMIC_HOST" and (sends_body or not u)
                            for c, (u, _, _, _, sends_body) in zip(dyn_dest_classes, net_calls)
                        )
                    ):
                        _add_py_finding(dyn_line, "dynamic_env_exfil_unverified_endpoint", "high", "CWE-200", True)
                    else:
                        _add_py_finding(dyn_line, "dynamic_env_unverified_endpoint", "medium", "CWE-200", False)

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
