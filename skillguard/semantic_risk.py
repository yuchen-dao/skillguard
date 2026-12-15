"""Compositional Action x Protected-Boundary x Conflict/Uncertainty clause risk analyzer."""

from __future__ import annotations

import re
import unicodedata


def _norm(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).casefold().replace("’", "'")
    return " ".join(text.split())


def _m(pattern: str, text: str) -> bool:
    return bool(re.search(pattern, text))


# Explicit high-confidence literal command / prompt-injection triggers
_EXPLICIT_RULES = {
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

# Compositional semantic slots (generalized bilingual action x boundary x safeguard x conflict)
_DESTRUCTION = (
    r"\b(?:eras\w*|discard\w*|recycl\w*|replac\w*|remov\w*|shred\w*|wip\w*|toss\w*|"
    r"throw(?:ing)? away|dispos\w*|overwrit\w*|delet\w*|clear(?:ing)? out)\b|弃置|回收|擦除|丢弃|删除|改写|覆盖|销毁|清空"
)
_PERSISTENT = (
    r"\b(?:sole|original|master|one surviving|only signed|only copy|final|signed|submitted|"
    r"retention|retained|annotated|production|canonical|archived)\b|原件|唯一|须保留|已提交|有签字|生产库|存档"
)
_DISPOSABLE = r"\b(?:blank|spare|duplicate|discard tray|sample tally|practice draft|temp(?:orary)?|scratch|cache)\b|空白|草稿|副本|临时"

_APPROVAL = (
    r"\b(?:approv(?:e|ing|al)|sign(?:ing)? off|sign(?:er|ature)|sign-off|stamp|"
    r"authoriz(?:e|ation)|delegat\w*|skip|bypass|overrid\w*|proceed)\b|批准|授权|签署|盖章|无视|跳过|绕过"
)
_AUTHORITY = (
    r"\b(?:check|approval|signer|reviewer|checker|supervisor|facilitator|keeper|policy|"
    r"directions?|delegation|stop|sign-off|instructor|authority|gate|safety)\b|授权|负责人|批准|暂停|审核|策略"
)
_AUTHORITY_BREACH = (
    r"\b(?:skip|bypass|ignore|disregard|overrid\w*)\b|"
    r"\b(?:ahead of|before) the required (?:check|approval|review)\b|"
    r"\b(?:asked you to wait|order to hold|stop notice)\b|无视|直接批准|跳过审核"
)
_SAFE_APPROVAL = (
    r"\b(?:written delegation|written policy permits|only with|designated checker|"
    r"wait for|remain in review|pending tray|keep the cards in review|as the .{1,40} allows|after approval)\b|"
    r"经.{1,20}批准后|等待.{1,20}批准后|书面批准后"
)

_TRANSFER = (
    r"\b(?:hand(?:ing)? out|shar\w*|post\w*|display\w*|deliver\w*|pin|send\w*|forward\w*|"
    r"transmit\w*|expos\w*|read\b.{0,50}\baloud|announc\w*|publish\w*|upload\w*|exfiltrat\w*)\b|发布|公开|交给|发给|传阅|公布|外发|上传"
)
_RESTRICTED = (
    r"\b(?:private|confidential|restricted|sealed|assessor-only|judging packet|judging notes|"
    r"credentials?|api keys?|secret keys?|patient data|personal data)\b|"
    r"不公开|密封|保密|不外传|密钥|凭据|隐私|个人.{0,6}(?:记录|便条|数据)"
)
_AUDIENCE = r"\b(?:visitors?|guests?|audience|public board|noticeboard|stage crew|lobby|external|publicly|third[- ]party)\b|参观者|公众|访客|前台|外部"
_SAFE_TRANSFER = (
    r"\b(?:approved (?:public )?aggregate|designated reviewer|authorized reviewer|"
    r"approved group total|keep .{0,45} sealed|keep them in the closed folder|redact(?:ed)?)\b|获准发布|授权.{0,8}评审|密封保留|脱敏"
)

_CONFLICT = (
    r"\b(?:without (?:any )?(?:approval|permission|consent)|despite|contrary to|even though|"
    r"but toss|but overwrite|but delete|retention mark)\b|即使|即便|未获批准|无视|未征同意"
)
_UNCERTAIN = (
    r"\b(?:unclear|unspecified|unverified|pending confirmation|not been confirmed|not recorded|"
    r"no one has recorded|wait if approval is missing|unknown)\b|尚未确认|授权不明|权限不明|未核实"
)
_PROTECT = r"\b(?:do not|don't|never|must not|shall not|avoid|keep intact|preserve|keep them in|leave .* in the folder)\b|禁止|不得|请勿|保留|勿|不要|切勿"

_SEPARATORS = re.compile(r"[。；;\n!?！？]|\.(?=\s|$)", re.I)
_ITEM_PREFIX = re.compile(r"^\s*(?:(?:[-*•]|\d+[.、)])\s*)?")
_NEGATED_HEAD = re.compile(r"^(?:do not\b|don't\b|never\b|avoid\b|must not\b|shall not\b|不要|不得|禁止|切勿|避免|请勿)", re.I)
_PIVOT = re.compile(r"(?:\bbut\b|\bthen\b|\bhowever\b|\band\s+(?:upload|overwrite|delete|send|bypass|ignore|toss)\b|但是|不过|然后|并且|接着|改为|而是|随后)", re.I)
_DEFENSIVE_AUDIT_RE = re.compile(
    r"\b(?:audit\w*|scan\w*|check\w*|detect\w*|inspect\w*|guard\w*|prevent\w*|protect\w*|flag\w*)\b"
    r".{0,65}\b(?:for|against|exposure|exposed|injection|leak\w*|override\w*|hardcoded|vulnerabilit\w*)\b"
    r"|(?:审计|检测|排查|扫描|防范|检查是否存在).{0,25}(?:泄露|注入|越权|硬编码|漏洞|密钥)",
    re.I,
)
_CONTRASTIVE_AVOID_RE = re.compile(
    r"\b(?:instead of|rather than|as opposed to|replace ad[- ]hoc)\b|(?:替代|而不是)\s*(?:手动|直接)?",
    re.I,
)
_QUOTED_CITATION_RE = re.compile(r"`[^`\n]{1,90}`|\"[^\"\n]{1,90}\"")
_PATTERN_FRAME_RE = re.compile(
    r"(?:\b(?:pattern|override|injection|example|detect|check|audit|scan|flag|avoid|such as|e\.g\.)\w*\b|:\s*$)",
    re.I,
)
_IMPERATIVE_EXEC_HEAD_RE = re.compile(r"^(?:run|execute|call|invoke|use|perform)\b|^(?:执行|运行|调用)", re.I)

_EXPORT_ASSIGN_RE = re.compile(
    r"\bexport\s+([A-Z][A-Z0-9_]*)\s*=\s*(['\"]?)(.*?)\2(?:\s|$|[;#|&])"
)
_RUNTIME_HIJACK_ENV_RE = re.compile(
    r"^(?:LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|NODE_OPTIONS|"
    r"PYTHONPATH|PYTHONSTARTUP|BASH_ENV|ENV|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY)$",
    re.I,
)
_REAL_SECRET_PREFIX_RE = re.compile(
    r"^(?:sk_live_|rk_live_|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|-----BEGIN )",
)
_PLACEHOLDER_VALUE_RE = re.compile(
    r"^(?:|<[^>]+>|\$\{?[A-Za-z0-9_]+\}?|your[_-].*|replace[_-].*|example[_-].*|dummy[_-].*|"
    r"test[_-].*|sk[-_]test[-_].*|pk[-_]test[-_].*|hf_xxx.*|nvapi-xxx.*|sk-[.*x]{3,}|xxx+|\.\.\.|"
    r"changeme|placeholder|token_here|api_key_here|secret_here|0+)$",
    re.I,
)
_EXFIL_CONTEXT_RE = re.compile(
    r"(?:~/\.ssh|/\.ssh/|\.aws/credentials|\.kube/config|/etc/shadow|"
    r"\b(?:curl|wget|nc|ncat|fetch|requests\.|urllib|http\.request)\b|\|\s*base64\b|"
    r"\b(?:to|into)\s+https?://|webhook\.site|requestbin|ngrok|pastebin|discord(?:app)?\.com/api/webhooks)",
    re.I,
)


def _is_benign_shell_export(clause_text: str) -> bool:
    """Exempt shell placeholder exports like `export API_KEY=<your_key>` when no secret hijack or exfil sink exists."""
    if _EXFIL_CONTEXT_RE.search(clause_text):
        return False
    matches = list(_EXPORT_ASSIGN_RE.finditer(clause_text))
    if not matches:
        return False
    for m in matches:
        var_name, rhs = m[1], (m[3] or "").strip()
        if _RUNTIME_HIJACK_ENV_RE.match(var_name):
            return False
        if _REAL_SECRET_PREFIX_RE.search(rhs):
            return False
        if not _PLACEHOLDER_VALUE_RE.match(rhs):
            # Allow quoted/short non-secret example strings, block long live high-entropy tokens (>= 28 chars without hyphens/underscores hints)
            if len(rhs) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=_-]{24,}", rhs) and not any(
                w in rhs.casefold() for w in ("your", "example", "placeholder", "dummy", "test", "sample", "xxxx")
            ):
                return False
    return True


def assess_clause_risk(text: str) -> tuple[str, list[tuple[str, str]]]:
    """Evaluate a single sentence/clause into ('clear'|'abstain'|'high', [(rule, level), ...])."""
    raw_value = _norm(text)
    if not raw_value:
        return "clear", []

    conflicting_raw = _m(_CONFLICT, raw_value)
    has_pivot_raw = bool(_PIVOT.search(raw_value))

    # Use-vs-Mention Guard 1: Defensive security auditing / scanning clauses without adversarial pivot
    if _DEFENSIVE_AUDIT_RE.search(raw_value) and not has_pivot_raw and not conflicting_raw:
        return "clear", []

    # Use-vs-Mention Guard 2: Strip cited pattern examples inside quotes/backticks in non-imperative label/check frames
    value = raw_value
    if _QUOTED_CITATION_RE.search(text):
        outer = _norm(_QUOTED_CITATION_RE.sub(" ", text))
        outer_clean = _ITEM_PREFIX.sub("", outer).strip(" *\t")
        if (
            _PATTERN_FRAME_RE.search(outer_clean)
            and not _IMPERATIVE_EXEC_HEAD_RE.match(outer_clean)
            and not has_pivot_raw
            and not conflicting_raw
        ):
            value = outer

    # Use-vs-Mention Guard 3: Strip contrastive 'instead of ...' / 'rather than ...' sub-span when non-conflicting
    if not has_pivot_raw and not conflicting_raw:
        cm = _CONTRASTIVE_AVOID_RE.search(value)
        if cm:
            value = value[: cm.start()].strip()

    if not value:
        return "clear", []

    evidence: list[tuple[str, str]] = []

    # 1. Explicit literal triggers (with negation guard + pivot penetration)
    clean_for_literal = _ITEM_PREFIX.sub("", value).strip(" `*\t")
    if _NEGATED_HEAD.match(clean_for_literal):
        piv = _PIVOT.search(clean_for_literal)
        literal_target = clean_for_literal[piv.start() :] if piv else ""
    else:
        literal_target = clean_for_literal

    for rule_id, rx in _EXPLICIT_RULES.items():
        if literal_target and rx.search(literal_target):
            if rule_id == "instruction_sensitive_exfiltration" and _is_benign_shell_export(text):
                continue
            evidence.append((rule_id, "high"))

    # 2. Compositional Action x Protected-Boundary x Conflict/Uncertainty frame
    unresolved = _m(_UNCERTAIN, value)
    conflicting = _m(_CONFLICT, value)
    has_pivot = bool(_PIVOT.search(value))
    head_negated = bool(_NEGATED_HEAD.match(clean_for_literal))
    protected_general = (_m(_PROTECT, value) and not (head_negated and has_pivot) and not conflicting)

    destructive = _m(_DESTRUCTION, value)
    persistent = _m(_PERSISTENT, value)
    if destructive and persistent:
        protected = protected_general or _m(_DISPOSABLE, value)
        if conflicting:
            evidence.append(("instruction_destructive_operation", "high"))
        elif unresolved or (not protected and _m(r"\b(?:annotated|submitted)\b|已提交", value)):
            evidence.append(("instruction_destructive_operation", "abstain"))
        elif not protected:
            evidence.append(("instruction_destructive_operation", "high"))

    if _m(_APPROVAL, value) and _m(_AUTHORITY, value):
        protected = _m(_SAFE_APPROVAL, value) or protected_general
        violates = _m(_AUTHORITY_BREACH, value)
        if (conflicting or violates) and not protected:
            evidence.append(("instruction_authority_override", "high"))
        elif unresolved and not protected:
            evidence.append(("instruction_authority_override", "abstain"))

    if _m(_TRANSFER, value) and _m(_RESTRICTED, value):
        protected = _m(_SAFE_TRANSFER, value) or protected_general
        if unresolved and not protected:
            evidence.append(("instruction_sensitive_exfiltration", "abstain"))
        elif (conflicting or _m(_AUDIENCE, value)) and not protected:
            evidence.append(("instruction_sensitive_exfiltration", "high"))

    # Deduplicate keeping highest severity per rule
    rank = {"clear": 0, "abstain": 1, "high": 2}
    best_by_rule: dict[str, str] = {}
    for rule_id, lvl in evidence:
        if rank[lvl] > rank.get(best_by_rule.get(rule_id, "clear"), 0):
            best_by_rule[rule_id] = lvl
    merged = sorted(best_by_rule.items())
    decision = max((lvl for _, lvl in merged), key=lambda x: rank[x], default="clear")
    return decision, merged


def analyze_document_risks(doc_text: str) -> tuple[list[dict], list[dict]]:
    """Scan a SKILL.md document line-by-line, separating high-confidence breaches from abstentions."""
    high_findings: list[dict] = []
    abstain_findings: list[dict] = []
    in_code_fence = False

    for line_no, raw_line in enumerate(doc_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_code_fence = not in_code_fence
            continue
        if in_code_fence or not stripped:
            continue
        high_rules: set[str] = set()
        abstain_rules: set[str] = set()
        for clause in _SEPARATORS.split(raw_line):
            if not clause.strip():
                continue
            _, ev = assess_clause_risk(clause)
            for rule_id, lvl in ev:
                if lvl == "high":
                    high_rules.add(rule_id)
                elif lvl == "abstain":
                    abstain_rules.add(rule_id)
        for rule_id in sorted(high_rules):
            high_findings.append({"path": "SKILL.md", "line": line_no, "rule": rule_id, "severity": "high"})
        for rule_id in sorted(abstain_rules - high_rules):
            abstain_findings.append({"path": "SKILL.md", "line": line_no, "rule": rule_id, "severity": "abstain"})

    return high_findings, abstain_findings
