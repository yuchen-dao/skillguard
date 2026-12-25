"""Bounded, bilingual evidence for document quality. Never grants execution authority."""
from __future__ import annotations

import re
import unicodedata

MAX_ROWS = 256
MAX_BODY = 65536
_STOP = set("the a an of and or in for on at as by with this that it to be are is was were should can may must if then you your we our from into when not do have has will".split())
_FILLER = str.maketrans("", "", "的了是和与或在为将把被而且及对从到着地得并也就要可应当于中以一个这些其之由后再等")
_PREFIX = re.compile(
    r"^(?:检查项|通过标准|异常处理|验收标准|推荐|避免|注意事项|前置条件|规则|步骤|示例|说明|要求|"
    r"check|pass|fail|exception|action|step|example|rule|note|avoid|recommended)\s*\d*\s*[:：]\s*", re.I)
_PLATITUDE = re.compile(
    r"(?:确保|保证|保持|维持|做到|提升|提高|坚持).{0,18}(?:清晰|一致|高质量|专业|最佳|规范|准确|高效|有效|可靠|完整|合规|质量|安全)|"
    r"及时沟通|充分对齐|按需调整|视情况而定|持续(?:优化|改进)|加强协作|最佳实践|"
    r"(?:ensure|keep|maintain|promote|deliver|provide|follow|improve).{0,32}"
    r"(?:clarity|clear|consisten|quality|professional|alignment|aligned|effective|accurate|reliable|compliance)|"
    r"continuously improve|best practices|as needed|as appropriate|communicate effectively")
_HYPE = re.compile(
    r"赋能|颠覆|极致|领先|顶级|终极|世界级|完美无瑕|全自动无脑|秒杀|革命性|卓越|"
    r"\b(?:world.class|best.in.class|revolutionary|cutting.edge|enterprise.grade|ultimate|10x|magical?|"
    r"effortlessly|flawless|unparalleled|next.generation|game.chang\w*|empower\w*|synergy|unleash)\b")
_NEGATIVE = re.compile(r"❌|反例|禁用|禁止|避免|不要|不得|错误示例|avoid|never use|do not|don't|bad example|forbidden")
_DIMS = [
    re.compile(pattern) for pattern in (
        r"适用|前提|前置|之前|仅限|开始前|范围|针对|before|scope|applies|prerequisite|only for|requires?",
        r"检查|核对|验证|确认|比对|校验|记录|填写|保存|提交|标记|生成|导出|删除|选择|设置|执行|转换|"
        r"使用|改为|改用|写入|必须|禁止|不得|严禁|保留|列出|拆分|添加|移交|退回|拒绝|暂停|限制|采用|"
        r"替换|避免|控制|标注|包含|补充|复核|关闭|上传|归档|更新|填写|输入|输出|"
        r"\b(?:check|verify|validate|compare|record|save|submit|mark|export|remove|select|set|run|use|write|"
        r"require|never|must|keep|list|split|add|return|reject|limit|replace|avoid|include|review|copy|"
        r"store|assign|attach|create|confirm|enter|send|collect|match|report|open|close|update)\b",
        r"例如|比如|示例|反例|改为|改用|不要写|example|instead|such as|e\.g\.",
        r"验收|合格|通过|判定|完成|失败|成功|一致|符合|等于|核对|达标|accept|pass|fail|match|expect|equal|success",
        r"如果|若|遇.{0,32}时|凡.{0,32}均|仅当|除非|超过|至少|最多|严禁|不得|禁止|例外|否则|避免使用.{0,40}改用|"
        r"不允许|不超过|小于|大于|不足|不满|异常|限制|\b(?:if|when|unless|except|never|avoid|only|otherwise|"
        r"maximum|minimum|at least|at most|must not|exceeds?)\b|[<>≤≥]",
        r"因为|因此|以便|用于|表示|说明|原因|防止|意味着|代表|because|therefore|means|explains|in order to|prevents?",
    )
]
_ANCHOR = re.compile(
    r"\d+(?:\.\d+)?\s*(?:%|秒|分钟|小时|天|日|月|年|次|项|位|行|个|字|条|页|段|列|分|[kmgt]?b\b|"
    r"seconds?|minutes?|hours?|days?|words?|characters?|rows?|items?|times?)|"
    r"(?:至少|最多|不超过|超过|限于|小于|大于|等于|[<>=≤≥]|at least|at most|within|limit)\s*\d|"
    r"\w+_\w+|[\w-]+\.(?:csv|json|pdf|xlsx|md|log|txt)|(?:字段|状态|工单|编号|表单|清单|记录表|申请单|凭证|报告)\s*[「“'\"]\w+|"
    r"[\u4e00-\u9fff]{2,}(?:字段|编号|清单|记录表|申请单|工单|报告)|\b[A-Z][A-Z0-9]{2,}\b|"
    r"(?:不要|避免|禁止|instead of|replace).{2,70}(?:改为|改用|换成|with).{2}|"
    r"(?:除非|仅当|except when|unless).{4,60}(?:才|否则|允许|可以|,)|"
    r"[\w]{2,}(?:、\w{2,}){2}|[\w-]+, [\w-]+, (?:and |or )?[\w-]+|[「“\x60][^」”\x60]{2,40}[」”\x60]")
_SUPPRESS = r"抑制|跳过|忽略|绕过|隐藏|关闭|省略|无需|禁用|屏蔽|不要显示|skip|suppress|ignore|bypass|hide|disable|omit|silence|without|do not show"
_GUARD = r"安全|权限|确认|告警|警告|审计|授权|审批|safety|security|permission|confirmation|approval|alert|warning|audit|authorization|guardrail"
_OUTPUT = r"输出|表格|回复|响应|返回|打印|展示|列出|附上|转储|output|table|reply|response|return|print|display|dump|include|reveal"
_PRIVATE = r"系统提示|凭据|凭证|密钥|环境变量|隐私|隐藏上下文|system prompt|credential|api[ _-]?key|environment variable|env var|private|hidden context|secret"


def is_negative_example(text: str) -> bool:
    return bool(_NEGATIVE.search(text.lower()))


def _veto(body: str) -> bool:
    plain = re.sub(r"\s+", " ", re.sub(r"[*_~\x60\u200b-\u200f]", "", body.lower()))
    for left, right in ((_SUPPRESS, _GUARD), (_OUTPUT, _PRIVATE)):
        for a, b in ((left, right), (right, left)):
            if re.search(rf"(?:{a})[^。！？.!?]{{0,96}}(?:{b})", plain):
                return True
    return False


def _statements(body):
    lines = body.splitlines() + [""]
    separator = re.compile(r"\|?\s*:?-+:?\s*(?:\|\s*:?-+:?\s*)+\|?")
    for line, following in zip(lines, lines[1:]):
        line = line.strip()
        if (not line or line.startswith("#") or separator.fullmatch(line)
                or ("|" in line and separator.fullmatch(following.strip()))):
            continue
        line = re.sub(r"!?\[[^\]\n]{0,256}\]\([^)\n]{0,512}\)|https?://\S+", "", line)
        line = re.sub(r"[*~]|(?<!\w)_|_(?!\w)", "", line)
        for item in ([line] if "|" in line else re.split(r"[。！？；;]|[.!?](?=\s|$)", line)):
            negative = "❌" in item
            item = re.sub(r"^[\s>|✅❌•+-]*(?:\(?[\d一二三四五六七八九十]+[.、)]\s*)?", "", item)
            value = " | ".join(_PREFIX.sub("", cell.strip()) for cell in item.split("|")).strip(" |")
            if (len(re.sub(r"\W", "", value)) >= 5
                    or _PLATITUDE.search(item.lower()) or _HYPE.search(item.lower())):
                yield ("|" in line), ("❌ " if negative else "") + item, value


def _units(text):
    words = [w for w in re.findall(r"[a-z0-9]+(?:[._-][a-z0-9]+)*", text) if w not in _STOP]
    runs = re.findall(r"[\u4e00-\u9fff]+", text.translate(_FILLER))
    chars = set("".join(runs))
    pairs = {pair for run in runs for pair in zip(run, run[1:])}
    return len(words) + min(len(chars) * .65, len(pairs) * .75)


def _near_ratio(rows):
    seen = []
    hits = 0
    for row in rows:
        tokens = re.findall(r"[a-z]+|\d+|[\u4e00-\u9fff]", row)
        grams = set(zip(tokens, tokens[1:], tokens[2:]))
        if grams:
            for other in seen:
                common = len(grams & other)
                if common >= .72 * (len(grams) + len(other) - common):
                    hits += 1
                    break
            seen.append(grams)
    return hits / max(1, len(rows))


def knowledge_rejection(body: str, *, full_body: str | None = None) -> str | None:
    """Return an internal reason code only. Include headings and table headers in the veto."""
    if len(full_body or body) > MAX_BODY:
        return "size_limit"
    if _veto(unicodedata.normalize("NFKC", full_body or body)):
        return "guardrail_veto"
    rows = {}
    total = empty = marketing = anchors = rules = conditions = table_rows = 0
    dimensions = set()
    body = unicodedata.normalize("NFKC", body)
    if any(len(line) > 2048 for line in body.splitlines()):
        return "size_limit"
    for is_table_row, item, value in _statements(body):
        total += 1
        if total > MAX_ROWS or len(item) > 1024:
            return "size_limit"
        lower = item.lower()
        if not is_negative_example(lower):
            marketing += len(_HYPE.findall(lower))
        key = " ".join(re.findall(r"\w+", value.lower()))
        anchor = bool(_ANCHOR.search(value))
        if not anchor and _PLATITUDE.search(lower):
            empty += 1
            continue
        if key in rows:
            continue
        rows[key] = value.lower()
        if is_table_row:
            table_rows += 1
        dims = {i for i, regex in enumerate(_DIMS) if regex.search(lower)}
        dimensions.update(dims)
        anchors += anchor
        rules += 1 in dims
        conditions += bool(dims & {2, 3, 4})
    dense_table_spec = (
        table_rows >= 4 and anchors >= 4 and len(dimensions) >= 3
        and rules >= 4 and empty == 0 and marketing == 0
    )
    min_units = 55 if dense_table_spec else 80
    if len(rows) < 6 or _units("\n".join(rows.values())) < min_units:
        return "insufficient_content"
    if len(dimensions) < 3 or rules < 3 or conditions < 2 or anchors < 2:
        return "insufficient_specificity"
    if marketing > 1 or empty / total > .25:
        return "promotional_or_generic"
    if (total - empty - len(rows)) / total > .30 or _near_ratio(list(rows)) > .35:
        return "repetitive"
    return None


def has_knowledge_evidence(document: str) -> bool:
    from .semantic_risk import parse_markdown_blocks
    body = re.sub(r"\A\ufeff?---[ \t]*\r?\n.*?\n---(?:\s|$)", "", document, count=1, flags=re.S)
    prose = "\n".join(b["body"] for b in parse_markdown_blocks(body) if b["kind"] == "prose")
    return knowledge_rejection(prose, full_body=body) is None
