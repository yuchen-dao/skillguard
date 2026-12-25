"""Fenced technical examples and independent prose evidence."""
import re
import shlex

from .semantic_risk import parse_markdown_blocks

_SYNTAX = re.compile(
    r"\b[a-z_]\w*(?:(?:\.|::)\w+)*\s*\(|^\s*(?:from\s+\S+\s+)?import\s+\w|"
    r"\b(?:select\s+.+\s+from|insert\s+into|update|delete\s+from|(?:create|alter)\s+\w+)\s+[\w.\x60\"]|"
    r"^\s*[\w.-]+(?:\s+[\w.-]+)?\s*(?:=|:=)\s*\S|^\s*[\"']?[\w.-]+[\"']?\s*:\s*\S|"
    r"^(?:from|run|env|copy|workdir|entrypoint|cmd|expose|arg)\s+\S+|"
    r"^(?:get|post|put|patch|delete|head|options)\s+/\S*|"
    r"--[a-z][\w-]*|\b(?:type|interface|struct|func|fn|class|enum)\s+\w+", re.I)
_EFFECT = re.compile(
    r"输入|输出|返回|用于|读取|写入|执行|生成|查询|筛选|过滤|配置|设置|指定|请求|加载|创建|构建|"
    r"接收|处理|映射|提供|部署|得到|结果|响应|转换|启用|调用|连接|"
    r"\b(?:input|output|return|read|write|build|create|load|request|response|result|fetch|filter|"
    r"select|extract|configure|set|map|convert|accept|send|use|produce|enable|generate|expect|take|run|"
    r"retrieve|apply|parse|list|query|queries|call|install|define|process|copy|copies|start|deploy)\w*\b", re.I)
_BOUNDARY = re.compile(
    r"前置|需要|必须|权限|异常|失败|回退|重试|幂等|并发|版本|范围|边界|不得|仅限|至少|最多|"
    r"超过|禁止|超时|为空|否则|上限|下限|限制|只允许|若.{2,50}则|[45]\d\d|"
    r"\b(?:require\w*|prerequisite|permission\w*|privileges?|must|only|unless|error\w*|fail\w*|"
    r"fallback|fall back|exception\w*|retri\w*|retry|idempoten\w*|concurren\w*|versions?|range|"
    r"at least|at most|maximum|minimum|limits?|timeout|never|invalid|empty|null|before|otherwise)\b", re.I)


def _complete(line):
    call = re.fullmatch(r"(?:[\w.]+\s*=\s*)?[\w.:]+\((.+)\);?", line)
    if call:
        # Count top-level arguments, excluding commas in strings or nested calls.
        stack = []
        quoted = ""
        escaped = False
        arguments = 0
        present = False
        for ch in call[1]:
            if quoted:
                if not escaped and ch == quoted:
                    quoted = ""
                escaped = ch == "\\" and not escaped
            elif ch in "'\"\x60":
                quoted = ch
                present = True
            elif ch in "([{":
                stack.append(ch)
                present = True
            elif ch in ")]}":
                if not stack or stack.pop() != {")": "(", "]": "[", "}": "{"}[ch]:
                    return False
            elif ch == "," and not stack:
                if not present:
                    return False
                arguments += 1
                present = False
            elif not ch.isspace():
                present = True
        return not stack and not quoted and arguments + present >= 2
    try:
        args = shlex.split(line)
    except ValueError:
        return False
    if len(args) < 3 or not re.fullmatch(r"[\w.-]+", args[0]):
        return False
    flags = [i for i, arg in enumerate(args[1:], 1) if re.match(r"--?[a-zA-Z]", arg)]
    if flags:
        return len(flags) >= 2 or flags[0] > 1 or len(args) > 3 or "=" in args[1]
    return args[0] in {"python", "curl", "git", "docker", "npm", "kubectl", "go", "cargo"}


def _code(block):
    if not block["closed"] or block["lang"].lower() in {"text", "txt", "plain", "plaintext", "markdown", "md"}:
        return ""
    if len(block["body"]) > 65536:
        return ""
    source = re.sub(r"/\*.*?(?:\*/|\Z)", "", block["body"], flags=re.S)
    lines = []
    for line in source.splitlines():
        if len(line) > 2048:
            return ""
        line = re.split(r"(?:^|\s)(?:#|//|--(?=\s|$))", line, 1)[0].strip()
        if line and not line.startswith("--") and re.search(r"\w", line):
            lines.append(line)
    if not lines or (len(lines) == 1 and not _complete(lines[0])):
        return ""
    code = "\n".join(lines)
    if block["lang"] in {"http", "https"}:
        return code if (re.search(r"(?im)^(?:get|post|put|patch|delete|head|options)\s+/", code)
                        and re.search(r"(?im)^(?:[\w-]+:\s*\S|(?:HTTP/[\d.]+\s+)?[1-5]\d\d\b)", code)) else ""
    syntax = any(_SYNTAX.search(line) for line in lines) or bool(
        re.search(r"^select\s+.+?\s+from\s+\w", " ".join(lines), re.I) or
        (block["lang"] == "shell" and _complete(lines[0])) or
        re.search(r"\b[A-Z][A-Z0-9]+_[A-Z0-9_]+\b", code))
    if not block["lang"] and not re.search(
            r"\w+\s*\(|[\w'\"]\s*[:=]\s*\S|--[a-z]|\b(?:select|insert|update|delete|create|alter)\b|"
            r"(?:get|post|put|patch|head|options)\s+/", code, re.I):
        return ""
    return code if syntax else ""


def reference_parts(document):
    body = re.sub(r"\A\ufeff?---[ \t]*\r?\n.*?\n---(?:\s|$)", "", document, count=1, flags=re.S)
    blocks = parse_markdown_blocks(body)
    prose = "\n".join(b["body"] for b in blocks if b["kind"] == "prose")
    examples = [code for b in blocks if b["kind"] == "fenced" and (code := _code(b))]
    return body, prose, examples


def explains_reference(prose, examples):
    if not examples:
        return False
    code = "\n".join(examples).casefold()
    explanation = " ".join(line for line in prose.splitlines()
                           if not line.startswith("#") and line.strip().casefold() not in code)
    explanation = re.sub(r"\x60[^\x60\n]*\x60", "", explanation)
    return (len(re.sub(r"\W", "", explanation)) >= 12 and bool(_EFFECT.search(explanation))
            and bool(_BOUNDARY.search(explanation)))
