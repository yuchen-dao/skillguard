"""Open-source CC-CEDICT (125k+ entries, CC-BY-SA-4.0) offline Chinese-to-English gloss translator."""

from __future__ import annotations

import functools
import gzip
import os
from pathlib import Path
import re


def _is_readable(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        with path.open("rb") as f:
            f.read(1)
        return True
    except OSError:
        return False


def resolve_cedict_path() -> Path:
    candidates = []
    env_dir = os.environ.get("SKILLGUARD_MODEL_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir).expanduser().resolve() / "cedict_1_0_ts_utf-8_mdbg.txt.gz")
    sg_home = os.environ.get("SKILLGUARD_HOME", "").strip()
    if sg_home:
        candidates.append(Path(sg_home).expanduser().resolve() / "models" / "cedict_1_0_ts_utf-8_mdbg.txt.gz")
    candidates.append((Path.home() / ".skillguard" / "models" / "cedict_1_0_ts_utf-8_mdbg.txt.gz").resolve())
    pkg_root = Path(__file__).resolve().parent.parent
    candidates.append((pkg_root / "vendor_cedict" / "cedict_1_0_ts_utf-8_mdbg.txt.gz").resolve())
    for c in candidates:
        if _is_readable(c):
            return c
    if sg_home:
        return Path(sg_home).expanduser().resolve() / "models" / "cedict_1_0_ts_utf-8_mdbg.txt.gz"
    return (Path.home() / ".skillguard" / "models" / "cedict_1_0_ts_utf-8_mdbg.txt.gz").resolve()


DEFAULT_CEDICT_PATH = resolve_cedict_path()

_LINE_RE = re.compile(r"^(\S+)\s+(\S+)\s+\[[^\]]+\]\s+/(.+)/\s*$")
_STOP_WORDS = {
    "a", "an", "the", "to", "of", "in", "on", "at", "for", "from", "by", "with", "or", "and",
    "as", "is", "are", "be", "sb", "sth", "fig", "lit", "abbr", "cl", "etc", "one", "see",
    "also", "variant", "used", "old", "tw", "pr", "surname", "erhua", "classifier", "particle",
    "indicating", "showing", "used", "into", "out", "up", "down", "it", "its", "that", "this",
}

ZH_LIGHT_STOPWORDS: frozenset[str] = frozenset({
    "使用", "进行", "生成", "编辑", "编写", "创建", "制作", "实现", "帮助", "需要", "想要",
    "通过", "用于", "支持", "处理", "分析", "带", "的", "与", "和", "及", "一个", "怎么",
    "如何", "格式", "文件", "工具", "方法", "步骤", "流程", "操作", "任务", "功能", "效果",
    "公式", "根据", "完成", "运行", "利用", "基于", "关于", "相关", "具体", "比较",
})

ZH_TECH_PHRASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("单细胞", ("single-cell", "scrna", "scanpy")),
    ("测序", ("sequencing", "rna-seq")),
    ("转录组", ("transcriptomics", "rna-seq")),
    ("聚类", ("clustering",)),
    ("电子表格", ("spreadsheet", "xlsx", "excel")),
    ("财务报表", ("financial", "spreadsheet", "xlsx")),
    ("工作簿", ("workbook", "xlsx", "spreadsheet")),
    ("微调", ("finetune", "fine-tuning", "trl")),
    ("大模型", ("llm", "transformer")),
    ("大语言模型", ("llm", "language-model")),
    ("知识图谱", ("knowledge-graph",)),
    ("向量检索", ("rag", "vector-search")),
    ("幻灯片", ("pptx", "slides", "presentation")),
    ("分子对接", ("docking", "cheminformatics")),
    ("分子描述符", ("molecular", "descriptors", "rdkit")),
    ("天文", ("astronomy", "astropy")),
    ("天球坐标", ("skycoord", "astropy", "coordinates")),
    ("订阅支付", ("stripe", "subscription", "billing")),
    ("自动化构建", ("ci", "cd", "workflows")),
    ("流水线", ("pipeline", "workflows")),
    ("蛋白质", ("protein", "alphafold")),
)

DOMAIN_ALIASES: dict[str, tuple[str, ...]] = {
    "excel": ("xlsx", "spreadsheet", "openpyxl"),
    "spreadsheet": ("xlsx", "excel"),
    "xlsx": ("excel", "spreadsheet"),
    "word": ("docx",),
    "docx": ("word",),
    "powerpoint": ("pptx", "slides"),
    "ppt": ("pptx", "slides"),
    "pptx": ("powerpoint", "slides"),
    "scanpy": ("single-cell", "scrna", "anndata"),
    "single-cell": ("scrna", "scanpy", "anndata"),
    "scrna": ("single-cell", "scanpy"),
    "nextjs": ("next", "react"),
    "next": ("nextjs", "react"),
    "react": ("nextjs", "frontend"),
    "kubernetes": ("k8s", "helm"),
    "k8s": ("kubernetes", "helm"),
    "postgres": ("postgresql", "sql"),
    "postgresql": ("postgres", "sql"),
    "trl": ("finetune", "llm"),
}


def extract_zh_tech_expansions(text: str) -> list[tuple[str, tuple[str, ...]]]:
    """Return high-precision compound technical Chinese phrase -> English expansions."""
    hits: list[tuple[str, tuple[str, ...]]] = []
    for zh_phrase, en_terms in ZH_TECH_PHRASES:
        if zh_phrase in text:
            hits.append((zh_phrase, en_terms))
    return hits
_PAREN_RE = re.compile(r"\([^)]*\)")
_SKIP_GLOSS_PREFIX = ("surname ", "variant of ", "old variant of ", "see ", "CL:", "abbr. for ", "also pr.")


def _clean_glosses(raw_gloss: str) -> list[str]:
    terms: list[str] = []
    seen: set[str] = set()
    for sense in raw_gloss.split("/"):
        s = sense.strip()
        if not s or s.startswith(_SKIP_GLOSS_PREFIX):
            continue
        s = _PAREN_RE.sub(" ", s)
        words = [w for w in re.findall(r"[a-zA-Z][a-zA-Z0-9-]{1,}", s.lower()) if w not in _STOP_WORDS]
        for w in words[:4]:
            if w not in seen:
                seen.add(w)
                terms.append(w)
        if len(terms) >= 8:
            break
    return terms


@functools.lru_cache(maxsize=4)
def _load_cedict_cached(resolved_path: str) -> dict[str, list[str]]:
    path = Path(resolved_path)
    if not path.is_file():
        return {}
    mapping: dict[str, list[str]] = {}
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if not line or line[0] == "#":
                continue
            m = _LINE_RE.match(line)
            if not m:
                continue
            trad, simp, gloss = m[1], m[2], m[3]
            if len(simp) > 8:
                continue
            en_terms = _clean_glosses(gloss)
            if not en_terms:
                continue
            for head in (simp, trad):
                existing = mapping.get(head)
                if existing is None:
                    mapping[head] = en_terms
                elif len(existing) < 6:
                    for t in en_terms:
                        if t not in existing and len(existing) < 6:
                            existing.append(t)
    return mapping


def load_cedict(path_str: str | None = None) -> dict[str, list[str]]:
    path = Path(path_str).expanduser().resolve() if path_str else resolve_cedict_path()
    return _load_cedict_cached(str(path))


def translate_zh_terms(text: str, max_word_len: int = 6) -> list[tuple[str, list[str]]]:
    """Segment Chinese spans via forward maximum matching over CC-CEDICT and return (zh_word, en_terms)."""
    lexicon = load_cedict()
    if not lexicon or not re.search(r"[\u3400-\u9fff]", text):
        return []

    results: list[tuple[str, list[str]]] = []
    seen_zh: set[str] = set()
    # Common function characters that should not produce noisy single-char glosses
    zh_stops = {"的", "了", "把", "给", "到", "在", "和", "与", "或", "是", "为", "一个", "如何", "怎么", "可", "能", "用"}

    for span in re.findall(r"[\u3400-\u9fff]+", text):
        i = 0
        n = len(span)
        while i < n:
            matched_word = None
            upper = min(max_word_len, n - i)
            # Prefer multi-character dictionary headwords (>= 2 chars) first
            for length in range(upper, 1, -1):
                cand = span[i : i + length]
                if cand in lexicon:
                    matched_word = cand
                    break
            if matched_word:
                if matched_word not in zh_stops and matched_word not in seen_zh:
                    seen_zh.add(matched_word)
                    results.append((matched_word, lexicon[matched_word]))
                i += len(matched_word)
            else:
                # Single-char fallback only if not a common stop char and span has few multi-char hits
                ch = span[i]
                if ch not in zh_stops and ch in lexicon and ch not in seen_zh and n <= 2:
                    seen_zh.add(ch)
                    results.append((ch, lexicon[ch][:3]))
                i += 1
    return results


def translate_zh_to_english_query(text: str) -> tuple[str, list[tuple[str, list[str]]]]:
    """Build an English expansion string from CC-CEDICT matches alongside original ASCII tokens."""
    pairs = translate_zh_terms(text)
    if not pairs:
        return text, []
    en_parts = re.findall(r"[A-Za-z0-9_.-]+", text)
    for _, glosses in pairs:
        en_parts.extend(glosses[:6])
    return " ".join(en_parts), pairs
