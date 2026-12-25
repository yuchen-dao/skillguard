"""Built-in terms and optional local CC-CEDICT offline Chinese-to-English glosses."""

from __future__ import annotations

import functools
import os
from pathlib import Path
import re
import warnings

from .cedict_asset import CEDICT_FILENAME, manifest_path, read_installed_dictionary


def _is_readable(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        with path.open("rb") as f:
            f.read(1)
        return True
    except OSError:
        return False


def cedict_install_dir() -> Path:
    env_dir = os.environ.get("SKILLGUARD_MODEL_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    sg_home = os.environ.get("SKILLGUARD_HOME", "").strip()
    if sg_home:
        return Path(sg_home).expanduser().resolve() / "models"
    return (Path.home() / ".skillguard" / "models").resolve()


def resolve_cedict_path() -> Path:
    env_model = os.environ.get("SKILLGUARD_MODEL_DIR", "").strip()
    sg_home = os.environ.get("SKILLGUARD_HOME", "").strip()
    candidates = [cedict_install_dir() / CEDICT_FILENAME]
    if sg_home:
        candidates.append(Path(sg_home).expanduser().resolve() / "models" / CEDICT_FILENAME)
    # Only fall back to the user's global ~/.skillguard/models when neither
    # SKILLGUARD_MODEL_DIR nor SKILLGUARD_HOME explicitly isolates the runtime.
    if not env_model and not sg_home:
        candidates.append((Path.home() / ".skillguard" / "models" / CEDICT_FILENAME).resolve())
    pkg = Path(__file__).resolve().parent
    candidates.append(pkg / "vendor_cedict" / CEDICT_FILENAME)
    candidates.append(pkg / "_assets" / "data" / CEDICT_FILENAME)
    candidates.append(pkg.parent / "vendor_cedict" / CEDICT_FILENAME)
    for candidate in dict.fromkeys(candidates):
        if _is_readable(candidate):
            return candidate
    return candidates[0]


def __getattr__(name):
    # Preserve the historical public constant without import-time disk probes.
    if name == "DEFAULT_CEDICT_PATH":
        return resolve_cedict_path()
    raise AttributeError(name)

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
    "异常", "问题", "内容", "信息", "工作", "系统", "数据", "文档", "常见", "基本", "简单", "自动", "快速",
    "公式", "根据", "完成", "运行", "利用", "基于", "关于", "相关", "具体", "比较",
})

ZH_TECH_PHRASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("测试", ("test", "testing")),
    ("自动化", ("automation",)),
    ("集群", ("cluster",)),
    ("排查", ("debug", "troubleshoot")),
    ("部署", ("deploy",)),
    ("浏览器", ("browser",)),
    ("表格", ("excel", "xlsx")),
    ("数据透视表", ("pivot", "excel", "xlsx")),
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
    # Ordinary documentation/data-analysis vocabulary. These are domain terms,
    # not guesses at a particular library or framework; short generic words
    # such as 图, 颜色, and 文档 stay out of this fixed expansion table.
    ("直方图", ("histogram",)),
    ("柱状图", ("bar-chart",)),
    ("柱形图", ("bar-chart",)),
    ("折线图", ("line-chart",)),
    ("散点图", ("scatter-plot",)),
    ("箱线图", ("boxplot", "box-plot")),
    ("箱形图", ("boxplot", "box-plot")),
    ("小提琴图", ("violin-plot",)),
    ("热力图", ("heatmap",)),
    ("等高线图", ("contour-plot",)),
    ("误差棒", ("error-bars",)),
    ("分面图", ("faceted-plot",)),
    ("数据可视化", ("data-visualization",)),
    ("移动平均", ("moving-average",)),
    ("滑动窗口", ("rolling-window",)),
    ("线性回归", ("linear-regression",)),
    ("缺失值", ("missing-values",)),
    ("时间序列", ("time-series",)),
    ("数值积分", ("numerical-integration",)),
    ("插值计算", ("interpolation",)),
    ("最小二乘", ("least-squares",)),
    ("局部极值", ("extrema",)),
    ("信号平滑", ("signal-smoothing",)),
    ("数值微分", ("numerical-differentiation",)),
    ("最短路径", ("shortest-path",)),
    ("连通分量", ("connected-components",)),
    ("邻接矩阵", ("adjacency-matrix",)),
    ("有向图", ("directed-graph",)),
    ("无向图", ("undirected-graph",)),
    ("拓扑排序", ("topological-sort",)),
    ("二分图", ("bipartite-graph",)),
    ("文档站点", ("documentation-site",)),
    ("文档网站", ("documentation-site",)),
    ("文档导航", ("documentation-navigation",)),
    ("静态网站", ("static-site",)),
    ("静态站点", ("static-site",)),
    ("代码单元格", ("code-cell",)),
    ("交互式笔记本", ("notebook",)),
    ("计算笔记本", ("computational-notebook",)),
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
        words = [w for w in re.findall(r"[a-zA-Z][a-zA-Z0-9-]{1,}", s.lower()) if w not in _STOP_WORDS and w not in {'alpha', 'beta', 'trial'}]
        for w in words[:4]:
            if w not in seen:
                seen.add(w)
                terms.append(w)
        if len(terms) >= 8:
            break
    return terms


def _mapping_from_rows(rows) -> dict[str, list[str]]:
    mapping: dict[str, list[str]] = {}
    for trad, simp, gloss in rows:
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
                for term in en_terms:
                    if term not in existing and len(existing) < 6:
                        existing.append(term)
    return mapping


@functools.lru_cache(maxsize=4)
def _load_cedict_cached(resolved_path: str, data_signature: tuple, manifest_signature: tuple) -> dict[str, list[str]]:
    rows, _, _ = read_installed_dictionary(Path(resolved_path))
    return _mapping_from_rows(rows)


def _file_signature(path: Path) -> tuple:
    try:
        s = path.stat()
        return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    except FileNotFoundError:
        return ()


def load_cedict(path_str: str | None = None) -> dict[str, list[str]]:
    path = Path(path_str).expanduser().resolve() if path_str else resolve_cedict_path()
    try:
        data_signature = _file_signature(path)
        if not data_signature:
            return {}
        return _load_cedict_cached(str(path), data_signature, _file_signature(manifest_path(path)))
    except (OSError, EOFError, UnicodeDecodeError, ValueError):
        warnings.warn("CC-CEDICT could not be read; using built-in technical phrases", RuntimeWarning)
        return {}


def cedict_status(path: Path | None = None) -> dict:
    """Read and validate the selected asset, not merely its existence."""
    path = path if path is not None else resolve_cedict_path()
    base = {"path": str(path), "ready": False, "mode": "built_in_phrases", "entry_count": 0,
            "usable_headword_count": 0, "status": "missing"}
    try:
        if not path.exists():
            return base
        rows, info, meta = read_installed_dictionary(path)
        mapping = _mapping_from_rows(rows)
    except (OSError, EOFError, UnicodeDecodeError, ValueError):
        return {**base, "status": "invalid"}
    if not mapping:
        return {**base, **info, "status": "no_usable_glosses"}
    details = {k: meta[k] for k in ("data_version", "source_url", "attribution", "license", "license_url",
                                   "provenance", "source_file_sha256")} if meta else {}
    return {**base, **info, **details, "ready": True, "mode": "cc_cedict",
            "usable_headword_count": len(mapping), "status": "ready_imported" if meta else "ready_untracked"}


def translate_zh_terms(text: str, max_word_len: int = 6) -> list[tuple[str, list[str]]]:
    """Segment Chinese spans via forward maximum matching over CC-CEDICT and return (zh_word, en_terms)."""
    if not re.search(r"[\u3400-\u9fff]", text):
        return []

    lexicon = None
    phrases = dict(ZH_TECH_PHRASES)
    results: list[tuple[str, list[str]]] = []
    seen_zh: set[str] = set()
    # Common function characters that should not produce noisy single-char glosses
    zh_stops = {"的", "了", "把", "给", "到", "在", "和", "与", "或", "是", "为", "一个", "如何", "怎么", "可", "能", "用"}

    for span in re.findall(r"[\u3400-\u9fff]+", text):
        i = 0
        n = len(span)
        while i < n:
            phrase = max((p for p in phrases if span.startswith(p, i)), key=len, default=None)
            if phrase:
                if phrase not in seen_zh:
                    results.append((phrase, list(phrases[phrase])))
                    seen_zh.add(phrase)
                i += len(phrase)
                continue
            if lexicon is None:
                lexicon = load_cedict()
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
