"""Lineage-isolated grouped statistical classifier + BGE zero-shot functional prototype scorer."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
import pickle
import re

try:
    import numpy as np
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import SGDClassifier
    from sklearn.pipeline import FeatureUnion, Pipeline
    _SKLEARN_AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependency
    np = None  # type: ignore[assignment]
    _SKLEARN_AVAILABLE = False

from .bilingual_dict import translate_zh_to_english_query
from .neural_bge import DEFAULT_BGE_DIR, get_bge_encoder, resolve_bge_dir

ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT.parent
MODEL_CACHE_PATH = resolve_bge_dir() / "grouped_purpose_clf_v1.pkl"
MANIFEST_CACHE_PATH = resolve_bge_dir() / "grouped_purpose_clf_v1.manifest.json"

# Standard concise English semantic descriptions for the 20 functional categories (zero benchmark leakage).
CATEGORY_PROTOTYPES: dict[str, str] = {
    "security": "Cybersecurity vulnerability scanning, threat modeling, authentication, cryptography, pentesting, secrets auditing, and hardening.",
    "agent-workflow-meta": "Multi-agent orchestration, skill routing, subagent delegation, workflow overview, planning coordination, and meta-skill creation.",
    "ai-ml-llm": "Machine learning, large language models, prompt engineering, RAG pipelines, fine-tuning, embeddings, neural networks, and model inference.",
    "testing-qa": "Software testing, unit tests, integration tests, end-to-end test automation, evaluation harnesses, simulators, quality assurance, and QA.",
    "crypto-defi-finance": "Cryptocurrency, blockchain smart contracts, DeFi protocols, algorithmic trading, financial analysis, and portfolio modeling.",
    "legal-regulatory": "Legal compliance, contract review, trademark search, GDPR, regulatory frameworks, patent filing, and legal research.",
    "database": "Database schema design, SQL query optimization, PostgreSQL, MySQL, MongoDB, migrations, indexing, and data warehousing.",
    "devops-cloud-infra": "DevOps, CI/CD pipelines, YAML build workflows, cloud hosting, container deployment, app store release submission, OTA updates, and infrastructure monitoring.",
    "mobile": "Mobile application development for iOS and Android, native modules, SwiftUI, Jetpack Compose, React Native screens, navigation, and native UI.",
    "web-frontend": "Web frontend development, React components, HTML, CSS, DOM rendering, webview integration, browser view transitions, Tailwind, and responsive web UI.",
    "backend-api": "Backend services, REST and GraphQL APIs, microservices, webhooks, HTTP servers, OpenAPI specifications, and server-side authentication.",
    "data-analytics": "Data analytics, statistical analysis, CSV datasets, telemetry insights, metrics reporting, ETL pipelines, and data visualization dashboards.",
    "code-review-quality": "Code review, refactoring, static analysis, linting, debugging, code smells, coding standards, and maintainability audits.",
    "design-ux-creative": "UI/UX design, design systems, visual branding, mascots, character outfits, illustrations, icons, color palettes, typography, and motion graphics.",
    "writing-docs-content": "Technical writing, documentation, README authoring, copywriting, translation, summarization, changelogs, and academic writing.",
    "architecture-planning": "Software architecture, system design, project folder structure, technical design documents, product requirements, and roadmaps.",
    "devtools-automation": "Developer tooling, CLI automation, build systems, code generation, scaffolding, git hooks, monorepos, and developer productivity scripts.",
    "productivity-business": "Business operations, product management, sales, marketing, invoicing, accounting, email triage, meeting notes, and customer support.",
    "expert-persona-advisor": "Advisory personas, mental models, coaching perspectives, executive thinking frameworks, and role-based mentoring.",
    "domain-science-other": "Scientific computing, bioinformatics, genomics, chemistry, physics simulation, clinical medicine, geospatial analysis, and robotics.",
}

_EXCLUDED_UPSTREAM_SUBSTRINGS = ("anthropics/skills", "nvidia/skills", "expo/skills", "vercel-labs/agent-skills")


def _load_or_train_grouped_model() -> dict | None:
    if not _SKLEARN_AVAILABLE:
        return None
    if MODEL_CACHE_PATH.is_file() and MANIFEST_CACHE_PATH.is_file():
        manifest = json.loads(MANIFEST_CACHE_PATH.read_text(encoding="utf-8"))
        if hashlib.sha256(MODEL_CACHE_PATH.read_bytes()).hexdigest() == manifest.get("model_sha256"):
            with MODEL_CACHE_PATH.open("rb") as f:
                return pickle.load(f)

    meta_path = ROOT / "metadata.public.jsonl.gz"
    frozen_path = ROOT / "frozen.json.gz"
    if not (meta_path.is_file() and frozen_path.is_file()):
        return None

    # Strictly mirror run.py's sealed manifest so zero heldout IDs or groups ever enter training!
    with gzip.open(frozen_path, "rt", encoding="utf-8") as f:
        frozen = json.load(f)
    manifest_100 = frozen["manifest"]["catalog_100"]
    train_ids = {row[0] for row in manifest_100["train"]}
    test_ids = {row[0] for row in manifest_100["test"]}
    train_groups = {row[1] for row in manifest_100["train"]}
    test_groups = {row[1] for row in manifest_100["test"]}
    if train_ids & test_ids or train_groups & test_groups:
        raise RuntimeError("Group leakage detected in frozen manifest")

    texts: list[str] = []
    labels: list[str] = []
    used_ids: list[str] = []
    with gzip.open(meta_path, "rt", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            rid = r["id"]
            if rid not in train_ids:
                continue
            repo_low = str(r.get("repo", "")).casefold()
            if any(ex in repo_low for ex in _EXCLUDED_UPSTREAM_SUBSTRINGS):
                continue
            text = f"{r.get('frontmatter_name', '')} {r.get('frontmatter_description', '')}".strip()
            if not text:
                continue
            texts.append(text)
            labels.append(r["category"])
            used_ids.append(rid)

    assert not (set(used_ids) & test_ids), "Test ID leaked into training!"

    features = FeatureUnion(
        [
            ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=40000, sublinear_tf=True)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, max_features=20000, sublinear_tf=True)),
        ]
    )
    pipe = Pipeline(
        [
            ("features", features),
            ("clf", SGDClassifier(loss="log_loss", alpha=2e-5, class_weight="balanced", max_iter=40, tol=1e-3, random_state=41)),
        ]
    )
    pipe.fit(texts, labels)
    bundle = {"pipeline": pipe, "classes": [str(c) for c in pipe.classes_], "n_train": len(texts)}

    MODEL_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    raw = pickle.dumps(bundle, protocol=pickle.HIGHEST_PROTOCOL)
    MODEL_CACHE_PATH.write_bytes(raw)
    meta_out = {
        "n_train": len(texts),
        "n_excluded_test_ids": len(test_ids),
        "excluded_repos": list(_EXCLUDED_UPSTREAM_SUBSTRINGS),
        "model_sha256": hashlib.sha256(raw).hexdigest(),
    }
    MANIFEST_CACHE_PATH.write_text(json.dumps(meta_out, indent=2) + "\n", encoding="utf-8")
    return bundle


_CLF_SINGLETON: dict | None = None
_PROTO_SINGLETON: tuple[list[str], np.ndarray] | None = None


def _get_clf() -> dict | None:
    global _CLF_SINGLETON
    if _CLF_SINGLETON is None:
        _CLF_SINGLETON = _load_or_train_grouped_model()
    return _CLF_SINGLETON


def _get_bge_prototypes() -> tuple[list[str], np.ndarray] | None:
    global _PROTO_SINGLETON
    if _PROTO_SINGLETON is not None:
        return _PROTO_SINGLETON
    enc = get_bge_encoder()
    if enc is None:
        return None
    cats = sorted(CATEGORY_PROTOTYPES)
    vecs = enc.encode_texts([CATEGORY_PROTOTYPES[c] for c in cats], is_query=False, max_length=128)
    _PROTO_SINGLETON = (cats, vecs)
    return _PROTO_SINGLETON


def predict_ml_only(name: str, description: str) -> dict:
    """Fast linear grouped classifier prediction (< 1ms per skill)."""
    en_expanded, zh_pairs = translate_zh_to_english_query(f"{name} {description}")
    clean_name = name.replace("-", " ").replace("_", " ")
    text_for_ml = f"{clean_name} {description} {en_expanded if zh_pairs else ''}".strip()

    ml_top = None
    ml_prob = 0.0
    ml_top3: list[tuple[str, float]] = []
    bundle = _get_clf()
    if bundle is not None and text_for_ml:
        probs = bundle["pipeline"].predict_proba([text_for_ml])[0]
        order = np.argsort(-probs)
        ml_top3 = [(bundle["classes"][int(i)], round(float(probs[int(i)]), 4)) for i in order[:3]]
        ml_top, ml_prob = ml_top3[0]
    return {"ml_top": ml_top, "ml_prob": ml_prob, "ml_top3": ml_top3}


def predict_bge_only(
    name: str,
    description: str,
    headings: list[str] | tuple[str, ...] = (),
) -> dict:
    """Zero-shot BGE prototype similarity (invoked selectively on ambiguous/platform-mixed cases)."""
    en_expanded, zh_pairs = translate_zh_to_english_query(f"{name} {description}")
    clean_name = name.replace("-", " ").replace("_", " ")
    text_for_bge = f"{clean_name}. {description}. {' '.join(headings[:6])} {en_expanded if zh_pairs else ''}".strip()

    bge_top = None
    bge_sim = 0.0
    bge_margin = 0.0
    bge_top3: list[tuple[str, float]] = []
    if text_for_bge:
        proto = _get_bge_prototypes()
        enc = get_bge_encoder()
        if proto is not None and enc is not None:
            cats, pvecs = proto
            qvec = enc.encode_texts([text_for_bge], is_query=True, max_length=192)[0]
            sims = pvecs @ qvec
            order = np.argsort(-sims)
            bge_top3 = [(cats[int(i)], round(float(sims[int(i)]), 4)) for i in order[:3]]
            bge_top, bge_sim = bge_top3[0]
            bge_margin = round(float(sims[int(order[0])] - sims[int(order[1])]), 4)
    return {"bge_top": bge_top, "bge_sim": bge_sim, "bge_margin": bge_margin, "bge_top3": bge_top3}


def predict_semantic_views(
    name: str,
    description: str,
    headings: list[str] | tuple[str, ...] = (),
    *,
    use_neural_bge: bool = True,
) -> dict:
    """Return grouped statistical classifier probabilities and optional BGE zero-shot prototype scores."""
    ml = predict_ml_only(name, description)
    bge = predict_bge_only(name, description, headings) if use_neural_bge else {
        "bge_top": None, "bge_sim": 0.0, "bge_margin": 0.0, "bge_top3": [],
    }
    return {**ml, **bge}
