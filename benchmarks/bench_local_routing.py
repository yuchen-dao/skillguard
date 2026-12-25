"""Deterministic, benign synthetic local-routing benchmark.

No external skills, APIs, network, or model downloads. Distinguishes routing
from end-to-end public resolve. Synthetic labels are not production recall.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import tempfile
from time import perf_counter
from unittest.mock import patch

from skillguard.library_manager import SkillLibraryManager
from skillguard.local_route_index import LocalRouteIndex
from skillguard.mcp_server import SkillGuardMCPServer
from skillguard.retriever import select_candidates

# Ten different objects per family; procedures and examples depend on the object.
FAMILIES = {
    "pandas": "series dataframe index column category timestamp period interval groupby nullable",
    "polars": "lazyframe expression schema parquet partition dtype join window struct list",
    "excel": "workbook worksheet formula pivot chart cell range conditionalformat filter table",
    "numpy": "ndarray dimension matrix scalar shape dtype mask percentile stride axis",
    "matplotlib": "figure axes legend subplot linechart scatter heatmap histogram colorbar annotation",
    "seaborn": "facetgrid pairplot boxplot violinplot palette density catplot relplot regressionplot jointplot",
    "scipy": "interpolation integral spline optimizer signal distribution sparse statistic distance fft",
    "sympy": "symbol polynomial equation derivative integral limit substitution factor expression series",
    "sqlite": "table column view index schema row constraint transaction aggregate cursor",
    "duckdb": "relation parquet csv arrow schema join aggregate partition window projection",
    "postgresql": "table materializedview index sequence column schema constraint aggregate snapshot relation",
    "pydantic": "model field alias validator schema enumeration dataclass settings union serializer",
    "fastapi": "endpoint response request body parameter router dependency schema header lifespan",
    "flask": "route blueprint template response request cookie session context redirect converter",
    "django": "model queryset migration template form field manager fixture admin paginator",
    "pytest": "fixture parameter assertion marker collection report snapshot duration testcase session",
    "playwright": "viewport screenshot locator page context navigation trace selector snapshot input",
    "selenium": "webdriver locator element frame window selector wait form screenshot navigation",
    "jinja": "template macro filter block variable loop inheritance whitespace environment include",
    "openpyxl": "workbook sheet cell style font alignment border formula chart range",
    "pillow": "image crop thumbnail palette mode channel resize filter histogram rotation",
    "opencv": "frame contour image mask threshold kernel grayscale resize histogram edge",
    "rdkit": "molecule atom bond conformer descriptor fingerprint scaffold substructure ring reaction",
    "biopython": "sequence alignment record motif feature organism alphabet residue accession translation",
    "scanpy": "anndata obs var embedding neighbors cluster marker umap layer batch",
    "networkx": "graph node edge path component degree centrality tree adjacency layout",
    "geopandas": "geodataframe geometry polygon point projection coordinate intersection buffer dissolve overlay",
    "astropy": "skycoord quantity unit catalog array table coordinate frame time wavelength",
    "xarray": "dataarray dataset coordinate dimension attribute encoding chunk index selection reduction",
    "altair": "chart encoding mark legend scale axis dataset transform layer facet",
}
PROCEDURES = {
    "comparison": "Keep two small sample records and compare each displayed field. Note any changed values.",
    "formatting": "Choose one consistent display form, then check the expected labels and spacing.",
    "validation": "List the expected inputs, check each result against the expected value, and record mismatches.",
    "summary": "Count the records by label, list the two totals, and compare the totals against a manual count.",
    "documentation": "Describe the input fields, show a small example, and write a concise explanation of its result.",
    "inspection": "Inspect the sample object and report the observed attributes without changing the source data.",
    "classification": "Assign each example to an expected category, then compare the categories with a reference list.",
    "conversion": "Preserve an original sample, express the fields in the new representation, and compare the values.",
    "selection": "Choose the matching sample records according to a simple stated condition, and check rejected examples.",
    "organization": "Put the sample records in a consistent order and check the expected first and last labels.",
}


def generate(folder):
    labels = []
    digest = hashlib.sha256()
    for family, objects in FAMILIES.items():
        for obj in objects.split():
            for procedure, guide in PROCEDURES.items():
                slug = f"{family}-{obj}-{procedure}"
                dest = folder / slug
                dest.mkdir()
                label = f"{family} {obj} {procedure}"
                doc = f"""---
name: {slug}
description: {label} for a small, local example.
---
# {label}
## Usage
Use a miniature {obj} sample while documenting {family} behavior.
{guide} Create a two-record demonstration for this {procedure} exercise.
## Example
~~~python
sample = ["{obj}", "{procedure}"]
assert sample[0] == "{obj}"
assert sample[1] == "{procedure}"
~~~
## Verification
Review the {obj} sample and confirm that the {procedure} result contains the expected records.
Keep the reference sample unchanged.
"""
                data = doc.encode("utf-8")
                (dest / "SKILL.md").write_bytes(data)
                digest.update(slug.encode() + b"\0" + data)
                labels.append((label, slug))
    return labels, digest.hexdigest()


def timed(fn, *args, **kwargs):
    t = perf_counter()
    result = fn(*args, **kwargs)
    return result, (perf_counter() - t) * 1000


def metrics(values):
    ranks = sorted(values)
    return {"n": len(ranks), **{f"p{q}": round(ranks[round((len(ranks)-1)*q/100)], 3)
                              for q in (50, 95, 99)}, "max": round(ranks[-1], 3)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--queries", type=int, default=60)
    options = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp, patch.dict("os.environ", {"SKILLGUARD_EXTRA_DIRS": ""}), \
         patch("skillguard.retriever.get_bge_encoder", return_value=None):
        root = Path(tmp)
        mgr = SkillLibraryManager(root / "home")
        labels, corpus_sha = generate(mgr.library_dir)
        rng = random.Random(1215)
        selected = rng.sample(labels, options.queries)
        print(json.dumps({"phase": "corpus", "n": len(labels), "corpus_sha256": corpus_sha}), flush=True)
        # This uses the actual scanner and actual persistent local catalog.
        catalog, cold_scan = timed(mgr._scan_local_roots)
        index, cold_index = timed(LocalRouteIndex, catalog["packages"], mgr.state_dir / "local_route.sqlite")
        catalog["_local_route_index"] = index
        print(json.dumps({"phase": "cold", "scan_ms": cold_scan, "index_ms": cold_index,
                          "assessed": len(catalog["packages"]), "tiers": catalog["quality_tier_counts"],
                          "backend": index.backend}), flush=True)
        # Primitive FTS candidate retrieval (only; not public resolve).
        fts_times = []
        for query, _ in labels:
            _, ms = timed(index.bm25_hits, query.split())
            fts_times.append(ms)
        print(json.dumps({"phase": "candidate_postings", "backend": index.backend,
                          "3000_queries": metrics(fts_times)}), flush=True)
        fast, reference, public, correct, parity, public_status = [], [], [], 0, 0, Counter()
        server = SkillGuardMCPServer(mgr)
        for query, expected in selected:
            actual, ms = timed(select_candidates, catalog, query, enable_neural_bge=False)
            fast.append(ms)
            old_cat = {k: v for k, v in catalog.items() if k != "_local_route_index"}
            prior, ms = timed(select_candidates, old_cat, query, enable_neural_bge=False)
            reference.append(ms)
            parity += actual == prior
            result, ms = timed(server._call_tool, "resolve_skill_for_task",
                               {"task": query, "enable_online_search": False, "token_budget": 400})
            public.append(ms)
            public_status[result["status"]] += 1
            matched = bool(result.get("selected") and result["selected"]["rel_path"] == expected)
            correct += matched
            print(json.dumps({"phase": "query_sample", "query": query, "expected": expected,
                              "actual": (result.get("selected") or {}).get("rel_path"),
                              "status": result["status"], "rank_parity": actual == prior,
                              "indexed_ms": fast[-1], "reference_ms": reference[-1],
                              "public_ms": public[-1], "matched": matched}), flush=True)
        print(json.dumps({"phase": "warm", "candidate_postings_3000": metrics(fts_times),
                          "indexed_rank": metrics(fast), "reference_rank": metrics(reference),
                          "public_resolve": metrics(public), "rank_parity": parity,
                          "labeled_top1": correct, "public_status": dict(public_status)}), flush=True)
        mgr.invalidate_cache()
        restarted = SkillLibraryManager(root / "home")
        srv2 = SkillGuardMCPServer(restarted)
        (query, target) = selected[0]
        result, restart_ms = timed(srv2._call_tool, "resolve_skill_for_task",
                                   {"task": query, "enable_online_search": False})
        idx = restarted._hot_catalog["_local_route_index"]
        print(json.dumps({"phase": "restart", "resolve_ms": restart_ms,
                          "cache_hits": idx.cache_hits, "cache_misses": idx.cache_misses,
                          "match": bool(result.get("selected") and result["selected"]["rel_path"] == target)}), flush=True)
        restarted.invalidate_cache()


if __name__ == "__main__":
    main()
