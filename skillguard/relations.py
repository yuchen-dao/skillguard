"""Five-edge evidence-backed skill relation graph builder."""

from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath
import re
try:
    from sklearn.feature_extraction.text import TfidfVectorizer
except ImportError:  # pragma: no cover - optional dependency
    TfidfVectorizer = None  # type: ignore[assignment]


class _DisjointSet:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


_DELEGATION_RE = re.compile(r"(?i)(?:route|refer|delegate|invoke|use|see)\s+(?:to\s+)?`([a-z0-9][a-z0-9._-]{1,64})`")


def connect_relations(packages: list[dict]) -> list[dict]:
    """Build 5 typed relation edges across a screened package collection.

    Edge kinds:
      1. ``document_refers_to_file`` (sibling first, then collection-unique owner)
      2. ``nested_subskill_of`` (parent/child package ownership)
      3. ``near_duplicate_cluster`` (exact doc_sha256 or TF-IDF >= 0.85 clone family)
      4. ``explicit_skill_dependency`` (declared dependencies / delegation links)
      5. ``similar_purpose_candidate`` (top-3 discovery neighbors)
    """
    names: dict[str, list[dict]] = defaultdict(list)
    texts: list[str] = []
    doc_texts: list[str] = []

    for item in packages:
        r = item["assessment"]
        pkg_name = PurePosixPath(item["path"]).name
        names[pkg_name].append(item)
        purpose = r["declared_tags"].get("purpose", "")
        pp = r.get("purpose_profile", {})
        primary = pp.get("resolved_functional") or pp.get("primary_functional") or r.get("category") or ""
        sub_cats = " ".join(s["id"] for s in pp.get("sub_categories", []))
        caps = " ".join(r.get("evidence_capabilities", r.get("capability_tags", [])))
        texts.append(f"{pkg_name} {purpose} {primary} {sub_cats} {caps}".strip())
        doc_texts.append((r.get("declared_tags", {}).get("purpose", "") + " " + " ".join(r.get("context_profile", {}).get("headings", []))).strip())

    edges: list[dict] = []

    # 1. similar_purpose_candidate
    if TfidfVectorizer is not None and len(packages) > 1 and any(t.strip() for t in texts):
        vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5))
        mat = vec.fit_transform(texts)
        for i, item in enumerate(packages):
            scores = (mat[i] @ mat.T).tocoo()
            peers = sorted(
                ((v, j) for j, v in zip(scores.col, scores.data) if j != i and v >= 0.15),
                key=lambda p: (-p[0], packages[p[1]]["path"]),
            )[:3]
            edges.extend(
                {
                    "kind": "similar_purpose_candidate",
                    "source": item["path"],
                    "target": packages[j]["path"],
                    "score": round(float(v), 4),
                }
                for v, j in peers
            )

    # 2. near_duplicate_cluster (exact doc sha256 or high text similarity >= 0.85)
    n = len(packages)
    uf = _DisjointSet(n)
    by_doc_sha: dict[str, list[int]] = defaultdict(list)
    for idx, item in enumerate(packages):
        sha = item["assessment"]["identity"]["document_sha256"]
        by_doc_sha[sha].append(idx)
    for idxs in by_doc_sha.values():
        for idx in idxs[1:]:
            uf.union(idxs[0], idx)

    if TfidfVectorizer is not None and n > 1 and any(doc_texts):
        # Never collapse a package with another package it explicitly references
        path_to_idx = {item["path"]: idx for idx, item in enumerate(packages)}
        explicit_ref_pairs: set[tuple[int, int]] = set()
        for idx, item in enumerate(packages):
            for ref in item["assessment"].get("external_refs", []):
                for target_item in names.get(ref["owner"], []):
                    t_idx = path_to_idx[target_item["path"]]
                    explicit_ref_pairs.add((min(idx, t_idx), max(idx, t_idx)))
        dvec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5))
        dmat = dvec.fit_transform(doc_texts)
        sim_mat = (dmat @ dmat.T).tocoo()
        for i, j, val in zip(sim_mat.row, sim_mat.col, sim_mat.data):
            if i < j and val >= 0.85 and (int(i), int(j)) not in explicit_ref_pairs:
                uf.union(int(i), int(j))

    clusters: dict[int, list[int]] = defaultdict(list)
    for i in range(n):
        clusters[uf.find(i)].append(i)
    for root_idx, members in clusters.items():
        rep_path = min(packages[i]["path"] for i in members)
        cluster_id = f"cluster:{packages[root_idx]['assessment']['identity']['document_sha256'][:12]}"
        for i in members:
            packages[i]["assessment"]["duplicate_cluster_id"] = cluster_id
        if len(members) > 1:
            for i in members:
                if packages[i]["path"] != rep_path:
                    edges.append({
                        "kind": "near_duplicate_cluster",
                        "source": packages[i]["path"],
                        "target": rep_path,
                        "cluster_id": cluster_id,
                    })

    # 3. nested_subskill_of
    pkg_paths = {item["path"] for item in packages}
    for item in packages:
        parent_rel = item.get("parent_package") or item["assessment"].get("identity", {}).get("parent_package")
        if parent_rel and parent_rel in pkg_paths:
            edges.append({
                "kind": "nested_subskill_of",
                "source": item["path"],
                "target": parent_rel,
            })

    # 4. document_refers_to_file (sibling scope first, then collection-unique owner)
    for item in packages:
        source_path = PurePosixPath(item["path"])
        for ref in item["assessment"].get("external_refs", []):
            candidates = names.get(ref["owner"], [])
            siblings = [p for p in candidates if PurePosixPath(p["path"]).parent == source_path.parent]
            scope = "unverified"
            target = None
            if len(siblings) == 1:
                target = siblings[0]
                scope = "sibling"
            elif not siblings and len(candidates) == 1:
                target = candidates[0]
                scope = "collection_unique"
            elif len(siblings) > 1 or len(candidates) > 1:
                scope = "ambiguous_owner"

            digest = target["assessment"]["file_hashes"].get(ref["target"]) if target else None
            complete = bool(target and target["assessment"]["identity"]["file_manifest_sha256"])
            status = "present_in_sibling" if digest else "missing_in_sibling" if complete else "unverified"
            edges.append({
                "kind": "document_refers_to_file",
                "source": item["path"],
                "line": ref["line"],
                "owner": ref["owner"],
                "file": ref["target"],
                "target": target["path"] if target else None,
                "file_sha256": digest,
                "status": status,
                "resolution_scope": scope,
            })

    # 5. explicit_skill_dependency
    seen_dep_edges: set[tuple[str, str]] = set()
    for item in packages:
        src = item["path"]
        own_name = PurePosixPath(src).name
        mentioned = set()
        for ref in item["assessment"].get("external_refs", []):
            mentioned.add(ref["owner"])
        purpose_and_headings = item["assessment"].get("declared_tags", {}).get("purpose", "") + "\n" + "\n".join(
            item["assessment"].get("context_profile", {}).get("headings", [])
        )
        for m in _DELEGATION_RE.finditer(purpose_and_headings):
            mentioned.add(m[1])
        for target_name in sorted(mentioned):
            if target_name == own_name:
                continue
            cands = names.get(target_name, [])
            if len(cands) == 1:
                dst = cands[0]["path"]
                if (src, dst) not in seen_dep_edges:
                    seen_dep_edges.add((src, dst))
                    edges.append({"kind": "explicit_skill_dependency", "source": src, "target": dst})

    return edges
