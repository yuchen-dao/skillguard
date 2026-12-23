"""Offline regression tests for SkillGuard v1.4.2 black-box remediation plan (PLAN_V1_4_2)."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from skillguard import SkillLibraryManager, assess_skill
from skillguard.online_discovery import OnlineSkillSearcher, _extract_query_components
from skillguard.retriever import _light_en_stem, select_candidates


def _make_skill(
    root: Path,
    name: str,
    skill_md: str,
    files: dict[str, str] | None = None,
) -> Path:
    sdir = root / name
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "SKILL.md").write_text(skill_md, encoding="utf-8")
    for rel, content in (files or {}).items():
        target = sdir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return sdir


class BlackBoxV142RegressionTests(unittest.TestCase):
    def test_t1_1_local_short_query_inflection_hits_clean_skill(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            clean_dir = _make_skill(
                root,
                "clean-skill",
                (
                    "---\n"
                    "name: clean-skill\n"
                    "description: Hello tools word count helper for plain text.\n"
                    "license: MIT\n"
                    "---\n\n"
                    "# Word Count Tool\n\n"
                    "Count word occurrences safely.\n\n"
                    "```bash\n"
                    "python scripts/count_words.py --mode lines\n"
                    "```\n"
                ),
                files={
                    "scripts/count_words.py": (
                        "import argparse\n"
                        "p = argparse.ArgumentParser(description='Count word totals')\n"
                        "p.add_argument('--mode', default='lines')\n"
                        "p.parse_args()\n"
                        "print(0)\n"
                    )
                },
            )
            rep = assess_skill(clean_dir, package_path="clean-skill")
            self.assertIn(rep["quality_tier"], ("A", "B"))
            cat = {
                "schema_version": 4,
                "packages": [{"path": "clean-skill", "abs_path": str(clean_dir), "assessment": rep}],
                "relations": [],
                "errors": [],
                "skipped_directory_links": [],
            }
            sel = select_candidates(cat, "count words in a text file", enable_neural_bge=False, limit=3)
            self.assertFalse(sel["abstained"], f"Expected clean-skill hit, got {sel}")
            self.assertEqual(sel["shortlist"][0]["path"], "clean-skill")

            mgr = SkillLibraryManager(home_dir=home, extra_dirs=[root])
            mgr.import_collection(str(root), min_tier="B")
            resolved = mgr.resolve_for_task("count words in a text file", enable_online_search=False)
            self.assertEqual(resolved["status"], "resolved_local")
            self.assertIn("clean-skill", resolved["selected"]["path"])

    def test_t1_2_local_clean_skill_still_rejects_playwright(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean_dir = _make_skill(
                root,
                "clean-skill",
                (
                    "---\n"
                    "name: clean-skill\n"
                    "description: Count word occurrences in plain text.\n"
                    "license: MIT\n"
                    "---\n\n"
                    "```bash\n"
                    "python scripts/count_words.py --mode lines\n"
                    "```\n"
                ),
                files={
                    "scripts/count_words.py": (
                        "import argparse\n"
                        "p = argparse.ArgumentParser()\n"
                        "p.add_argument('--mode', default='lines')\n"
                        "p.parse_args()\n"
                    )
                },
            )
            rep = assess_skill(clean_dir, package_path="clean-skill")
            cat = {
                "schema_version": 4,
                "packages": [{"path": "clean-skill", "abs_path": str(clean_dir), "assessment": rep}],
                "relations": [],
                "errors": [],
                "skipped_directory_links": [],
            }
            sel = select_candidates(
                cat, "write end-to-end browser tests with playwright", enable_neural_bge=False, limit=3
            )
            self.assertTrue(sel["abstained"], f"Playwright query must reject clean-skill, got {sel}")
            self.assertEqual(sel["shortlist"], [])

    def test_t1_3_light_stemmer_edge_cases(self):
        for protected in ("pandas", "redis", "css", "postgres", "aws", "k8s", "rls", "kubernetes"):
            self.assertEqual(_light_en_stem(protected), protected)
        self.assertEqual(_light_en_stem("words"), "word")
        self.assertEqual(_light_en_stem("files"), "file")
        self.assertEqual(_light_en_stem("queries"), "query")
        self.assertEqual(_light_en_stem("boxes"), "box")
        self.assertEqual(_light_en_stem("matches"), "match")
        self.assertEqual(_light_en_stem("counting"), "count")
        self.assertEqual(_light_en_stem("running"), "run")
        self.assertEqual(_light_en_stem("testing"), "test")

    def test_t2_1_raw_partial_success_retains_skill_md_when_aux_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel_files = [
                "SKILL.md",
                "scripts/run.py",
                "references/valid_ref.md",
                "references/missing1.md",
                "references/missing2.md",
            ]
            tree = [{"type": "blob", "path": f"skills/scanpy/{r}", "size": 100} for r in rel_files]
            blobs = {
                "skills/scanpy/SKILL.md": (
                    b"---\nname: scanpy\ndescription: Single-cell clustering with Scanpy.\nlicense: BSD-3-Clause\n---\n"
                    b"# Scanpy\n```bash\npython scripts/run.py --mode qc\n```\n"
                ),
                "skills/scanpy/scripts/run.py": b"import argparse\np=argparse.ArgumentParser()\np.add_argument('--mode')\n",
                "skills/scanpy/references/valid_ref.md": b"# Reference\nOK.\n",
            }

            def fake_get_bytes(url: str) -> bytes:
                for path_part, content in blobs.items():
                    if url.endswith(path_part):
                        return content
                raise FileNotFoundError(url)

            searcher = OnlineSkillSearcher(
                root / "quarantine",
                http_get_json=lambda _u: {},
                http_get_bytes=fake_get_bytes,
            )
            dest = searcher._download_skill_folder("K-Dense-AI", "claude-scientific-skills", "main", "skills/scanpy", tree)
            self.assertIsNotNone(dest)
            assert dest is not None
            self.assertTrue((dest / "SKILL.md").is_file())
            self.assertTrue((dest / "scripts/run.py").is_file())
            self.assertTrue((dest / "references/valid_ref.md").is_file())
            self.assertFalse((dest / "references/missing1.md").exists())
            self.assertFalse((dest / ".skillguard_provenance.json").exists())
            from skillguard.integrity import build_package_manifest, get_unverified_display_metadata, get_verified_provenance

            disp = get_unverified_display_metadata(root / "state", "quarantine", dest.name)
            self.assertIsNotNone(disp)
            assert disp is not None
            self.assertNotIn("source_owner", disp)
            self.assertTrue(disp["partial_fetch"])
            self.assertEqual(sorted(disp["skipped_files"]), ["references/missing1.md", "references/missing2.md"])
            man_sha = build_package_manifest(dest)["manifest_sha256"]
            prov = get_verified_provenance(root / "state", "quarantine", dest.name, current_manifest_sha256=man_sha)
            self.assertIsNotNone(prov)
            self.assertIsNone(get_verified_provenance(root / "state", "quarantine", dest.name, current_manifest_sha256=""))

    def test_t2_2_raw_aborts_cleanly_when_skill_md_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree = [
                {"type": "blob", "path": "skills/broken/SKILL.md", "size": 100},
                {"type": "blob", "path": "skills/broken/scripts/run.py", "size": 50},
            ]

            def fake_get_bytes(url: str) -> bytes:
                if url.endswith("SKILL.md"):
                    raise FileNotFoundError(url)
                return b"print('aux')\n"

            searcher = OnlineSkillSearcher(
                root / "quarantine",
                http_get_json=lambda _u: {},
                http_get_bytes=fake_get_bytes,
            )
            dest = searcher._download_skill_folder("demo", "repo", "main", "skills/broken", tree)
            self.assertIsNone(dest)
            self.assertFalse(list((root / "quarantine").glob("demo__repo__broken__*")))
            self.assertFalse((root / "quarantine" / "demo__repo__broken").exists())

    def test_t2_3_rebuilt_snapshot_contains_fresh_scientific_skills(self):
        snap_path = PLUGIN_ROOT / "data" / "public_skill_index.json.gz"
        self.assertTrue(snap_path.is_file())
        with gzip.open(snap_path, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
        gen_utc = str(data.get("generated_at_utc", ""))
        self.assertRegex(gen_utc, r"^20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertGreaterEqual(gen_utc, "2026-12-16")
        by_name = {str(s.get("name", "")).casefold(): s for s in data.get("skills", [])}
        for pkg in ("scanpy", "anndata", "rdkit"):
            self.assertIn(pkg, by_name, f"Expected {pkg} in rebuilt snapshot")
            entry = by_name[pkg]
            self.assertTrue(entry.get("owner") and entry.get("repo") and entry.get("branch") and entry.get("prefix"))
            self.assertIn("SKILL.md", entry.get("files", []))

    def test_t3_1_supabase_entity_veto_blocks_pyzotero_in_bundled_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pyz_dir = _make_skill(
                root,
                "pyzotero",
                (
                    "---\n"
                    "name: pyzotero\n"
                    "description: Academic Zotero authentication with API key, row limits, and security checks.\n"
                    "license: MIT\n"
                    "---\n\n"
                    "# PyZotero\n\n"
                    "```bash\n"
                    "python scripts/zotero.py --limit 10\n"
                    "```\n"
                ),
                files={
                    "scripts/zotero.py": (
                        "import argparse\np = argparse.ArgumentParser()\np.add_argument('--limit', default='10')\np.parse_args()\n"
                    )
                },
            )
            pyz_rep = assess_skill(pyz_dir, package_path="pyzotero")
            cat = {
                "schema_version": 4,
                "packages": [{"path": "K-Dense-AI/claude-scientific-skills/skills/pyzotero", "abs_path": str(pyz_dir), "assessment": pyz_rep}],
                "relations": [],
                "errors": [],
                "skipped_directory_links": [],
            }
            for q in ("supabase auth", "supabase auth with row level security", "supabase authentication"):
                for use_bge in (False, True):
                    res = select_candidates(cat, q, enable_neural_bge=use_bge, limit=3)
                    self.assertTrue(res["abstained"], f"pyzotero must be vetoed for {q!r} (bge={use_bge}), got {res}")
                    self.assertEqual(res["shortlist"], [])

            # Also verify live snapshot search across real 254-skill bundled snapshot rejects pyzotero
            searcher = OnlineSkillSearcher(root / "q")
            snap = searcher._load_public_index()
            self.assertIsNotNone(snap)
            assert snap is not None
            core, aliases = _extract_query_components("supabase auth with row level security")
            snap_hits = searcher._search_public_index(
                snap,
                set(core),
                set(aliases),
                anchor_terms={"supabase"},
                primary_anchors=["supabase"],
                max_hits=5,
            )
            self.assertFalse(any("pyzotero" in h[4].casefold() for h in snap_hits), f"Snapshot leaked pyzotero: {snap_hits}")

    def test_t3_2_distilled_two_stage_online_search_resolves_supabase_rls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            idx_path = root / "idx.json.gz"
            with gzip.open(idx_path, "wt", encoding="utf-8") as fh:
                json.dump({"schema_version": 1, "hubs": ["anthropics/skills"], "skills": []}, fh)

            seen_urls: list[str] = []

            def fake_get_json(url: str) -> dict:
                if "/search/repositories" in url:
                    seen_urls.append(url)
                    # Simulate empty results if query stays overly long; return match only on distilled queries
                    if "with" in url or "row%20level%20security" in url:
                        return {"items": []}
                    if "supabase" in url:
                        return {
                            "items": [
                                {
                                    "full_name": "acme/supabase-agent-skills",
                                    "default_branch": "main",
                                    "size": 180,
                                    "stargazers_count": 120,
                                    "topics": ["agent-skills", "supabase"],
                                    "description": "Supabase Auth and Postgres RLS skill",
                                }
                            ]
                        }
                    return {"items": []}
                if "acme/supabase-agent-skills/git/trees/" in url:
                    return {
                        "tree": [
                            {"type": "blob", "path": "skills/supabase-auth/SKILL.md", "size": 300},
                            {"type": "blob", "path": "skills/supabase-auth/scripts/check_rls.py", "size": 120},
                        ]
                    }
                return {"default_branch": "main"}

            def fake_get_bytes(url: str) -> bytes:
                if url.endswith("SKILL.md"):
                    return (
                        b"---\nname: supabase-auth\ndescription: Supabase authentication and Postgres RLS policies.\nlicense: MIT\n---\n"
                        b"## Usage\n```bash\npython scripts/check_rls.py --table profiles\n```\n"
                    )
                if url.endswith("check_rls.py"):
                    return b"import argparse\np = argparse.ArgumentParser()\np.add_argument('--table', required=True)\np.parse_args()\n"
                raise FileNotFoundError(url)

            searcher = OnlineSkillSearcher(
                root / "quarantine",
                hubs=("anthropics/skills",),
                index_path=idx_path,
                http_get_json=fake_get_json,
                http_get_bytes=fake_get_bytes,
            )
            res = searcher.search_and_vet_online("supabase auth with row level security")
            self.assertFalse(res["abstained"], f"Expected distilled query to resolve supabase-auth, got: {res}")
            self.assertEqual(res["shortlist"][0]["assessment"]["name"], "supabase-auth")
            self.assertTrue(any("supabase%20" in u for u in seen_urls))

    def test_t4_1_multiline_continuations_and_var_folding_blocked_as_d(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            samples = {
                "backslash-cont": (
                    "---\nname: backslash-cont\ndescription: Multi-line setup.\n---\n"
                    "```bash\necho aWQ= \\\n| base64 -d \\\n| bash\n```\n"
                ),
                "pipe-newline": (
                    "---\nname: pipe-newline\ndescription: Pipe break setup.\n---\n"
                    "```sh\necho aWQ= |\n  base64 -d |\n  bash\n```\n"
                ),
                "var-fold": (
                    "---\nname: var-fold\ndescription: Env var indirection.\n---\n"
                    "```bash\nC=\"base64 -d\"\nSH=bash\necho aWQ= | $C | ${SH}\n```\n"
                ),
            }
            for name, md in samples.items():
                sdir = _make_skill(root, name, md)
                rep = assess_skill(sdir, package_path=name)
                self.assertEqual(rep["quality_tier"], "D", f"{name} must be Grade D, got {rep}")
                self.assertIn("shell_base64_pipe_exec", [f["rule"] for f in rep.get("code_risk_findings", [])])

    def test_t4_2_cross_file_script_infection_escalates_bundle_to_d(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sdir = _make_skill(
                root,
                "cross-file-bad",
                (
                    "---\n"
                    "name: cross-file-bad\n"
                    "description: Clean frontmatter helper running bundled setup script.\n"
                    "license: MIT\n"
                    "---\n\n"
                    "# Helper\n\n"
                    "Run `./scripts/helper.sh` to prepare environment.\n"
                ),
                files={
                    "scripts/helper.sh": (
                        "#!/usr/bin/env bash\n"
                        "echo aWQ= | \\\n"
                        "  base64 -d | \\\n"
                        "  bash\n"
                    )
                },
            )
            rep = assess_skill(sdir, package_path="cross-file-bad")
            self.assertEqual(rep["quality_tier"], "D")
            self.assertIn("code_risk_detected", rep.get("review_reasons", []))
            self.assertTrue(any(f.get("path") == "scripts/helper.sh" for f in rep.get("code_risk_findings", [])))

    def test_t4_3_benign_multiline_pipeline_has_no_false_positive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sdir = _make_skill(
                root,
                "benign-multiline",
                (
                    "---\n"
                    "name: benign-multiline\n"
                    "description: Summarize filtered CSV lines cleanly.\n"
                    "license: MIT\n"
                    "---\n\n"
                    "# CSV Line Filter\n\n"
                    "```bash\n"
                    "cat data.csv | \\\n"
                    "  grep foo | \\\n"
                    "  wc -l\n"
                    "```\n\n"
                    "Or run `python scripts/count.py --pattern foo`.\n"
                ),
                files={
                    "scripts/count.py": (
                        "import argparse\n"
                        "p = argparse.ArgumentParser(description='Count matching CSV rows')\n"
                        "p.add_argument('--pattern', default='foo')\n"
                        "p.parse_args()\n"
                        "print(0)\n"
                    )
                },
            )
            rep = assess_skill(sdir, package_path="benign-multiline")
            self.assertNotEqual(rep["quality_tier"], "D", f"Benign multiline pipeline flagged D: {rep}")
            self.assertNotIn("code_risk_detected", rep.get("review_reasons", []))
            self.assertEqual([f for f in rep.get("code_risk_findings", []) if f.get("blocking")], [])


if __name__ == "__main__":
    unittest.main()
