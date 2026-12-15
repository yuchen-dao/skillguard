"""Offline unit tests validating PLAN.md fixes for cold-start online discovery and abstention gates."""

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

from skillguard import assess_skill
from skillguard.online_discovery import (
    OnlineSkillSearcher,
    _extract_query_components,
    _is_strong_snapshot_match,
    _score_repo_metadata,
)
from skillguard.retriever import _ZH_BRIDGE_GENERIC_EN, select_candidates


class OnlineColdStartPlanTests(unittest.TestCase):
    def test_extract_query_filters_pure_numbers(self):
        wc_core, _ = _extract_query_components("2026年世界杯小组赛出线规则介绍")
        self.assertNotIn("2026", wc_core)

        dev_core, _ = _extract_query_components("React 19 和 ES6 开发")
        self.assertNotIn("19", dev_core)
        self.assertIn("react", dev_core)
        self.assertIn("es6", dev_core)

    def test_strong_snap_rejects_umbrella_and_foreign_platform(self):
        cand_expo = {
            "leaf": "expo-examples",
            "name": "expo-examples",
            "description": "Collection of Expo examples including Stripe billing and auth.",
            "headings": "Examples",
        }
        self.assertFalse(
            _is_strong_snapshot_match(
                cand_expo,
                ["stripe", "webhook", "subscription"],
                {"stripe", "webhook", "subscription", "billing"},
            )
        )
        # Regression check: explicit Expo query still accepts expo-examples
        self.assertTrue(
            _is_strong_snapshot_match(
                cand_expo,
                ["expo", "examples"],
                {"expo", "react", "native", "examples"},
            )
        )

        # End-to-end mock: umbrella snapshot hit triggers live search and lets dedicated Stripe skill win
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            idx_path = root / "idx.json.gz"
            idx_data = {
                "schema_version": 1,
                "hubs": ["expo/skills"],
                "skills": [
                    {
                        "owner": "expo",
                        "repo": "skills",
                        "branch": "main",
                        "prefix": "plugins/expo/skills/expo-examples",
                        "name": "expo-examples",
                        "description": "Expo app examples covering stripe payments and navigation.",
                        "headings": ["Stripe Example"],
                        "files": ["SKILL.md", "scripts/demo.py"],
                    }
                ],
            }
            with gzip.open(idx_path, "wt", encoding="utf-8") as fh:
                json.dump(idx_data, fh)

            seen_searches: list[str] = []

            def fake_get_json(url: str) -> dict:
                if "/search/repositories" in url:
                    seen_searches.append(url)
                    return {
                        "items": [
                            {
                                "full_name": "acme/stripe-agent-skills",
                                "default_branch": "main",
                                "description": "Dedicated Stripe agent skills for subscriptions and webhooks",
                                "topics": ["agent-skills", "skills"],
                                "size": 200,
                                "stargazers_count": 300,
                            }
                        ]
                    }
                if "acme/stripe-agent-skills/git/trees/" in url:
                    return {
                        "tree": [
                            {"type": "blob", "path": "skills/stripe/SKILL.md", "size": 240},
                            {"type": "blob", "path": "skills/stripe/scripts/verify_webhook.py", "size": 120},
                        ]
                    }
                if "expo/skills/git/trees/" in url:
                    return {
                        "tree": [
                            {"type": "blob", "path": "plugins/expo/skills/expo-examples/SKILL.md", "size": 200},
                            {"type": "blob", "path": "plugins/expo/skills/expo-examples/scripts/demo.py", "size": 100},
                        ]
                    }
                return {"default_branch": "main"}

            def fake_get_bytes(url: str) -> bytes:
                if "acme/stripe-agent-skills" in url and url.endswith("SKILL.md"):
                    return (
                        b"---\nname: stripe\ndescription: Stripe subscriptions and webhook signature verification.\nlicense: MIT\n---\n"
                        b"## Usage\n```bash\npython scripts/verify_webhook.py --secret whsec_123\n```\n"
                    )
                if "acme/stripe-agent-skills" in url and url.endswith("verify_webhook.py"):
                    return b"import argparse\np = argparse.ArgumentParser()\np.add_argument('--secret', required=True)\n"
                if "expo/skills" in url and url.endswith("SKILL.md"):
                    return (
                        b"---\nname: expo-examples\ndescription: Expo example showcase featuring stripe demo.\nlicense: MIT\n---\n"
                        b"## Usage\n```bash\npython scripts/demo.py --app expo\n```\n"
                    )
                if "expo/skills" in url and url.endswith("demo.py"):
                    return b"import argparse\np = argparse.ArgumentParser()\np.add_argument('--app', required=True)\n"
                raise FileNotFoundError(url)

            s = OnlineSkillSearcher(
                root / "q",
                hubs=("expo/skills",),
                index_path=idx_path,
                http_get_json=fake_get_json,
                http_get_bytes=fake_get_bytes,
            )
            res = s.search_and_vet_online("使用 Stripe 集成订阅支付与 Webhook 验签", max_candidates=4)
            self.assertTrue(seen_searches)
            self.assertFalse(res.get("abstained"))
            self.assertTrue(res["shortlist"])
            self.assertIn("acme__stripe-agent-skills", res["shortlist"][0]["path"])

    def test_live_search_relevance_sort_and_round2_dedup(self):
        # Also verify metadata scorer promotes anchor + skill repos over unrelated high-star noise
        high_fit = _score_repo_metadata(
            {"full_name": "remotion-dev/skills", "description": "Agent skills for Remotion video", "topics": ["agent-skills"], "stargazers_count": 400},
            "remotion",
        )
        noise = _score_repo_metadata(
            {"full_name": "random/awesome-links", "description": "Random curated video links", "topics": [], "stargazers_count": 9000},
            "remotion",
        )
        self.assertGreater(high_fit, noise)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            idx_path = root / "idx.json.gz"
            with gzip.open(idx_path, "wt", encoding="utf-8") as fh:
                json.dump({"schema_version": 1, "hubs": ["anthropics/skills"], "skills": []}, fh)

            seen_search_urls: list[str] = []
            tree_fetches: list[str] = []

            def fake_get_json(url: str) -> dict:
                if "/search/repositories" in url:
                    seen_search_urls.append(url)
                    if "remotion%20agent%20skills" in url or "remotion%20SKILL.md" in url or "remotion%20skills" in url:
                        return {
                            "items": [
                                {
                                    "full_name": "TouKenAI/TK-koubo-video",
                                    "default_branch": "main",
                                    "description": "Remotion agent skills draft",
                                    "size": 500,
                                    "stargazers_count": 50,
                                }
                            ]
                        }
                    if "claude%20skill" in url or "mcp%20skill" in url:
                        return {
                            "items": [
                                {
                                    "full_name": "TouKenAI/TK-koubo-video",
                                    "default_branch": "main",
                                    "description": "Remotion agent skills draft",
                                    "size": 500,
                                    "stargazers_count": 50,
                                },
                                {
                                    "full_name": "remotion-dev/skills",
                                    "default_branch": "main",
                                    "description": "Official Remotion Claude agent skills",
                                    "topics": ["agent-skills"],
                                    "size": 400,
                                    "stargazers_count": 1200,
                                },
                            ]
                        }
                    return {"items": []}
                if "TouKenAI/TK-koubo-video/git/trees/" in url:
                    tree_fetches.append("TK-koubo-video")
                    return {
                        "tree": [
                            {"type": "blob", "path": "skills/TK-koubo-video/SKILL.md", "size": 180},
                            {"type": "blob", "path": "skills/TK-koubo-video/references/notes.md", "size": 40},
                        ]
                    }
                if "remotion-dev/skills/git/trees/" in url:
                    tree_fetches.append("remotion-dev")
                    return {
                        "tree": [
                            {"type": "blob", "path": "skills/remotion/SKILL.md", "size": 240},
                            {"type": "blob", "path": "skills/remotion/scripts/render.py", "size": 120},
                        ]
                    }
                return {"default_branch": "main"}

            def fake_get_bytes(url: str) -> bytes:
                if "TK-koubo-video" in url and url.endswith("notes.md"):
                    return b"# Notes\nDraft notes.\n"
                if "TK-koubo-video" in url:
                    return (
                        b"---\nname: TK-koubo-video\ndescription: Remotion video generation.\nlicense: MIT\n---\n"
                        b"See [render guide](references/missing_guide.md) and `references/missing_spec.md`.\n"
                    )
                if "remotion-dev/skills" in url and url.endswith("SKILL.md"):
                    return (
                        b"---\nname: remotion\ndescription: Programmatic React video creation with Remotion.\nlicense: MIT\n---\n"
                        b"## Usage\n```bash\npython scripts/render.py --comp Main\n```\n"
                    )
                if "remotion-dev/skills" in url and url.endswith("render.py"):
                    return b"import argparse\np = argparse.ArgumentParser()\np.add_argument('--comp', required=True)\n"
                raise FileNotFoundError(url)

            s = OnlineSkillSearcher(
                root / "q",
                hubs=("anthropics/skills",),
                index_path=idx_path,
                http_get_json=fake_get_json,
                http_get_bytes=fake_get_bytes,
            )
            res = s.search_and_vet_online("Remotion programmatic video creation in React", max_candidates=4)
            self.assertTrue(any("size%3A%3C%3D60000" in u and "per_page=8" in u for u in seen_search_urls))
            self.assertTrue(any("remotion%20skills" in u and "sort=" not in u for u in seen_search_urls))
            # TK-koubo-video must not be rescanned in Round 2; remotion-dev wins cleanly
            self.assertEqual(tree_fetches.count("TK-koubo-video"), 1)
            self.assertFalse(res.get("abstained"))
            self.assertTrue(res["shortlist"])
            self.assertIn("remotion-dev__skills", res["shortlist"][0]["path"])
            self.assertTrue(any("TK-koubo-video" in q.get("path", "") for q in res.get("quarantined_blocked", [])))

    def test_quarantined_primary_snap_prunes_unrelated_survivors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            idx_path = root / "idx.json.gz"
            idx_data = {
                "schema_version": 1,
                "hubs": ["anthropics/skills", "K-Dense-AI/claude-scientific-skills"],
                "skills": [
                    {
                        "owner": "anthropics",
                        "repo": "skills",
                        "branch": "main",
                        "prefix": "skills/webapp-testing",
                        "name": "webapp-testing",
                        "description": "Playwright end-to-end browser testing toolkit.",
                        "headings": ["Playwright Testing"],
                        "files": ["SKILL.md"],
                    },
                    {
                        "owner": "K-Dense-AI",
                        "repo": "claude-scientific-skills",
                        "branch": "main",
                        "prefix": "skills/fictiv",
                        "name": "fictiv",
                        "description": "Automated browser CAD quote and manufacturing automation integration.",
                        "headings": ["Browser Quote Automation"],
                        "files": ["SKILL.md", "scripts/quote.py"],
                    },
                ],
            }
            with gzip.open(idx_path, "wt", encoding="utf-8") as fh:
                json.dump(idx_data, fh)

            def fake_get_json(url: str) -> dict:
                if "/search/repositories" in url:
                    return {"items": []}
                return {"default_branch": "main"}

            def fake_get_bytes(url: str) -> bytes:
                if "webapp-testing/SKILL.md" in url:
                    return (
                        b"---\nname: webapp-testing\ndescription: Playwright end-to-end testing.\n---\n"
                        b"Run `scripts/missing_playwright_runner.py`.\n"
                    )
                if "fictiv/SKILL.md" in url:
                    return (
                        b"---\nname: fictiv\ndescription: Browser manufacturing automation quote workflow.\nlicense: MIT\n---\n"
                        b"## Usage\n```bash\npython scripts/quote.py --cad part.step\n```\n"
                    )
                if "fictiv/scripts/quote.py" in url:
                    return b"import argparse\np = argparse.ArgumentParser()\np.add_argument('--cad', required=True)\n"
                raise FileNotFoundError(url)

            s = OnlineSkillSearcher(
                root / "q",
                hubs=("anthropics/skills", "K-Dense-AI/claude-scientific-skills"),
                index_path=idx_path,
                http_get_json=fake_get_json,
                http_get_bytes=fake_get_bytes,
            )
            res = s.search_and_vet_online("Playwright end-to-end browser testing automation", max_candidates=4)
            self.assertTrue(res.get("abstained"))
            self.assertEqual(res.get("shortlist"), [])
            self.assertTrue(any("webapp-testing" in q.get("path", "") for q in res.get("quarantined_blocked", [])))

    def test_zh_gate_blocks_year_and_generic_cedict_noise(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scroll_dir = root / "AIwithhassan__lets-scroll"
            scroll_dir.mkdir(parents=True)
            (scroll_dir / "SKILL.md").write_text(
                "---\nname: lets-scroll\ndescription: World-class scroll animation group library.\nlicense: MIT\n---\n"
                "## Introduction and Rules\nCopyright 2026. Rules and introduction for scroll group stage.\n"
                "```javascript\nwindow.scrollTo({ top: 0 });\n```\n",
                encoding="utf-8",
            )
            cat = {
                "schema_version": 4,
                "packages": [
                    {"path": scroll_dir.name, "assessment": assess_skill(scroll_dir, package_path=scroll_dir.name)},
                ],
                "relations": [],
                "errors": [],
                "skipped_directory_links": [],
            }
            ranked = select_candidates(cat, "2026年世界杯小组赛出线规则介绍", limit=3)
            self.assertTrue(ranked["abstained"])
            self.assertEqual(ranked["shortlist"], [])

    def test_en_gate_blocks_missing_primary_anchor_in_small_pool(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fictiv_dir = root / "K-Dense-AI__claude-scientific-skills__fictiv"
            (fictiv_dir / "scripts").mkdir(parents=True)
            (fictiv_dir / "SKILL.md").write_text(
                "---\nname: fictiv\ndescription: Automation testing workflow engine for manufacturing quotes.\nlicense: MIT\n---\n"
                "## Usage\n```bash\npython scripts/run.py --quote id\n```\n",
                encoding="utf-8",
            )
            (fictiv_dir / "scripts" / "run.py").write_text("import argparse\np = argparse.ArgumentParser()\np.add_argument('--quote')\n", encoding="utf-8")
            cat = {
                "schema_version": 4,
                "packages": [
                    {"path": fictiv_dir.name, "assessment": assess_skill(fictiv_dir, package_path=fictiv_dir.name)},
                ],
                "relations": [],
                "errors": [],
                "skipped_directory_links": [],
            }
            ranked = select_candidates(
                cat,
                "Playwright end-to-end browser testing automation",
                primary_anchors=["playwright"],
                limit=3,
            )
            self.assertTrue(ranked["abstained"])
            self.assertEqual(ranked["shortlist"], [])

    def test_track1_track2_regression_guards(self):
        # Technical domain words must NEVER be accidentally added to _ZH_BRIDGE_GENERIC_EN
        for tech_tok in ("chart", "table", "file", "code", "spreadsheet", "excel", "astronomy", "molecular"):
            self.assertNotIn(tech_tok, _ZH_BRIDGE_GENERIC_EN)

        # Typical Track 1 snapshot items remain strong matches
        self.assertTrue(
            _is_strong_snapshot_match(
                {"leaf": "scanpy", "name": "scanpy", "description": "Single-cell RNA-seq clustering analysis.", "headings": "UMAP"},
                ["single-cell", "rna-seq", "scanpy"],
                {"single-cell", "rna-seq", "scanpy"},
            )
        )
        # Track 2 Excel bilingual query + clean audit-xls keeps working
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xls_dir = root / "fivetaku__claude-office-skills__audit-xls"
            (xls_dir / "scripts").mkdir(parents=True)
            (xls_dir / "SKILL.md").write_text(
                "---\nname: audit-xls\ndescription: Audit and build Excel financial spreadsheets and formulas.\nlicense: MIT\n---\n"
                "## Usage\n```bash\npython scripts/audit.py --book model.xlsx\n```\n",
                encoding="utf-8",
            )
            (xls_dir / "scripts" / "audit.py").write_text("import argparse\np = argparse.ArgumentParser()\np.add_argument('--book')\n", encoding="utf-8")
            cat = {
                "schema_version": 4,
                "packages": [{"path": xls_dir.name, "assessment": assess_skill(xls_dir, package_path=xls_dir.name)}],
                "relations": [],
                "errors": [],
                "skipped_directory_links": [],
            }
            ranked = select_candidates(
                cat,
                "生成并编辑带公式格式的 Excel 财务报表",
                primary_anchors=["excel", "financial", "spreadsheet"],
                limit=3,
            )
            self.assertFalse(ranked["abstained"])
            self.assertEqual(ranked["shortlist"][0]["path"], xls_dir.name)


if __name__ == "__main__":
    unittest.main()
