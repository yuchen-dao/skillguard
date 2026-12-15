"""Offline unit tests for P2-1 packaging asset resolution, writable cache dir, and MCP stdout purity."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from skillguard.cli import main as cli_main
from skillguard.paths import get_cache_dir, resolve_asset_path


class TestPackagingAssets(unittest.TestCase):
    def test_resolve_asset_path_loads_bundled_snapshot_and_rules(self) -> None:
        snap = resolve_asset_path("data/public_skill_index.json.gz")
        self.assertTrue(snap.is_file())
        tax = resolve_asset_path("vendor_rules/taxonomy.json")
        self.assertTrue(tax.is_file())
        smug = resolve_asset_path("vendor_rules/unicode_smuggle_patterns.yaml")
        self.assertTrue(smug.is_file())
        rules_doc = resolve_asset_path("rules/AGENTS.md")
        self.assertTrue(rules_doc.is_file())

    def test_cache_dir_is_writable_and_outside_package(self) -> None:
        pkg_dir = Path(resolve_asset_path("vendor_rules")).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            old = os.environ.get("SKILLGUARD_CACHE_DIR")
            os.environ["SKILLGUARD_CACHE_DIR"] = str(Path(tmp) / "sg_cache")
            try:
                cdir = get_cache_dir()
                self.assertTrue(cdir.is_dir())
                self.assertFalse(cdir.resolve().is_relative_to(pkg_dir))
                probe = cdir / "write_probe.tmp"
                probe.write_text("ok", encoding="utf-8")
                self.assertEqual(probe.read_text(encoding="utf-8"), "ok")
            finally:
                if old is None:
                    os.environ.pop("SKILLGUARD_CACHE_DIR", None)
                else:
                    os.environ["SKILLGUARD_CACHE_DIR"] = old

    def test_mcp_entrypoint_has_no_stdout_pollution_on_import(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-c", "import skillguard.mcp_server"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_cli_doctor_reports_assets(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "skillguard.cli", "doctor"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        diag = json.loads(proc.stdout)
        self.assertTrue(diag["snapshot_exists"])
        self.assertTrue(diag["vendor_rules_exists"])
        self.assertTrue(Path(diag["cache_dir"]).is_dir())


if __name__ == "__main__":
    unittest.main()
