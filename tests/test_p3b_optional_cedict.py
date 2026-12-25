"""Tiny, inert, hand-written dictionary fixtures. These are not CC-CEDICT releases."""
from contextlib import redirect_stdout
import gzip
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from skillguard.bilingual_dict import cedict_status, load_cedict, resolve_cedict_path, translate_zh_terms, translate_zh_to_english_query
from skillguard.cedict_asset import CEDICT_FILENAME, import_dictionary, manifest_path
from skillguard.cli import main
from skillguard.library_manager import SkillLibraryManager
from skillguard.query_planner import build_query_plan

FIXTURE = ("#! version=fixture-only\n#! entries=2\n"
           "古典 古典 [gu3 dian3] /classical/reference/\n"
           "桂花 桂花 [gui4 hua1] /osmanthus/fragrant flower/\n").encode("utf-8")
VERSION = "test-only hand-written fixture"


class OptionalDictionaryTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.models = self.root / "models"
        self.source = self.root / "test-fixture.txt"
        self.source.write_bytes(FIXTURE)
        for mocker in (patch.dict("os.environ", {"SKILLGUARD_MODEL_DIR": str(self.models),
                                                "SKILLGUARD_HOME": str(self.root / "sg-home"),
                                                "SKILLGUARD_EXTRA_DIRS": ""}),
                       patch("skillguard.online_discovery._probe_github_token", return_value=None),
                       patch.object(Path, "home", return_value=self.root),
                       # This suite tests the missing/fixture environment independently of bundled data.
                       patch("skillguard.bilingual_dict.__file__", str(self.root / "unbundled" / "skillguard" / "bilingual_dict.py"))):
            mocker.start()
            self.addCleanup(mocker.stop)

    @staticmethod
    def cli(args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(args)
        return rc, json.loads(buf.getvalue())

    def install(self):
        return import_dictionary(self.source, self.models, data_version=VERSION)

    def test_offline_cli_import_and_truthful_doctor(self):
        rc, missing = self.cli(["doctor"])
        self.assertEqual(rc, 0)
        self.assertFalse(missing["cedict"]["ready"])
        self.assertEqual(missing["cedict"]["status"], "missing")
        rc, meta = self.cli(["import-cedict", str(self.source), "--data-version", VERSION,
                             "--source-sha256", hashlib.sha256(FIXTURE).hexdigest()])
        self.assertEqual(rc, 0)
        self.assertEqual(meta["entry_count"], 2)
        self.assertEqual(meta["data_version"], VERSION)
        self.assertEqual(meta["license"], "CC-BY-SA-4.0")
        self.assertEqual(meta["provenance"], "user_supplied_not_authenticated")
        self.assertEqual(meta["upstream_headers"]["version"], "fixture-only")
        path = self.models / CEDICT_FILENAME
        self.assertEqual(gzip.decompress(path.read_bytes()), FIXTURE)
        self.assertEqual(meta["file_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        rc, doctor = self.cli(["doctor"])
        self.assertEqual(rc, 0)
        self.assertEqual(doctor["cedict"]["status"], "ready_imported")
        self.assertEqual(doctor["cedict"]["usable_headword_count"], 2)
        self.assertEqual(doctor["cedict"]["file_sha256"], meta["file_sha256"])
        self.assertTrue(SkillLibraryManager(self.root / "sg-home").get_status()["models"]["cedict_bilingual_ready"])

    def test_deterministic_archive_and_non_overwrite(self):
        first = self.install()
        second = import_dictionary(self.source, self.root / "other", data_version=VERSION)
        a, b = Path(first["path"]), Path(second["path"])
        self.assertEqual(a.read_bytes(), b.read_bytes())
        self.assertEqual(manifest_path(a).read_bytes(), manifest_path(b).read_bytes())
        # Normal repeat is idempotent, and .gz inputs preserve exact content.
        self.install()
        gz = self.root / "fixture.txt.gz"
        gz.write_bytes(gzip.compress(FIXTURE, mtime=100))
        third = import_dictionary(gz, self.root / "third", data_version=VERSION)
        self.assertEqual(Path(third["path"]).read_bytes(), a.read_bytes())
        self.assertNotEqual(third["source_file_sha256"], first["source_file_sha256"])
        old_archive = a.read_bytes()
        self.source.write_bytes(FIXTURE.replace(b"classical", b"historical"))
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.install()
        self.assertEqual(a.read_bytes(), old_archive)
        import_dictionary(self.source, self.models, data_version="fixture update", replace=True)
        self.assertIn("historical", load_cedict()["古典"])

    def test_missing_or_invalid_data_retains_builtin_fallback(self):
        self.assertEqual(load_cedict(), {})
        self.models.mkdir()
        path = self.models / CEDICT_FILENAME
        path.write_bytes(b"not a gzip dictionary")
        self.assertEqual(cedict_status()["status"], "invalid")
        with self.assertWarns(RuntimeWarning):
            self.assertEqual(load_cedict(), {})
        self.assertEqual(translate_zh_terms("浏览器测试"), [("浏览器", ["browser"]), ("测试", ["test", "testing"])])
        self.assertFalse(SkillLibraryManager(self.root / "sg-home").get_status()["models"]["cedict_bilingual_ready"])
        # Ordinary invalid input never creates a destination or modifies prior files.
        self.source.write_bytes(FIXTURE.replace(b"entries=2", b"entries=3"))
        with self.assertRaisesRegex(ValueError, "entry count"):
            import_dictionary(self.source, self.root / "untouched", data_version=VERSION)
        self.assertFalse((self.root / "untouched").exists())

    def test_dictionary_expansion_does_not_replace_explicit_terms(self):
        self.install()
        before = translate_zh_terms("古典")
        self.assertEqual(before, [("古典", ["classical", "reference"])])
        plan = build_query_plan("使用 Mapleformat 古典", ("Meridian",), translate=translate_zh_to_english_query)
        self.assertIn("mapleformat", plan.required_entities)
        self.assertIn("meridian", plan.required_entities)
        self.assertFalse(plan.accepts("Mapleformat classical reference"))
        self.source.write_bytes(FIXTURE.replace(b"classical", b"historical"))
        import_dictionary(self.source, self.models, data_version="fixture update", replace=True)
        self.assertEqual(translate_zh_terms("古典"), [("古典", ["historical", "reference"])])

    def test_optional_package_discovery_and_untracked_legacy(self):
        fake_package = self.root / "pkg" / "skillguard"
        bundle = fake_package / "_assets" / "data"
        meta = import_dictionary(self.source, bundle, data_version=VERSION)
        with patch("skillguard.bilingual_dict.__file__", str(fake_package / "bilingual_dict.py")):
            self.assertEqual(resolve_cedict_path().resolve(), Path(meta["path"]).resolve())
            self.assertEqual(cedict_status()["status"], "ready_imported")
            self.assertEqual(translate_zh_terms("古典"), [("古典", ["classical", "reference"])])
            manifest_path(Path(meta["path"])).unlink()
            status = cedict_status()
            self.assertEqual(status["status"], "ready_untracked")
            self.assertNotIn("provenance", status)
        # Statically check bootstrap no longer lists dictionary downloads.
        from scripts.bootstrap_models import STANDARD_ASSETS, MULTILINGUAL_BASE
        self.assertFalse(any("cedict" in item.lower() for row in STANDARD_ASSETS + MULTILINGUAL_BASE for item in row))

    def test_incomplete_import_pair_and_checksum_mismatch(self):
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            import_dictionary(self.source, self.models, data_version=VERSION, source_sha256="0" * 64)
        self.assertFalse(self.models.exists())
        meta = self.install()
        self.assertTrue(load_cedict())
        archive = Path(meta["path"])
        # Simulate an ordinary incomplete replacement: data and import manifest
        # describe different versions. The old prior dictionary must not be used.
        archive.write_bytes(gzip.compress(FIXTURE.replace(b"classical", b"historical"), mtime=0))
        self.assertEqual(cedict_status()["status"], "invalid")
        with self.assertWarns(RuntimeWarning):
            self.assertEqual(load_cedict(), {})
