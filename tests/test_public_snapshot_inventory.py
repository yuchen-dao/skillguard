"""Offline tests of the public snapshot builder's inventory evidence."""
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile


def load_builder():
    path = Path(__file__).resolve().parents[1] / "scripts" / "build_public_index.py"
    spec = importlib.util.spec_from_file_location("sg_snapshot_builder_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PublicSnapshotTests(unittest.TestCase):
    def test_inventory_evidence(self):
        builder = load_builder()
        commit, root = "a" * 40, "b" * 40
        md = b"---\nname: chart\ndescription: Plot a local series.\n---\n# Chart\n"
        oid = hashlib.sha1(f"blob {len(md)}\0".encode() + md, usedforsecurity=False).hexdigest()
        zipbuf = io.BytesIO()
        with zipfile.ZipFile(zipbuf, "w") as zf:
            zf.comment = commit.encode()
            zf.writestr("project/skills/chart/SKILL.md", md)
        for case in ("complete", "truncated", "wrong-root", "wrong-doc", "no-commit"):
            with self.subTest(case=case):
                calls = []

                def get(req, **kwargs):
                    url = req.full_url
                    calls.append(url)
                    if "/commits/" in url:
                        reply = {} if case == "no-commit" else {"sha": commit, "commit": {"tree": {"sha": root}}}
                    elif "/git/trees/" in url:
                        self.assertIn("/git/trees/" + root + "?", url)
                        reply = {"sha": "c" * 40 if case == "wrong-root" else root,
                                 "truncated": case == "truncated", "tree": [
                            dict(path="skills/chart/SKILL.md", mode="100644", type="blob",
                                 size=len(md), sha="d" * 40 if case == "wrong-doc" else oid),
                            dict(path="skills/chart/notes.md", mode="100644", type="blob", size=20, sha="e" * 40),
                        ]}
                    else:
                        self.assertTrue(url.startswith("https://codeload.github.com/"))
                        if case != "no-commit":
                            self.assertTrue(url.endswith("/" + commit))
                        return zipbuf.getvalue(), {}, 200
                    return json.dumps(reply).encode(), {}, 200

                with patch.object(builder, "urlopen_resilient", side_effect=get):
                    rows, _ = builder._index_hub_from_zip("unit", "example", "main", 4)
                row, = rows
                self.assertEqual((row["owner"], row["repo"], row["prefix"]), ("unit", "example", "skills/chart"))
                self.assertIs(row["inventory_complete"], case == "complete")
                if case == "complete":
                    self.assertEqual(row["all_files"], ["SKILL.md", "notes.md"])
                    self.assertEqual(row["skill_md_sha256"], hashlib.sha256(md).hexdigest())
                self.assertTrue(calls)

    def test_snapshot_replacement_is_atomic(self):
        builder = load_builder()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "snapshot.json.gz"
            old = gzip.compress(b"previous snapshot")
            output.write_bytes(old)
            with patch.object(builder, "DEFAULT_SKILL_HUBS", ("demo/one",)), \
                 patch.object(builder, "index_hub", return_value=([{"name": "chart"}], True, None)):
                for module, function in ((builder.json, "dump"), (builder.os, "replace")):
                    with self.subTest(function=function):
                        with patch.object(module, function, side_effect=OSError("temporary write failure")):
                            with self.assertRaises(OSError):
                                builder.main(["--output", str(output)])
                        self.assertEqual(output.read_bytes(), old)
                        self.assertEqual(list(output.parent.iterdir()), [output])
                self.assertEqual(builder.main(["--output", str(output)]), 0)
                self.assertEqual(json.loads(gzip.decompress(output.read_bytes()))["skills"], [{"name": "chart"}])

    def test_failed_hub_preserves_existing_output(self):
        builder = load_builder()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "snapshot.json.gz"
            output.write_bytes(b"previous")
            with patch.object(builder, "DEFAULT_SKILL_HUBS", ("demo/one", "demo/two")), \
                 patch.object(builder, "index_hub", side_effect=[([{"name": "ok"}], True, None),
                                                                ([], False, "fixture unavailable")]):
                self.assertEqual(builder.main(["--output", str(output)]), 1)
            self.assertEqual(output.read_bytes(), b"previous")
