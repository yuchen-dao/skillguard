"""Local-only signed metadata and doctor checks; no live transport or publishing."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from skillguard.cli import main as cli_main
from skillguard.online_discovery import OnlineSkillSearcher
from skillguard.shard_syncer import (
    load_local_signed_snapshot, local_signed_snapshot_status,
)


class OfflineStatusTests(unittest.TestCase):
    def test_disabled_and_incomplete_configuration(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch("skillguard.shard_syncer._get", side_effect=AssertionError("offline only")):
                disabled = local_signed_snapshot_status()
                self.assertEqual(disabled["status"], "disabled")
                self.assertFalse(disabled["verified_metadata"])
                self.assertIsNone(disabled["last_network_sync_at_utc"])
                self.assertEqual(
                    local_signed_snapshot_status(root)["status"], "configuration_incomplete"
                )

    def test_missing_verifier(self):
        with TemporaryDirectory() as tmp, patch(
            "skillguard.shard_syncer.shutil.which", return_value=None
        ):
            status = local_signed_snapshot_status(Path(tmp), Path(tmp) / "key.pub")
        self.assertEqual(status["status"], "verifier_unavailable")
        self.assertFalse(status["verified_metadata"])
        self.assertEqual(status["record_count"], 0)
        self.assertIsNone(status["local_manifest_mtime_utc"])


@unittest.skipUnless(
    shutil.which("git") and shutil.which("ssh-keygen"),
    "local Git and OpenSSH verifier required",
)
class BuilderOfflineStatusTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = self.root / "fixture-key"
        self.pub = self.key.with_suffix(".pub")
        self.out = self.root / "release"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
            check=True, capture_output=True,
        )

    def build(self, workflow_signing=False):
        from scripts import build_sharded_index as builder

        def fixture_clone(hub, root):
            self.assertEqual(hub, "fixture-owner/fixture-catalog")
            root.mkdir()
            skill = root / "skills" / "invoice"
            skill.mkdir(parents=True)
            (skill / "SKILL.md").write_bytes(
                b"---\nname: invoice\ndescription: invoice reconciliation notes\n"
                b"---\n# Invoice review\nCompare the sales totals with receipts.\n"
            )
            hooks = self.root / "empty-hooks"
            hooks.mkdir(exist_ok=True)

            def git(*args):
                return subprocess.check_output([
                    "git", "-c", "core.autocrlf=false",
                    "-c", f"core.hooksPath={hooks}", *args
                ], cwd=root)

            git("init", "-q")
            git("add", "skills")
            git("-c", "user.name=Local fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "-qm", "fixture")
            return git("rev-parse", "HEAD").decode("ascii").strip()

        argv = [
            "build_sharded_index.py", "--output-dir", str(self.out),
            "--base-url", "https://metadata.example.invalid",
            "--hub", "fixture-owner/fixture-catalog",
        ]
        if not workflow_signing:
            argv.extend(["--sign-key", str(self.key)])
        with patch.object(builder, "clone", side_effect=fixture_clone), patch("sys.argv", argv):
            builder.main()
        if workflow_signing:
            # Same signing parameters as the existing CI publish step, without publishing.
            subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-f", str(self.key),
                 "-n", "skillguard-index", str(self.out / "manifest.json")],
                check=True, capture_output=True,
            )
        self.assertTrue((self.out / "manifest.json.sig").is_file())
        self.assertEqual(len(list(self.out.glob("*.json.gz"))), 3)

    def test_builder_sign_verify_and_offline_search(self):
        self.build()
        self.key.unlink()  # consumer requires the public key only
        with patch("skillguard.shard_syncer._get", side_effect=AssertionError("offline only")):
            snapshot = load_local_signed_snapshot(self.out, self.pub)
            self.assertEqual(snapshot.status, "verified_metadata_only")
            self.assertEqual([row["name"] for row in snapshot.rows], ["invoice"])
            self.assertNotIn("inventory_complete", snapshot.rows[0])
            status = local_signed_snapshot_status(self.out, self.pub)
            self.assertTrue(status["verified_metadata"])
            self.assertEqual(status["record_count"], 1)
            self.assertIsNotNone(status["local_manifest_mtime_utc"])
            self.assertIsNone(status["last_network_sync_at_utc"])

            searcher = OnlineSkillSearcher(
                self.root / "quarantine",
                signed_index_dir=self.out, signed_index_public_key_file=self.pub,
                http_get_json=lambda _: self.fail("unexpected network request"),
                http_get_bytes=lambda _: self.fail("unexpected network request"),
            )
            result = searcher.search_offline_snapshot("invoice")
            self.assertEqual(result["signed_index_status"], "verified_metadata_only")
            candidate = next(c for c in result["candidates"] if c["name"] == "invoice")
            self.assertIs(candidate["requires_fetch"], True)
            self.assertIs(candidate["audited_body_available"], False)

    def test_workflow_signing_parameters_and_doctor(self):
        self.build(workflow_signing=True)
        self.key.unlink()
        env = {
            "SKILLGUARD_SIGNED_INDEX_DIR": str(self.out),
            "SKILLGUARD_SIGNED_INDEX_PUBLIC_KEY_FILE": str(self.pub),
            "SKILLGUARD_HOME": str(self.root / "cache"),
        }
        with patch.dict("os.environ", env), patch(
            "skillguard.shard_syncer._get", side_effect=AssertionError("offline only")
        ), redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(cli_main(["doctor"]), 0)
        diag = json.loads(stream.getvalue())["signed_index"]
        self.assertEqual(diag["status"], "verified_metadata_only")
        self.assertEqual(diag["record_count"], 1)
        self.assertTrue(diag["public_key_configured"])
        self.assertIsNone(diag["last_network_sync_at_utc"])
        self.assertNotIn(self.pub.read_text().split()[1], json.dumps(diag))

    def test_verifier_execution_error_is_closed(self):
        self.build()
        self.key.unlink()
        for exc in (OSError("verifier disappeared"), subprocess.TimeoutExpired("ssh-keygen", 5)):
            with self.subTest(error=type(exc).__name__), patch(
                "skillguard.shard_syncer._verify", side_effect=exc
            ):
                status = local_signed_snapshot_status(self.out, self.pub)
                self.assertEqual(status["status"], "invalid_or_unavailable")
                self.assertFalse(status["verified_metadata"])
                self.assertEqual(status["record_count"], 0)
                self.assertIsNone(status["local_manifest_mtime_utc"])


if __name__ == "__main__":
    unittest.main()
