"""Offline unit tests for P2-2 `skillguard init` multi-client installer (`skillguard/client_init.py`)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

from skillguard import __version__
from skillguard.cli import main as cli_main
from skillguard.client_init import apply_ops, plan_init


class TestCliInit(unittest.TestCase):
    def test_init_all_clients_fresh_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            home = root / "home"
            proj.mkdir()
            home.mkdir()
            with patch("pathlib.Path.home", return_value=home):
                ops = plan_init("all", scope="project", project_dir=proj)
                code, _ = apply_ops(ops, dry_run=False)
                self.assertEqual(code, 0)

                # JSON configs
                for rel in (".mcp.json", ".cursor/mcp.json", ".gemini/settings.json"):
                    data = json.loads((proj / rel).read_text("utf-8"))
                    self.assertEqual(data["mcpServers"]["skillguard"]["command"], "uvx")
                ag_data = json.loads((home / ".gemini" / "antigravity" / "mcp_config.json").read_text("utf-8"))
                self.assertEqual(ag_data["mcpServers"]["skillguard"]["args"], ["--from", f"skillguard-mcp=={__version__}", "skillguard-mcp"])

                # Codex TOML
                codex_toml = (proj / ".codex" / "config.toml").read_text("utf-8")
                self.assertIn("[mcp_servers.skillguard]", codex_toml)
                if tomllib is not None:
                    parsed = tomllib.loads(codex_toml)
                    self.assertEqual(parsed["mcp_servers"]["skillguard"]["command"], "uvx")

                # Rules files
                for rel in ("CLAUDE.md", ".cursor/rules/skillguard.mdc", ".agent/rules/skillguard.md", "AGENTS.md", "GEMINI.md"):
                    self.assertTrue((proj / rel).is_file(), msg=f"Missing rule file: {rel}")

    def test_init_is_strictly_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            home = root / "home"
            proj.mkdir()
            home.mkdir()
            with patch("pathlib.Path.home", return_value=home):
                ops1 = plan_init("all", scope="project", project_dir=proj)
                self.assertEqual(apply_ops(ops1, dry_run=False)[0], 0)
                before_bytes = {p: p.read_bytes() for p in proj.rglob("*") if p.is_file()}

                ops2 = plan_init("all", scope="project", project_dir=proj)
                self.assertTrue(all(op.action == "unchanged" for op in ops2))
                self.assertEqual(apply_ops(ops2, dry_run=False)[0], 0)
                after_bytes = {p: p.read_bytes() for p in proj.rglob("*") if p.is_file()}
                self.assertEqual(before_bytes, after_bytes)

    def test_json_merge_preserves_siblings_and_user_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            cfg = proj / ".mcp.json"
            cfg.write_text(
                json.dumps({
                    "theme": "dark",
                    "mcpServers": {
                        "other": {"command": "npx", "args": ["-y", "other-mcp"]},
                        "skillguard": {
                            "command": "python",
                            "args": ["-m", "old"],
                            "env": {"GITHUB_TOKEN": "ghp_user_keep"},
                        },
                    },
                }),
                encoding="utf-8",
            )
            ops = plan_init("claude", scope="project", project_dir=proj)
            code, _ = apply_ops(ops, dry_run=False)
            self.assertEqual(code, 0)
            merged = json.loads(cfg.read_text("utf-8"))
            self.assertEqual(merged["theme"], "dark")
            self.assertIn("other", merged["mcpServers"])
            self.assertEqual(merged["mcpServers"]["skillguard"]["command"], "uvx")
            self.assertEqual(merged["mcpServers"]["skillguard"]["env"]["GITHUB_TOKEN"], "ghp_user_keep")

    def test_malformed_json_aborts_without_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            cfg = proj / ".mcp.json"
            broken = "{ invalid json // user comment\n"
            cfg.write_text(broken, encoding="utf-8")
            ops = plan_init("claude", scope="project", project_dir=proj)
            code, report = apply_ops(ops, dry_run=False)
            self.assertEqual(code, 1)
            self.assertIn("ERROR", report)
            self.assertEqual(cfg.read_text("utf-8"), broken)

    def test_markdown_block_preserves_surrounding_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            claude_md = proj / "CLAUDE.md"
            claude_md.write_text("# My Project\n\nUser top notes.\n", encoding="utf-8")
            ops1 = plan_init("claude", scope="project", project_dir=proj)
            self.assertEqual(apply_ops(ops1, dry_run=False)[0], 0)
            content1 = claude_md.read_text("utf-8")
            self.assertIn("User top notes.", content1)
            self.assertIn("<!-- SKILLGUARD:BEGIN v1 -->", content1)

            # Modify between markers and append user footer, then re-run init
            tampered = content1.replace("resolve_skill_for_task", "OLD_FUNC") + "\nUser bottom notes.\n"
            claude_md.write_text(tampered, encoding="utf-8")
            ops2 = plan_init("claude", scope="project", project_dir=proj)
            self.assertEqual(apply_ops(ops2, dry_run=False)[0], 0)
            content2 = claude_md.read_text("utf-8")
            self.assertIn("User top notes.", content2)
            self.assertIn("User bottom notes.", content2)
            self.assertIn("resolve_skill_for_task", content2)
            self.assertNotIn("OLD_FUNC", content2)

    def test_codex_toml_preserves_comments_and_avoids_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            codex_dir = proj / ".codex"
            codex_dir.mkdir()
            toml_p = codex_dir / "config.toml"
            toml_p.write_text(
                "# User header comment\n"
                "[mcp_servers.other]\n"
                'command = "node"\n',
                encoding="utf-8",
            )
            ops1 = plan_init("codex", scope="project", project_dir=proj)
            self.assertEqual(apply_ops(ops1, dry_run=False)[0], 0)
            out1 = toml_p.read_text("utf-8")
            self.assertIn("# User header comment", out1)
            self.assertIn("[mcp_servers.skillguard]", out1)

            # Manual entry outside managed markers should be skipped
            manual = '# Keep comment\n[mcp_servers.skillguard]\ncommand = "python"\n'
            toml_p.write_text(manual, encoding="utf-8")
            ops2 = plan_init("codex", scope="project", project_dir=proj)
            toml_op = [o for o in ops2 if o.kind == "toml_block"][0]
            self.assertEqual(toml_op.action, "skip")
            self.assertEqual(toml_p.read_text("utf-8"), manual)

    def test_standalone_rule_protects_unmanaged_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            rule = proj / ".cursor" / "rules" / "skillguard.mdc"
            rule.parent.mkdir(parents=True)
            custom = "# My custom unmanaged cursor rule\n"
            rule.write_text(custom, encoding="utf-8")

            ops_skip = plan_init("cursor", scope="project", project_dir=proj, force=False)
            rule_op = [o for o in ops_skip if o.kind == "standalone_rule"][0]
            self.assertEqual(rule_op.action, "skip")
            apply_ops(ops_skip, dry_run=False)
            self.assertEqual(rule.read_text("utf-8"), custom)

            ops_force = plan_init("cursor", scope="project", project_dir=proj, force=True)
            rule_op_f = [o for o in ops_force if o.kind == "standalone_rule"][0]
            self.assertEqual(rule_op_f.action, "update")
            apply_ops(ops_force, dry_run=False)
            self.assertIn("<!-- managed-by: skillguard-mcp -->", rule.read_text("utf-8"))

    def test_dry_run_makes_zero_filesystem_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            home = proj / "_fake_home"
            home.mkdir()
            with patch("pathlib.Path.home", return_value=home):
                ops = plan_init("claude", scope="project", project_dir=proj)
                code, report = apply_ops(ops, dry_run=True)
                self.assertEqual(code, 0)
                self.assertIn("+++ b/.mcp.json", report)
                self.assertFalse((proj / ".mcp.json").exists())
                self.assertFalse((proj / "CLAUDE.md").exists())

    def test_uninstall_removes_only_skillguard_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"other": {"command": "npx"}}}),
                encoding="utf-8",
            )
            (proj / "CLAUDE.md").write_text("# Keep Me\n", encoding="utf-8")
            apply_ops(plan_init("claude", scope="project", project_dir=proj), dry_run=False)
            self.assertIn("skillguard", json.loads((proj / ".mcp.json").read_text("utf-8"))["mcpServers"])

            code, _ = apply_ops(plan_init("claude", scope="project", project_dir=proj, uninstall=True), dry_run=False)
            self.assertEqual(code, 0)
            after_json = json.loads((proj / ".mcp.json").read_text("utf-8"))
            self.assertNotIn("skillguard", after_json["mcpServers"])
            self.assertIn("other", after_json["mcpServers"])
            after_md = (proj / "CLAUDE.md").read_text("utf-8")
            self.assertIn("# Keep Me", after_md)
            self.assertNotIn("SKILLGUARD:BEGIN", after_md)

    def test_claude_with_hook_deduplicates_user_prompt_hook(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            settings_p = proj / ".claude" / "settings.json"
            settings_p.parent.mkdir(parents=True)
            settings_p.write_text(
                json.dumps({
                    "hooks": {
                        "UserPromptSubmit": [
                            {"matcher": "", "hooks": [{"type": "command", "command": "echo existing-user-hook"}]}
                        ]
                    }
                }),
                encoding="utf-8",
            )
            # Call CLI main directly twice
            rc1 = cli_main(["init", "--client", "claude", "--project-dir", str(proj), "--with-hook"])
            rc2 = cli_main(["init", "--client", "claude", "--project-dir", str(proj), "--with-hook"])
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            hooks = json.loads(settings_p.read_text("utf-8"))["hooks"]["UserPromptSubmit"]
            self.assertEqual(len(hooks), 2)
            self.assertTrue(any("existing-user-hook" in json.dumps(h) for h in hooks))
            self.assertEqual(sum(1 for h in hooks if "skillguard" in json.dumps(h).casefold()), 1)


if __name__ == "__main__":
    unittest.main()
