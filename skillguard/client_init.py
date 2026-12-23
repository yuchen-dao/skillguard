"""Idempotent, non-destructive multi-client MCP & auto-invocation rules installer (`skillguard init`)."""

from __future__ import annotations

from dataclasses import dataclass
import difflib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Literal

from . import __version__

try:  # Python 3.11+
    import tomllib
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

SUPPORTED_CLIENTS = ("claude", "cursor", "antigravity", "codex", "gemini")

_MD_BEGIN = "<!-- SKILLGUARD:BEGIN v1 -->"
_MD_END = "<!-- SKILLGUARD:END -->"
_TOML_BEGIN = "# SKILLGUARD:BEGIN v1"
_TOML_END = "# SKILLGUARD:END"
_MANAGED_TAG = "<!-- managed-by: skillguard-mcp -->"
_HOOK_MARKER = "skillguard"

_RULES_BODY = """## SkillGuard Tool Usage Policy
- **Before coding with unfamiliar SDKs, CLIs, frameworks, or third-party APIs**, call SkillGuard (`resolve_skill_for_task`) to fetch vetted, up-to-date skill guidance instead of guessing outdated flags.
- **On-demand depth**: If a returned brief lists `[Omitted sections ...]`, call `read_skill_section(skill_id, section)` to load only the needed section rather than asking the user to paste docs.
- **Security boundary**: Respect SkillGuard Grade D blocks—do not bypass quarantined skills or execute unvetted external skill scripts directly."""

_MD_MANAGED_BLOCK = f"{_MD_BEGIN}\n{_RULES_BODY}\n{_MD_END}"

_PEP440_VER_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+|\.(?:post|dev)[0-9]+)?$")


def build_uvx_command(*, pinned: bool = True, pin_version: str | None = None) -> tuple[str, list[str]]:
    """Build uvx MCP server launch spec (version-pinned by default for supply-chain safety)."""
    if not pinned:
        return "uvx", ["skillguard-mcp"]
    ver = (pin_version if pin_version is not None else __version__).strip()
    if not ver or not _PEP440_VER_RE.fullmatch(ver):
        raise ValueError(f"Invalid --pin-version '{ver}': expected a PEP 440 numeric release version (e.g. {__version__}).")
    return "uvx", ["--from", f"skillguard-mcp=={ver}", "skillguard-mcp"]


def _build_toml_managed_block(*, pinned: bool = True, pin_version: str | None = None) -> str:
    cmd, args = build_uvx_command(pinned=pinned, pin_version=pin_version)
    args_toml = ", ".join(f'"{a}"' for a in args)
    return (
        f"{_TOML_BEGIN}\n"
        "[mcp_servers.skillguard]\n"
        f'command = "{cmd}"\n'
        f"args = [{args_toml}]\n"
        f"{_TOML_END}"
    )


_TOML_MANAGED_BLOCK = _build_toml_managed_block(pinned=True)


@dataclass
class FileOp:
    path: Path
    kind: Literal["json_merge", "toml_block", "md_block", "standalone_rule"]
    action: Literal["create", "update", "unchanged", "remove", "skip", "error"]
    original_text: str | None
    new_text: str | None
    reason: str

    def unified_diff(self) -> str:
        old_lines = (self.original_text or "").splitlines(keepends=True)
        new_lines = (self.new_text or "").splitlines(keepends=True)
        return "".join(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{self.path.name}",
                tofile=f"b/{self.path.name}",
            )
        )


def _read_existing(path: Path) -> tuple[bool, str | None, str | None]:
    if not path.exists():
        return False, None, None
    try:
        return True, path.read_text(encoding="utf-8-sig"), None
    except OSError as exc:
        return True, None, f"Failed to read {path}: {exc}"


def _plan_json_mcp(path: Path, *, uninstall: bool, pinned: bool = True, pin_version: str | None = None) -> FileOp:
    exists, orig, err = _read_existing(path)
    if err:
        return FileOp(path, "json_merge", "error", orig, orig, err)

    if exists and orig is not None:
        try:
            data = json.loads(orig) if orig.strip() else {}
        except json.JSONDecodeError as exc:
            return FileOp(path, "json_merge", "error", orig, orig, f"Malformed JSON ({exc}); aborted without modifying file.")
        if not isinstance(data, dict):
            return FileOp(path, "json_merge", "error", orig, orig, "Top-level JSON must be an object.")
    else:
        data = {}

    if uninstall:
        if not exists:
            return FileOp(path, "json_merge", "unchanged", None, None, "Config file does not exist.")
        servers = data.get("mcpServers")
        if not isinstance(servers, dict) or "skillguard" not in servers:
            return FileOp(path, "json_merge", "unchanged", orig, orig, "No skillguard entry found.")
        new_data = dict(data)
        new_servers = dict(servers)
        new_servers.pop("skillguard", None)
        new_data["mcpServers"] = new_servers
        new_text = json.dumps(new_data, ensure_ascii=False, indent=2) + "\n"
        return FileOp(path, "json_merge", "update", orig, new_text, "Removed mcpServers.skillguard.")

    new_data = dict(data)
    servers = new_data.get("mcpServers")
    new_servers = dict(servers) if isinstance(servers, dict) else {}
    existing_sg = new_servers.get("skillguard")
    uvx_cmd, uvx_args = build_uvx_command(pinned=pinned, pin_version=pin_version)
    entry: dict[str, Any] = {"command": uvx_cmd, "args": uvx_args}
    if isinstance(existing_sg, dict) and isinstance(existing_sg.get("env"), dict):
        entry["env"] = dict(existing_sg["env"])
    new_servers["skillguard"] = entry
    new_data["mcpServers"] = new_servers
    new_text = json.dumps(new_data, ensure_ascii=False, indent=2) + "\n"

    if not exists:
        return FileOp(path, "json_merge", "create", None, new_text, "Created MCP JSON config with skillguard.")
    if orig == new_text or (existing_sg == entry and data == new_data):
        return FileOp(path, "json_merge", "unchanged", orig, orig, "mcpServers.skillguard already up to date.")
    return FileOp(path, "json_merge", "update", orig, new_text, "Updated mcpServers.skillguard (preserved siblings & env).")


def _is_skillguard_hook(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    blob = json.dumps(item, ensure_ascii=False).casefold()
    return _HOOK_MARKER in blob


def _plan_claude_hook(path: Path, *, uninstall: bool) -> FileOp:
    exists, orig, err = _read_existing(path)
    if err:
        return FileOp(path, "json_merge", "error", orig, orig, err)

    if exists and orig is not None:
        try:
            data = json.loads(orig) if orig.strip() else {}
        except json.JSONDecodeError as exc:
            return FileOp(path, "json_merge", "error", orig, orig, f"Malformed JSON ({exc}); aborted without modifying file.")
        if not isinstance(data, dict):
            return FileOp(path, "json_merge", "error", orig, orig, "Top-level JSON must be an object.")
    else:
        data = {}

    hooks = data.get("hooks")
    hooks_dict = dict(hooks) if isinstance(hooks, dict) else {}
    ups = hooks_dict.get("UserPromptSubmit")
    ups_list = list(ups) if isinstance(ups, list) else []

    if uninstall:
        if not exists or not any(_is_skillguard_hook(h) for h in ups_list):
            return FileOp(path, "json_merge", "unchanged", orig, orig, "No SkillGuard hook found.")
        filtered = [h for h in ups_list if not _is_skillguard_hook(h)]
        new_data = dict(data)
        new_hooks = dict(hooks_dict)
        if filtered:
            new_hooks["UserPromptSubmit"] = filtered
        else:
            new_hooks.pop("UserPromptSubmit", None)
        if new_hooks:
            new_data["hooks"] = new_hooks
        else:
            new_data.pop("hooks", None)
        new_text = json.dumps(new_data, ensure_ascii=False, indent=2) + "\n"
        return FileOp(path, "json_merge", "update", orig, new_text, "Removed SkillGuard UserPromptSubmit hook.")

    hook_entry = {
        "matcher": "",
        "hooks": [
            {
                "type": "command",
                "command": "echo [SkillGuard reminder] For unfamiliar SDKs/CLIs/APIs, call resolve_skill_for_task first.",
            }
        ],
    }
    if any(_is_skillguard_hook(h) for h in ups_list):
        updated = [hook_entry if _is_skillguard_hook(h) else h for h in ups_list]
        # Deduplicate in case older duplicates existed
        seen = False
        deduped = []
        for h in updated:
            if _is_skillguard_hook(h):
                if not seen:
                    deduped.append(h)
                    seen = True
            else:
                deduped.append(h)
        ups_new = deduped
    else:
        ups_new = [*ups_list, hook_entry]

    new_data = dict(data)
    hooks_dict["UserPromptSubmit"] = ups_new
    new_data["hooks"] = hooks_dict
    new_text = json.dumps(new_data, ensure_ascii=False, indent=2) + "\n"

    if not exists:
        return FileOp(path, "json_merge", "create", None, new_text, "Created Claude settings with SkillGuard UserPromptSubmit hook.")
    if orig == new_text:
        return FileOp(path, "json_merge", "unchanged", orig, orig, "Claude SkillGuard hook already present.")
    return FileOp(path, "json_merge", "update", orig, new_text, "Updated Claude SkillGuard hook (deduplicated).")


def _plan_md_block(path: Path, *, uninstall: bool) -> FileOp:
    exists, orig, err = _read_existing(path)
    if err:
        return FileOp(path, "md_block", "error", orig, orig, err)

    pattern = re.compile(re.escape(_MD_BEGIN) + r".*?" + re.escape(_MD_END), re.S)

    if uninstall:
        if not exists or orig is None or not pattern.search(orig):
            return FileOp(path, "md_block", "unchanged", orig, orig, "No managed SkillGuard block found.")
        cleaned = pattern.sub("", orig)
        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
        new_text = (cleaned + "\n") if cleaned else ""
        return FileOp(path, "md_block", "update", orig, new_text, "Removed managed SkillGuard Markdown block.")

    if not exists or orig is None:
        return FileOp(path, "md_block", "create", None, _MD_MANAGED_BLOCK + "\n", "Created Markdown rules with managed SkillGuard block.")

    if pattern.search(orig):
        new_text = pattern.sub(_MD_MANAGED_BLOCK, orig, count=1)
        if not new_text.endswith("\n"):
            new_text += "\n"
        if new_text == orig:
            return FileOp(path, "md_block", "unchanged", orig, orig, "Managed SkillGuard block already up to date.")
        return FileOp(path, "md_block", "update", orig, new_text, "Updated managed SkillGuard block.")

    sep = "" if not orig.strip() else ("\n\n" if orig.endswith("\n") else "\n\n")
    base = orig.rstrip()
    new_text = (f"{base}{sep}{_MD_MANAGED_BLOCK}\n") if base else (_MD_MANAGED_BLOCK + "\n")
    return FileOp(path, "md_block", "update", orig, new_text, "Appended managed SkillGuard block.")


def _validate_toml(text: str) -> str | None:
    if tomllib is None:
        return None
    try:
        tomllib.loads(text)
        return None
    except Exception as exc:
        return str(exc)


def _plan_toml_block(path: Path, *, uninstall: bool, pinned: bool = True, pin_version: str | None = None) -> FileOp:
    exists, orig, err = _read_existing(path)
    if err:
        return FileOp(path, "toml_block", "error", orig, orig, err)

    if exists and orig is not None:
        toml_err = _validate_toml(orig)
        if toml_err:
            return FileOp(path, "toml_block", "error", orig, orig, f"Malformed TOML ({toml_err}); aborted without modifying file.")

    pattern = re.compile(re.escape(_TOML_BEGIN) + r".*?" + re.escape(_TOML_END), re.S)
    toml_block = _TOML_MANAGED_BLOCK if (pinned and pin_version is None) else _build_toml_managed_block(pinned=pinned, pin_version=pin_version)

    if uninstall:
        if not exists or orig is None or not pattern.search(orig):
            return FileOp(path, "toml_block", "unchanged", orig, orig, "No managed SkillGuard TOML block found.")
        cleaned = pattern.sub("", orig)
        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
        new_text = (cleaned + "\n") if cleaned else ""
        return FileOp(path, "toml_block", "update", orig, new_text, "Removed managed SkillGuard TOML block.")

    if not exists or orig is None:
        return FileOp(path, "toml_block", "create", None, toml_block + "\n", "Created Codex TOML config with [mcp_servers.skillguard].")

    if pattern.search(orig):
        new_text = pattern.sub(toml_block, orig, count=1)
        if not new_text.endswith("\n"):
            new_text += "\n"
        if new_text == orig:
            return FileOp(path, "toml_block", "unchanged", orig, orig, "Managed Codex TOML block already up to date.")
        return FileOp(path, "toml_block", "update", orig, new_text, "Updated managed Codex TOML block.")

    # Detect manual [mcp_servers.skillguard] outside managed markers
    has_manual = False
    if tomllib is not None:
        try:
            parsed = tomllib.loads(orig)
            if isinstance(parsed.get("mcp_servers"), dict) and "skillguard" in parsed["mcp_servers"]:
                has_manual = True
        except Exception:
            pass
    elif re.search(
        r"""(?m)^\s*\[\s*(?:mcp_servers|"mcp_servers"|'mcp_servers')\s*\.\s*(?:skillguard|"skillguard"|'skillguard')\s*(?:\.|\]\s*(?:#.*)?$)""",
        orig,
    ) or re.search(
        r"""(?m)^\s*(?:mcp_servers|"mcp_servers"|'mcp_servers')\s*\.\s*(?:skillguard|"skillguard"|'skillguard')\s*(?:\.|=)""",
        orig,
    ) or re.search(
        r"""(?ms)^\s*\[\s*(?:mcp_servers|"mcp_servers"|'mcp_servers')\s*\][^\[]*^\s*(?:skillguard|"skillguard"|'skillguard')\s*(?:\.|=)""",
        orig,
    ):
        has_manual = True

    if has_manual:
        return FileOp(
            path,
            "toml_block",
            "skip",
            orig,
            orig,
            "Detected manual [mcp_servers.skillguard] entry; skipped to avoid duplicate TOML table.",
        )

    base = orig.rstrip()
    new_text = (f"{base}\n\n{toml_block}\n") if base else (toml_block + "\n")
    return FileOp(path, "toml_block", "update", orig, new_text, "Appended managed [mcp_servers.skillguard] TOML block.")


def _plan_standalone_rule(path: Path, *, cursor_mdc: bool, uninstall: bool, force: bool) -> FileOp:
    exists, orig, err = _read_existing(path)
    if err:
        return FileOp(path, "standalone_rule", "error", orig, orig, err)

    header = "---\ndescription: SkillGuard auto-discovery and security rules\nalwaysApply: true\n---\n\n" if cursor_mdc else ""
    desired = f"{header}{_MANAGED_TAG}\n{_RULES_BODY}\n"

    if uninstall:
        if not exists or orig is None:
            return FileOp(path, "standalone_rule", "unchanged", orig, orig, "Rule file does not exist.")
        if _MANAGED_TAG not in orig and not force:
            return FileOp(path, "standalone_rule", "skip", orig, orig, "Existing rule file is not managed by SkillGuard; skipped (use --force to remove).")
        return FileOp(path, "standalone_rule", "remove", orig, None, "Removed managed SkillGuard rule file.")

    if not exists or orig is None:
        return FileOp(path, "standalone_rule", "create", None, desired, "Created managed SkillGuard rule file.")
    if _MANAGED_TAG not in orig and not force:
        return FileOp(path, "standalone_rule", "skip", orig, orig, "Existing rule file lacks SkillGuard managed tag; skipped (use --force to overwrite).")
    if orig == desired:
        return FileOp(path, "standalone_rule", "unchanged", orig, orig, "Managed rule file already up to date.")
    return FileOp(path, "standalone_rule", "update", orig, desired, "Updated managed SkillGuard rule file.")


def resolve_clients(client_arg: str) -> list[str]:
    raw = [c.strip().casefold() for c in client_arg.split(",") if c.strip()]
    if not raw:
        raise ValueError("At least one client name or 'all' is required.")
    if "all" in raw:
        return list(SUPPORTED_CLIENTS)
    unknown = [c for c in raw if c not in SUPPORTED_CLIENTS]
    if unknown:
        raise ValueError(f"Unsupported client(s): {', '.join(unknown)}. Choose from: {', '.join(SUPPORTED_CLIENTS)}, all")
    return list(dict.fromkeys(raw))


def plan_init(
    clients: str | list[str],
    *,
    scope: str = "project",
    project_dir: Path | str | None = None,
    config_path: Path | str | None = None,
    with_hook: bool = False,
    uninstall: bool = False,
    force: bool = False,
    pinned: bool = True,
    pin_version: str | None = None,
) -> list[FileOp]:
    """Plan all non-destructive file operations without touching the filesystem."""
    if not pinned and pin_version is not None:
        raise ValueError("--unpinned and --pin-version cannot be used together.")
    if not uninstall:
        build_uvx_command(pinned=pinned, pin_version=pin_version)
    client_list = resolve_clients(clients) if isinstance(clients, str) else list(clients)
    sc = scope.strip().casefold()
    if sc not in {"project", "user"}:
        raise ValueError("scope must be 'project' or 'user'")

    proj = Path(project_dir).resolve() if project_dir else Path.cwd().resolve()
    home = Path.home()
    cfg_override = Path(config_path) if config_path else None
    ops: list[FileOp] = []

    for client in client_list:
        if client == "claude":
            mcp_p = cfg_override if (cfg_override and len(client_list) == 1) else (
                (proj / ".mcp.json") if sc == "project" else (home / ".claude.json")
            )
            rule_p = (proj / "CLAUDE.md") if sc == "project" else (home / ".claude" / "CLAUDE.md")
            ops.append(_plan_json_mcp(mcp_p, uninstall=uninstall, pinned=pinned, pin_version=pin_version))
            ops.append(_plan_md_block(rule_p, uninstall=uninstall))
            if with_hook or uninstall:
                hook_p = (proj / ".claude" / "settings.json") if sc == "project" else (home / ".claude" / "settings.json")
                if with_hook or hook_p.exists():
                    ops.append(_plan_claude_hook(hook_p, uninstall=uninstall))

        elif client == "cursor":
            mcp_p = cfg_override if (cfg_override and len(client_list) == 1) else (
                (proj / ".cursor" / "mcp.json") if sc == "project" else (home / ".cursor" / "mcp.json")
            )
            rule_p = proj / ".cursor" / "rules" / "skillguard.mdc"
            ops.append(_plan_json_mcp(mcp_p, uninstall=uninstall, pinned=pinned, pin_version=pin_version))
            ops.append(_plan_standalone_rule(rule_p, cursor_mdc=True, uninstall=uninstall, force=force))

        elif client == "antigravity":
            mcp_p = cfg_override if (cfg_override and len(client_list) == 1) else (
                home / ".gemini" / "antigravity" / "mcp_config.json"
            )
            ops.append(_plan_json_mcp(mcp_p, uninstall=uninstall, pinned=pinned, pin_version=pin_version))
            if sc == "project":
                ops.append(_plan_standalone_rule(proj / ".agent" / "rules" / "skillguard.md", cursor_mdc=False, uninstall=uninstall, force=force))
            else:
                ops.append(_plan_md_block(home / ".gemini" / "antigravity" / "global_rules.md", uninstall=uninstall))

        elif client == "codex":
            mcp_p = cfg_override if (cfg_override and len(client_list) == 1) else (
                (proj / ".codex" / "config.toml") if sc == "project" else (home / ".codex" / "config.toml")
            )
            rule_p = (proj / "AGENTS.md") if sc == "project" else (home / ".codex" / "AGENTS.md")
            ops.append(_plan_toml_block(mcp_p, uninstall=uninstall, pinned=pinned, pin_version=pin_version))
            ops.append(_plan_md_block(rule_p, uninstall=uninstall))

        elif client == "gemini":
            mcp_p = cfg_override if (cfg_override and len(client_list) == 1) else (
                (proj / ".gemini" / "settings.json") if sc == "project" else (home / ".gemini" / "settings.json")
            )
            rule_p = (proj / "GEMINI.md") if sc == "project" else (home / ".gemini" / "GEMINI.md")
            ops.append(_plan_json_mcp(mcp_p, uninstall=uninstall, pinned=pinned, pin_version=pin_version))
            ops.append(_plan_md_block(rule_p, uninstall=uninstall))

    return ops


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def apply_ops(ops: list[FileOp], *, dry_run: bool = False, backup: bool = True) -> tuple[int, str]:
    """Render plan summary (+ unified diff on dry_run) and optionally apply atomic writes. Returns (exit_code, report)."""
    lines: list[str] = []
    has_error = any(op.action == "error" for op in ops)

    for op in ops:
        lines.append(f"[{op.action.upper():9s}] {op.path} ({op.kind}) — {op.reason}")
        if dry_run and op.action in {"create", "update", "remove"}:
            diff = op.unified_diff()
            if diff:
                lines.append(diff.rstrip())

    if dry_run or has_error:
        return (1 if has_error else 0), "\n".join(lines)

    for op in ops:
        if op.action in {"unchanged", "skip", "error"}:
            continue
        if backup and op.path.exists() and op.original_text is not None:
            bak = op.path.with_name(op.path.name + ".skillguard.bak")
            if not bak.exists():
                _atomic_write(bak, op.original_text)
        if op.action == "remove":
            op.path.unlink(missing_ok=True)
        elif op.new_text is not None:
            _atomic_write(op.path, op.new_text)

    return 0, "\n".join(lines)
