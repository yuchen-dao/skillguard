"""Verify release tag parity across pyproject.toml, skillguard.__version__, plugin.json, and gemini-extension.json."""

from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
import re
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]


def _read_pyproject_version(pyproject_path: Path) -> str:
    raw = pyproject_path.read_bytes()
    if tomllib is not None:
        data = tomllib.loads(raw.decode("utf-8"))
        ver = (data.get("project") or {}).get("version")
        if not isinstance(ver, str) or not ver.strip():
            raise ValueError(f"Could not find [project].version in {pyproject_path}")
        return ver.strip()
    in_project = False
    for line in raw.decode("utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            in_project = s == "[project]"
            continue
        if in_project:
            m = re.match(r'^version\s*=\s*"([^"]+)"\s*(?:#.*)?$', s)
            if m:
                return m.group(1).strip()
    raise ValueError(f"Could not find [project].version in {pyproject_path}")


def _read_init_version(init_path: Path) -> str:
    tree = ast.parse(init_path.read_text(encoding="utf-8"), filename=str(init_path))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "__version__":
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        return node.value.value.strip()
    raise ValueError(f"Could not find __version__ string assignment in {init_path}")


def _read_mcp_server_version(mcp_server_path: Path, expected: str) -> str:
    tree = ast.parse(mcp_server_path.read_text(encoding="utf-8"), filename=str(mcp_server_path))
    imports_version = any(
        isinstance(n, ast.ImportFrom) and n.level == 1 and any(a.name == "__version__" for a in n.names)
        for n in ast.walk(tree)
    )
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and k.value == "serverInfo" and isinstance(v, ast.Dict):
                    for sk, sv in zip(v.keys, v.values):
                        if isinstance(sk, ast.Constant) and sk.value == "version":
                            if isinstance(sv, ast.Name) and sv.id == "__version__" and imports_version:
                                return expected
                            if isinstance(sv, ast.Constant) and isinstance(sv.value, str):
                                return sv.value.strip()
    raise ValueError(f"Could not verify serverInfo version in {mcp_server_path}")


def verify_version_parity(tag: str, repo_root: Path | None = None) -> tuple[bool, str]:
    root = Path(repo_root or Path(__file__).resolve().parent.parent)
    expected = tag.strip().removeprefix("v")
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:[a-zA-Z0-9-]*[a-zA-Z0-9])?", expected):
        return False, f"Invalid release tag format: {tag!r}"

    try:
        plugin_data = json.loads((root / "plugin.json").read_text(encoding="utf-8"))
        if not isinstance(plugin_data, dict):
            raise ValueError("plugin.json must be a JSON object")
        claude_plugin_path = root / ".claude-plugin" / "plugin.json"
        claude_plugin_data = json.loads(claude_plugin_path.read_text(encoding="utf-8"))
        if not isinstance(claude_plugin_data, dict):
            raise ValueError(".claude-plugin/plugin.json must be a JSON object")
        gemini_data = json.loads((root / "gemini-extension.json").read_text(encoding="utf-8"))
        if not isinstance(gemini_data, dict):
            raise ValueError("gemini-extension.json must be a JSON object")
        found = {
            "pyproject.toml": _read_pyproject_version(root / "pyproject.toml"),
            "skillguard/__init__.py": _read_init_version(root / "skillguard" / "__init__.py"),
            "skillguard/mcp_server.py": _read_mcp_server_version(root / "skillguard" / "mcp_server.py", expected),
            "plugin.json": str(plugin_data.get("version") or ""),
            ".claude-plugin/plugin.json": str(claude_plugin_data.get("version") or ""),
            "gemini-extension.json": str(gemini_data.get("version") or ""),
        }
    except (FileNotFoundError, OSError, ValueError) as exc:
        return False, f"Failed to verify version parity for {tag!r}: {type(exc).__name__}: {exc}"
    mismatches = {k: v for k, v in found.items() if v != expected}
    if mismatches:
        details = ", ".join(f"{k}={v!r}" for k, v in sorted(mismatches.items()))
        return False, f"Version mismatch against tag {tag!r} (expected {expected!r}): {details}"
    return True, f"Version parity OK for {tag} ({expected})"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default=None, help="Git release tag (e.g. v1.4.4)")
    parser.add_argument("--from-pyproject", action="store_true", help="Derive expected tag from [project].version in pyproject.toml")
    parser.add_argument("--root", type=Path, default=None, help="Repository root directory")
    args = parser.parse_args(argv)
    root = Path(args.root or Path(__file__).resolve().parent.parent)
    if args.tag:
        tag = args.tag
    elif args.from_pyproject:
        tag = f"v{_read_pyproject_version(root / 'pyproject.toml')}"
    else:
        parser.error("one of --tag or --from-pyproject is required")
    ok, msg = verify_version_parity(tag, root)
    print(msg, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
