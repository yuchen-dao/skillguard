"""Nearest-owner nested package tree discovery without silent subskill dropping."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import stat


from .integrity import is_system_temp_dir_name


@dataclass(frozen=True)
class PackageNode:
    rel_path: str
    folder: Path
    excluded_subdirs: tuple[str, ...]
    parent_path: str | None


def is_link_or_junction(path: Path) -> bool:
    """Return True if path is a symlink or directory junction (Python 3.10+ compatible)."""
    if path.is_symlink():
        return True
    checker = getattr(path, "is_junction", None)
    if callable(checker):
        return bool(checker())
    try:
        info = path.lstat()
    except OSError:
        return True
    return bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def discover_package_tree(root: Path) -> tuple[list[PackageNode], list[dict], list[str]]:
    """Walk ``root`` safely and partition nested SKILL.md folders by nearest owner."""
    if not root.is_dir() or is_link_or_junction(root):
        raise ValueError("Expected a regular directory")

    errors: list[dict] = []
    skipped_links: list[str] = []
    skill_dirs: list[tuple[str, Path]] = []

    def walk_error(err: OSError) -> None:
        errors.append({"path": str(err.filename), "error": str(err)})

    for parent, dirs, names in os.walk(root, onerror=walk_error):
        folder = Path(parent)
        dirs.sort()
        for name in dirs.copy():
            if folder == root and is_system_temp_dir_name(name):
                dirs.remove(name)
                continue
            child = folder / name
            if is_link_or_junction(child):
                dirs.remove(name)
                skipped_links.append(child.relative_to(root).as_posix())
        if "SKILL.md" in names:
            skill_file = folder / "SKILL.md"
            try:
                info = skill_file.lstat()
                if stat.S_ISREG(info.st_mode) and not (getattr(info, "st_file_attributes", 0) & 1024):
                    rel = folder.relative_to(root).as_posix()
                    skill_dirs.append((rel, folder))
                else:
                    errors.append({"path": folder.relative_to(root).as_posix(), "error": "SKILL.md is not a regular file"})
            except OSError as exc:
                errors.append({"path": folder.relative_to(root).as_posix(), "error": str(exc)})

    all_rels = [rel for rel, _ in skill_dirs]
    nodes: list[PackageNode] = []

    for rel, folder in skill_dirs:
        if rel == ".":
            descendants = [r for r in all_rels if r != "."]
            parent_rel = None
        else:
            prefix = rel + "/"
            descendants = [r[len(prefix):] for r in all_rels if r.startswith(prefix)]
            ancestors = [r for r in all_rels if r != rel and (r == "." or rel.startswith(r + "/"))]
            parent_rel = max(ancestors, key=lambda a: (0 if a == "." else len(a))) if ancestors else None

        # Keep only direct child package subdirs (not nested grandchildren already inside a direct child)
        direct_excluded: list[str] = []
        for sub in sorted(descendants, key=lambda s: (s.count("/"), s)):
            if not any(sub.startswith(existing + "/") for existing in direct_excluded):
                direct_excluded.append(sub)

        nodes.append(
            PackageNode(
                rel_path=rel,
                folder=folder,
                excluded_subdirs=tuple(direct_excluded),
                parent_path=parent_rel,
            )
        )

    return nodes, errors, sorted(set(skipped_links))
