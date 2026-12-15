"""Read-only bundled asset resolution (Wheel importlib.resources -> repo fallback) and writable user cache paths."""

from __future__ import annotations

from importlib.resources import files
import os
from pathlib import Path
import tempfile

_BUNDLED_ROOT = "_assets"


def resolve_asset_path(rel_path: str) -> Path:
    """Resolve a bundled read-only asset: SKILLGUARD_ASSET_DIR > Wheel _assets > repo root fallback."""
    norm = rel_path.lstrip("./").replace("\\", "/")

    env_dir = os.environ.get("SKILLGUARD_ASSET_DIR")
    if env_dir:
        candidate = Path(env_dir) / norm
        if candidate.exists():
            return candidate

    try:
        bundled = Path(str(files("skillguard").joinpath(_BUNDLED_ROOT, norm)))
        if bundled.exists():
            return bundled
    except Exception:
        pass

    repo_root = Path(__file__).resolve().parent.parent
    dev_path = repo_root / norm
    if dev_path.exists():
        return dev_path

    raise FileNotFoundError(
        f"SkillGuard bundled asset not found: {rel_path} "
        "(checked SKILLGUARD_ASSET_DIR, package _assets, and repo root)"
    )


def get_cache_dir() -> Path:
    """Return a writable user cache directory, never inside read-only site-packages."""
    candidates: list[Path] = []
    env_cache = os.environ.get("SKILLGUARD_CACHE_DIR")
    if env_cache:
        candidates.append(Path(env_cache))
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        candidates.append(Path(local_app) / "skillguard")
    else:
        xdg = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
        candidates.append(Path(xdg) / "skillguard")
    candidates.append(Path.home() / ".skillguard" / "cache")
    candidates.append(Path(tempfile.gettempdir()) / "skillguard")

    for cand in candidates:
        try:
            cand.mkdir(parents=True, exist_ok=True)
            return cand
        except OSError:
            continue
    raise PermissionError("Unable to create a writable SkillGuard cache directory.")
