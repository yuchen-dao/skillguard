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


def _dir_size_and_entries(root: Path) -> tuple[int, list[tuple[float, int, Path]]]:
    total = 0
    entries: list[tuple[float, int, Path]] = []
    if not root.is_dir():
        return 0, entries
    for child in root.iterdir():
        try:
            if child.is_file():
                st = child.stat()
                total += st.st_size
                entries.append((st.st_mtime, st.st_size, child))
            elif child.is_dir():
                sub_size = 0
                latest_mtime = child.stat().st_mtime
                for p in child.rglob("*"):
                    if p.is_file():
                        pst = p.stat()
                        sub_size += pst.st_size
                        if pst.st_mtime > latest_mtime:
                            latest_mtime = pst.st_mtime
                total += sub_size
                entries.append((latest_mtime, sub_size, child))
        except OSError:
            continue
    return total, entries


def get_cache_usage_bytes(cache_root: Path | None = None) -> int:
    root = cache_root or get_cache_dir()
    total = 0
    for sub in ("http_cache", "git_cache", "quarantine"):
        sz, _ = _dir_size_and_entries(root / sub)
        total += sz
    return total


def enforce_cache_quota(cache_root: Path, *, max_mb: float | None = None) -> dict[str, int]:
    """Prune orphan .tmp files and LRU-evict oldest cache entries down to 80% watermark when over max_mb."""
    if max_mb is None:
        try:
            max_mb = float(os.environ.get("SKILLGUARD_MAX_CACHE_MB", "50"))
        except ValueError:
            max_mb = 50.0
    max_bytes = max(1, int(max_mb * 1024 * 1024))
    low_watermark = int(max_bytes * 0.8)
    removed_files = 0
    freed_bytes = 0

    for sub in ("http_cache", "git_cache"):
        sub_dir = cache_root / sub
        if not sub_dir.is_dir():
            continue
        for tmp_f in list(sub_dir.rglob("*.tmp")) + list(sub_dir.rglob("*.partial")):
            if tmp_f.is_file():
                try:
                    freed_bytes += tmp_f.stat().st_size
                    tmp_f.unlink(missing_ok=True)
                    removed_files += 1
                except OSError:
                    pass

    all_entries: list[tuple[float, int, Path]] = []
    total_bytes = 0
    for sub in ("http_cache", "git_cache"):
        sz, entries = _dir_size_and_entries(cache_root / sub)
        total_bytes += sz
        all_entries.extend(entries)

    if total_bytes > max_bytes:
        import shutil

        all_entries.sort(key=lambda item: item[0])  # oldest mtime first (LRU)
        for _, sz, target in all_entries:
            if total_bytes <= low_watermark:
                break
            try:
                if target.is_dir():
                    shutil.rmtree(target, ignore_errors=True)
                elif target.is_file():
                    target.unlink(missing_ok=True)
                total_bytes = max(0, total_bytes - sz)
                freed_bytes += sz
                removed_files += 1
            except OSError:
                continue

    return {"remaining_bytes": total_bytes, "freed_bytes": freed_bytes, "removed_entries": removed_files}
