"""Read-only bundled asset resolution (Wheel importlib.resources -> repo fallback) and writable user cache paths."""

from __future__ import annotations

from importlib.resources import files
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import time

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


def get_cache_layout(cache_root: Path | None = None) -> dict[str, Path]:
    """Resolve the single source of truth for cache root & subdirs (respecting SKILLGUARD_HOME)."""
    if cache_root is not None:
        root = Path(cache_root).expanduser()
    elif os.environ.get("SKILLGUARD_HOME", "").strip():
        root = Path(os.environ["SKILLGUARD_HOME"].strip()).expanduser()
    else:
        root = Path.home() / ".skillguard"
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError:
        root = get_cache_dir()
    return {
        "root": root,
        "http_cache": root / "http_cache",
        "git_cache": root / "git_cache",
        "quarantine": root / "quarantine",
    }


def _rmtree_readonly_safe(path: Path) -> None:
    def _on_err(func, p, _exc_info) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        def _on_exc(func, p, _exc) -> None:
            _on_err(func, p, None)
        shutil.rmtree(path, onexc=_on_exc)
    else:
        shutil.rmtree(path, onerror=_on_err)


def get_cache_breakdown_bytes(cache_root: Path | None = None) -> dict[str, int]:
    """Return byte breakdown across http_cache, git_cache, and quarantine under one consistent root."""
    layout = get_cache_layout(cache_root)
    breakdown: dict[str, int] = {}
    total = 0
    for sub in ("http_cache", "git_cache", "quarantine"):
        sz, _ = _dir_size_and_entries(layout[sub])
        breakdown[sub] = sz
        total += sz
    breakdown["total"] = total
    return breakdown


def get_cache_usage_bytes(cache_root: Path | None = None) -> int:
    return get_cache_breakdown_bytes(cache_root)["total"]


def enforce_cache_quota(
    cache_root: Path,
    *,
    max_mb: float | None = None,
    exclude_paths: set[Path] | None = None,
    quarantine_grace_seconds: float = 60.0,
) -> dict[str, int]:
    """Prune orphan .tmp files and LRU-evict oldest cache entries (including quarantine) down to 80% watermark."""
    if max_mb is None:
        try:
            max_mb = float(os.environ.get("SKILLGUARD_MAX_CACHE_MB", "50"))
        except ValueError:
            max_mb = 50.0
    max_bytes = max(1, int(max_mb * 1024 * 1024))
    low_watermark = int(max_bytes * 0.8)
    removed_files = 0
    freed_bytes = 0
    layout = get_cache_layout(cache_root)
    protected = {p.resolve() for p in (exclude_paths or ())}
    now = time.time()

    for sub in ("http_cache", "git_cache", "quarantine"):
        sub_dir = layout[sub]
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

    all_entries: list[tuple[float, int, Path, str]] = []
    total_bytes = 0
    for sub in ("http_cache", "git_cache", "quarantine"):
        sz, entries = _dir_size_and_entries(layout[sub])
        total_bytes += sz
        for mtime, entry_sz, target in entries:
            all_entries.append((mtime, entry_sz, target, sub))

    if total_bytes > max_bytes:
        all_entries.sort(key=lambda item: item[0])  # oldest mtime first (LRU)
        for mtime, sz, target, sub in all_entries:
            if total_bytes <= low_watermark:
                break
            try:
                res_target = target.resolve()
                if any(res_target == prot or prot.is_relative_to(res_target) or res_target.is_relative_to(prot) for prot in protected):
                    continue
                if sub == "quarantine" and quarantine_grace_seconds > 0 and (now - mtime) < quarantine_grace_seconds:
                    continue
                if target.is_dir():
                    _rmtree_readonly_safe(target)
                elif target.is_file():
                    try:
                        os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
                    except OSError:
                        pass
                    target.unlink(missing_ok=True)
                total_bytes = max(0, total_bytes - sz)
                freed_bytes += sz
                removed_files += 1
            except OSError:
                continue

    return {"remaining_bytes": total_bytes, "freed_bytes": freed_bytes, "removed_entries": removed_files}
