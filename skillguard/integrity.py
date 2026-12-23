"""Shared package integrity helpers: fail-closed symlink/reparse checks, manifest hashing, atomic staging & JSON writes."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import time
from typing import Any, Iterator
import uuid

IGNORED_DIR_NAMES: frozenset[str] = frozenset({".git", "__pycache__", ".pytest_cache", ".mypy_cache"})
IGNORED_FILE_NAMES: frozenset[str] = frozenset({".DS_Store", "Thumbs.db"})
IGNORED_FILE_SUFFIXES: frozenset[str] = frozenset({".pyc", ".pyo"})
MAX_PACKAGE_FILE_BYTES: int = 4_000_000
MAX_PACKAGE_TOTAL_BYTES: int = 32 * 1024 * 1024
MAX_PACKAGE_FILES: int = 2048
MAX_TEXT_SNAPSHOT_BYTES: int = 16 * 1024 * 1024
_QUARANTINE_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+__[A-Za-z0-9_.-]+__(.+?)__[0-9a-f]{8}$")
_HASH_SUFFIX_RE = re.compile(r"__[0-9a-f]{8}$")
_BACKUP_DIR_RE = re.compile(r"^\..+\.bak-[0-9a-f]{8}$")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
_RASTER_IMAGE_EXTS: frozenset[str] = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico"})
_DISPLAY_META_ALLOWLIST: frozenset[str] = frozenset({
    "logical_name",
    "source_repo",
    "branch",
    "skill_prefix",
    "source_url",
    "partial_fetch",
    "skipped_files",
    "fetched_at_unix",
    "downloaded_files",
    "source_kind",
})


@dataclass(frozen=True)
class VerifiedProvenanceBinding:
    """Immutable binding tying verified source ownership to an exact canonical manifest SHA-256."""

    root_id: str
    rel_path: str
    expected_manifest_sha256: str
    verified_source_owner: str
    logical_name: str
    source_url: str | None = None


def is_system_temp_dir_name(name: str) -> bool:
    """Return True only for SkillGuard-managed staging/backup directory names directly under a managed root."""
    return name.startswith(".stage_") or bool(_BACKUP_DIR_RE.fullmatch(name))


def normalized_lock_key(path: Path) -> str:
    """Build a case-normalized cross-platform lock key digest for a target directory path."""
    norm = os.path.normcase(os.path.abspath(str(path)))
    return hashlib.sha256(norm.encode("utf-8", "ignore")).hexdigest()[:16]


def validate_ancestor_chain(path: Path, *, stop_at: Path | None = None) -> None:
    """Fail-closed lstat walk up every ancestor from path to stop_at (or filesystem root) WITHOUT resolving symlinks first."""
    cur = Path(os.path.abspath(str(path)))
    stop = Path(os.path.abspath(str(stop_at))) if stop_at is not None else None
    stop_norm = os.path.normcase(str(stop)) if stop is not None else None
    seen: set[str] = set()
    while True:
        cur_norm = os.path.normcase(str(cur))
        if cur_norm in seen:
            break
        seen.add(cur_norm)
        if cur.exists() or os.path.islink(cur):
            if is_symlink_or_reparse(cur):
                raise ValueError(f"Refused symlink or reparse point in path chain: {cur.name}")
        if stop_norm is not None and cur_norm == stop_norm:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def is_valid_raster_image(ext: str, data: bytes) -> bool:
    """Linear, bounded zero-dependency container structure validator for passive raster images (excludes .svg)."""
    import struct
    import zlib

    e = (ext or "").lower()
    if e not in _RASTER_IMAGE_EXTS or len(data) < 12:
        return False
    if e == ".png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n") or len(data) < 45:
            return False
        pos = 8
        saw_ihdr = False
        saw_idat = False
        saw_iend = False
        chunks = 0
        while pos + 12 <= len(data):
            chunks += 1
            if chunks > 4096:
                return False
            clen = struct.unpack(">I", data[pos : pos + 4])[0]
            ctype = data[pos + 4 : pos + 8]
            chunk_end = pos + 12 + clen
            if chunk_end > len(data):
                return False
            payload = data[pos + 8 : pos + 8 + clen]
            stored_crc = struct.unpack(">I", data[pos + 8 + clen : chunk_end])[0]
            if (zlib.crc32(ctype + payload) & 0xFFFFFFFF) != stored_crc:
                return False
            if pos == 8:
                if ctype != b"IHDR" or clen != 13:
                    return False
                w, h = struct.unpack(">II", payload[:8])
                if w == 0 or h == 0 or w > 65536 or h > 65536:
                    return False
                saw_ihdr = True
            elif ctype == b"IDAT":
                if clen > 0:
                    saw_idat = True
            elif ctype == b"IEND":
                saw_iend = clen == 0 and chunk_end == len(data)
                pos = chunk_end
                break
            pos = chunk_end
        return saw_ihdr and saw_idat and saw_iend and pos == len(data)
    if e in {".jpg", ".jpeg"}:
        if not data.startswith(b"\xff\xd8\xff") or len(data) < 12 or not data.endswith(b"\xff\xd9"):
            return False
        sof_markers = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
        saw_sof = False
        saw_sos = False
        pos = 2
        in_scan = False
        n = len(data)
        while pos < n:
            if in_scan:
                nxt = data.find(b"\xff", pos)
                if nxt == -1 or nxt + 1 >= n:
                    return False
                m_byte = data[nxt + 1]
                if m_byte == 0x00 or 0xD0 <= m_byte <= 0xD7:
                    pos = nxt + 2
                    continue
                if m_byte == 0xFF:
                    pos = nxt + 1
                    continue
                if m_byte == 0xD9:
                    return saw_sof and saw_sos and (nxt + 2 == n)
                in_scan = False
                pos = nxt
            if pos + 1 >= n or data[pos] != 0xFF:
                return False
            while pos < n and data[pos] == 0xFF:
                pos += 1
            if pos >= n:
                return False
            marker = data[pos]
            pos += 1
            if marker == 0xD9:
                return saw_sof and saw_sos and pos == n
            if marker == 0x01 or 0xD0 <= marker <= 0xD7:
                continue
            if pos + 2 > n:
                return False
            seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
            if seg_len < 2 or pos + seg_len > n:
                return False
            if marker in sof_markers:
                if seg_len < 8:
                    return False
                h, w = struct.unpack(">HH", data[pos + 3 : pos + 7])
                if w == 0 or h == 0:
                    return False
                saw_sof = True
            elif marker == 0xDA:
                if seg_len < 6 or not saw_sof:
                    return False
                saw_sos = True
                pos += seg_len
                in_scan = True
                continue
            pos += seg_len
        return False
    if e == ".gif":
        if not (data.startswith(b"GIF87a") or data.startswith(b"GIF89a")) or len(data) < 14:
            return False
        w, h, packed = struct.unpack("<HHB", data[6:11])
        if w == 0 or h == 0:
            return False
        pos = 13
        if packed & 0x80:
            pos += 3 * (1 << ((packed & 0x07) + 1))
        saw_img = False
        n = len(data)
        blocks = 0
        while pos < n:
            blocks += 1
            if blocks > 4096:
                return False
            intro = data[pos]
            pos += 1
            if intro == 0x3B:
                return saw_img and pos == n
            if intro == 0x21:
                if pos >= n:
                    return False
                pos += 1  # extension label
                while True:
                    if pos >= n:
                        return False
                    sub_sz = data[pos]
                    pos += 1
                    if sub_sz == 0:
                        break
                    pos += sub_sz
                    if pos > n:
                        return False
            elif intro == 0x2C:
                if pos + 9 > n:
                    return False
                _lx, _ly, iw, ih, lpacked = struct.unpack("<HHHHB", data[pos : pos + 9])
                if iw == 0 or ih == 0:
                    return False
                pos += 9
                if lpacked & 0x80:
                    pos += 3 * (1 << ((lpacked & 0x07) + 1))
                if pos >= n:
                    return False
                pos += 1  # LZW minimum code size
                while True:
                    if pos >= n:
                        return False
                    sub_sz = data[pos]
                    pos += 1
                    if sub_sz == 0:
                        break
                    pos += sub_sz
                    if pos > n:
                        return False
                saw_img = True
            else:
                return False
        return False
    if e == ".webp":
        if len(data) < 20 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
            return False
        riff_sz = struct.unpack("<I", data[4:8])[0]
        if riff_sz + 8 != len(data):
            return False
        pos = 12
        saw_img = False
        chunks = 0
        while pos + 8 <= len(data):
            chunks += 1
            if chunks > 4096:
                return False
            fourcc = data[pos : pos + 4]
            chunk_sz = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
            end_p = pos + 8 + chunk_sz
            if end_p > len(data):
                return False
            payload = data[pos + 8 : end_p]
            if fourcc == b"VP8 ":
                if chunk_sz <= 10 or (payload[0] & 1) != 0 or ((payload[0] >> 1) & 7) > 3 or payload[3:6] != b"\x9d\x01\x2a":
                    return False
                vp8_w = struct.unpack("<H", payload[6:8])[0] & 0x3FFF
                vp8_h = struct.unpack("<H", payload[8:10])[0] & 0x3FFF
                if vp8_w == 0 or vp8_h == 0:
                    return False
                saw_img = True
            elif fourcc == b"VP8L":
                if chunk_sz < 5 or payload[0] != 0x2F:
                    return False
                saw_img = True
            elif fourcc == b"VP8X":
                if chunk_sz < 10:
                    return False
            elif fourcc == b"ANMF":
                if chunk_sz < 16:
                    return False
                saw_img = True
            padded_end = end_p + (chunk_sz & 1)
            if padded_end > len(data):
                return False
            pos = padded_end
        return saw_img and pos == len(data)
    if e == ".ico":
        if len(data) < 22 or data[:4] != b"\x00\x00\x01\x00":
            return False
        count = struct.unpack("<H", data[4:6])[0]
        if count == 0 or count > 64 or 6 + count * 16 > len(data):
            return False
        ranges: list[tuple[int, int]] = []
        cum_bytes = 0
        for i in range(count):
            off = 6 + i * 16
            entry_w = data[off] or 256
            entry_h = data[off + 1] or 256
            img_size, img_off = struct.unpack("<II", data[off + 8 : off + 16])
            img_end = img_off + img_size
            if img_size == 0 or img_off < 6 + count * 16 or img_end > len(data):
                return False
            cum_bytes += img_size
            if cum_bytes > 16 * 1024 * 1024:
                return False
            for r_s, r_e in ranges:
                if not (img_end <= r_s or img_off >= r_e):
                    return False
            ranges.append((img_off, img_end))
            payload = data[img_off:img_end]
            if payload.startswith(b"\x89PNG\r\n\x1a\n"):
                if not is_valid_raster_image(".png", payload):
                    return False
            else:
                if len(payload) < 40:
                    return False
                bi_size, bi_w, bi_h, bi_planes, bi_bpp = struct.unpack("<IiiHH", payload[:16])
                if (
                    bi_size < 40
                    or bi_w <= 0
                    or bi_h == 0
                    or (abs(bi_h) % 2) != 0
                    or bi_w != entry_w
                    or abs(bi_h) != entry_h * 2
                    or bi_planes != 1
                    or bi_bpp not in {1, 4, 8, 16, 24, 32}
                    or len(payload) <= bi_size
                ):
                    return False
        return True
    return False


def _remove_readonly_and_rmtree(path: Path) -> None:
    """Remove a directory tree cleanly on Windows/POSIX even when files are read-only."""
    if not path.exists():
        return

    def _on_err(func: Any, fpath: str, _exc: Any) -> None:
        try:
            os.chmod(fpath, stat.S_IWRITE | stat.S_IREAD)
            func(fpath)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_on_err)


def extract_logical_skill_name(
    path_or_id: str | Path,
    *,
    explicit_name: str | None = None,
    managed_slug: bool = False,
) -> str:
    """Return logical skill name without ever exposing quarantine 8-hex hash suffixes (MED-01, B#3)."""
    if explicit_name and str(explicit_name).strip():
        return str(explicit_name).strip()
    raw = str(path_or_id).replace("\\", "/").strip("/")
    leaf = raw.rsplit("/", 1)[-1] if raw else ""
    if managed_slug:
        m = _QUARANTINE_SLUG_RE.fullmatch(leaf)
        if m:
            return m.group(1)
        if _HASH_SUFFIX_RE.search(leaf):
            stem = _HASH_SUFFIX_RE.sub("", leaf).rstrip("_")
            if not stem:
                return "unknown-skill"
            if "__" in stem:
                parts = [p for p in stem.split("__") if p]
                if len(parts) >= 3:
                    return parts[-1]
                # Truncated owner__repo prefix without 3rd segment: keep readable tail, never the hash
                return parts[-1] if parts else "unknown-skill"
            return stem
        if "__" in leaf:
            return leaf.rsplit("__", 1)[-1]
    return leaf


def is_valid_sha256_hex(val: Any) -> bool:
    return isinstance(val, str) and bool(_SHA256_HEX_RE.fullmatch(val))


def load_provenance_registry(state_dir: Path) -> dict[str, dict[str, dict[str, Any]]]:
    reg_path = Path(state_dir) / "provenance_registry.json"
    if not reg_path.is_file():
        return {}
    try:
        data = json.loads(reg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return data


def _get_provenance_unlocked(state_dir: Path, root_id: str, rel_path: str) -> dict[str, Any] | None:
    if not root_id or not rel_path:
        return None
    reg = load_provenance_registry(Path(state_dir))
    bucket = reg.get(root_id)
    if not isinstance(bucket, dict):
        return None
    entry = bucket.get(rel_path)
    return dict(entry) if isinstance(entry, dict) else None


def _write_recovery_marker(
    recovery_dir: Path,
    backup_dir: Path,
    dst_dir: Path,
    reason: str,
    *,
    state: str = "RECOVERY_FAILED",
) -> Path:
    recovery_dir.mkdir(parents=True, exist_ok=True)
    marker = recovery_dir / f"{backup_dir.name}.json"
    atomic_write_json(
        marker,
        {
            "backup_dir": str(backup_dir),
            "dst_dir": str(dst_dir),
            "state": state,
            "reason": reason,
            "recorded_at_unix": int(time.time()),
        },
    )
    return marker


def _remove_recovery_marker(recovery_dir: Path | None, backup_dir: Path | None) -> None:
    if recovery_dir is None or backup_dir is None:
        return
    try:
        (recovery_dir / f"{backup_dir.name}.json").unlink(missing_ok=True)
    except OSError:
        pass


def _record_provenance_unlocked(state_dir: Path, root_id: str, rel_path: str, entry: dict[str, Any]) -> None:
    if not is_valid_sha256_hex(entry.get("verified_manifest_sha256")):
        raise ValueError("Cannot record verified provenance without a valid 64-hex verified_manifest_sha256")
    sdir = Path(state_dir)
    reg_path = sdir / "provenance_registry.json"
    reg = load_provenance_registry(sdir)
    bucket = reg.setdefault(root_id, {})
    if not isinstance(bucket, dict):
        bucket = {}
        reg[root_id] = bucket
    bucket[rel_path] = dict(entry)
    atomic_write_json(reg_path, reg)


def _remove_provenance_unlocked(state_dir: Path, root_id: str, rel_path: str) -> None:
    sdir = Path(state_dir)
    reg_path = sdir / "provenance_registry.json"
    if not reg_path.is_file():
        return
    reg = load_provenance_registry(sdir)
    bucket = reg.get(root_id)
    if isinstance(bucket, dict) and rel_path in bucket:
        bucket.pop(rel_path, None)
        atomic_write_json(reg_path, reg)


def get_unverified_display_metadata(state_dir: Path, root_id: str, rel_path: str) -> dict[str, Any] | None:
    """Return display-only provenance metadata (physically omits source_owner & verified_manifest_sha256)."""
    if not root_id or not rel_path:
        return None
    reg = load_provenance_registry(state_dir)
    bucket = reg.get(root_id)
    if not isinstance(bucket, dict):
        return None
    entry = bucket.get(rel_path)
    if not isinstance(entry, dict):
        return None
    return {k: entry[k] for k in _DISPLAY_META_ALLOWLIST if k in entry}


def get_verified_provenance(
    state_dir: Path,
    root_id: str,
    rel_path: str,
    *,
    current_manifest_sha256: str,
) -> dict[str, Any] | None:
    """Fail-closed verified provenance lookup: REQUIRES a valid 64-hex current_manifest_sha256 matching registry."""
    if not root_id or not rel_path or not is_valid_sha256_hex(current_manifest_sha256):
        return None
    reg = load_provenance_registry(state_dir)
    bucket = reg.get(root_id)
    if not isinstance(bucket, dict):
        return None
    entry = bucket.get(rel_path)
    if not isinstance(entry, dict):
        return None
    exp_man = entry.get("verified_manifest_sha256")
    if not is_valid_sha256_hex(exp_man) or exp_man != current_manifest_sha256:
        return None
    return dict(entry)


def record_verified_provenance(
    state_dir: Path,
    root_id: str,
    rel_path: str,
    entry: dict[str, Any],
) -> None:
    """Persist verified provenance externally under <state_dir>/provenance_registry.json."""
    sdir = Path(state_dir)
    with file_lock(sdir / "locks" / "provenance_registry.lock"):
        _record_provenance_unlocked(sdir, root_id, rel_path, entry)


def remove_verified_provenance(state_dir: Path, root_id: str, rel_path: str) -> None:
    sdir = Path(state_dir)
    reg_path = sdir / "provenance_registry.json"
    if not reg_path.is_file():
        return
    with file_lock(sdir / "locks" / "provenance_registry.lock"):
        _remove_provenance_unlocked(sdir, root_id, rel_path)


def is_symlink_or_reparse(path: Path) -> bool:
    """Return True if path is a symlink/reparse point OR if lstat fails (fail-closed)."""
    try:
        if os.path.islink(path):
            return True
        info = path.lstat()
        return stat.S_ISLNK(info.st_mode) or bool((getattr(info, "st_file_attributes", 0) or 0) & 1024)
    except OSError:
        return True


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65_536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_manifest_sha256(file_hashes: dict[str, str]) -> str:
    """Compute canonical manifest SHA-256 shared across engine, integrity, cache, and ledger."""
    canonical = json.dumps(sorted(file_hashes.items()), ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@contextmanager
def file_lock(lock_path: Path, *, timeout_sec: float = 10.0) -> Iterator[None]:
    """Cross-process crash-safe advisory file lock (msvcrt on Windows, fcntl.flock on POSIX)."""
    target = Path(lock_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(target), os.O_CREAT | os.O_RDWR, 0o600)
    locked = False
    deadline = time.monotonic() + max(0.5, timeout_sec)
    try:
        while True:
            try:
                if os.name == "nt":
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out waiting for file lock: {target.name}")
                time.sleep(0.015)
        yield
    finally:
        if locked:
            try:
                if os.name == "nt":
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


@contextmanager
def try_file_lock(lock_path: Path) -> Iterator[bool]:
    """Non-blocking cross-process advisory file lock yielding True iff lock was acquired."""
    target = Path(lock_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(target), os.O_CREAT | os.O_RDWR, 0o600)
    locked = False
    try:
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError:
            locked = False
        yield locked
    finally:
        if locked:
            try:
                if os.name == "nt":
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def build_package_manifest(
    root_dir: Path,
    *,
    excluded_subdirs: set[str] | tuple[str, ...] = (),
    ignored_names: frozenset[str] = IGNORED_FILE_NAMES,
    ignored_dirs: frozenset[str] = IGNORED_DIR_NAMES,
    ignored_suffixes: frozenset[str] = IGNORED_FILE_SUFFIXES,
    max_file_bytes: int = MAX_PACKAGE_FILE_BYTES,
    max_total_bytes: int = MAX_PACKAGE_TOTAL_BYTES,
    max_files: int = MAX_PACKAGE_FILES,
    max_text_snapshot_bytes: int = MAX_TEXT_SNAPSHOT_BYTES,
    include_bytes_snapshot: bool = False,
    strict: bool = True,
) -> dict[str, Any]:
    """Build deterministic package manifest (+ optional single-pass bounded text snapshot & raster validation)."""
    root = Path(root_dir)
    if is_symlink_or_reparse(root):
        raise ValueError(f"Refused symlink or unreadable package root: {root.name}")
    if not root.is_dir():
        raise ValueError(f"Expected a regular package directory: {root}")

    excluded = {d.replace("\\", "/").strip("/") for d in excluded_subdirs if d}
    records: list[list[Any]] = []
    file_hashes: dict[str, str] = {}
    file_bytes: dict[str, bytes] = {}
    valid_binary_assets: list[str] = []
    nested_skill_dirs: list[str] = []
    skipped_items: list[str] = []
    total_bytes = 0
    text_snapshot_bytes = 0

    def _walk_fail(err: OSError) -> None:
        raise ValueError(f"Unreadable package directory entry: {err}") from err

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_walk_fail):
        dirnames.sort()
        parent = Path(dirpath)
        rel_parent = parent.relative_to(root).as_posix()
        for dname in list(dirnames):
            dp = parent / dname
            rel_d = dname if rel_parent == "." else f"{rel_parent}/{dname}"
            if dname in ignored_dirs or rel_d in excluded:
                dirnames.remove(dname)
                continue
            if is_symlink_or_reparse(dp):
                if strict:
                    raise ValueError(f"Refused symlink or reparse point directory: {rel_d}")
                dirnames.remove(dname)
                skipped_items.append(rel_d)
                continue
            if (dp / "SKILL.md").exists() and rel_d not in excluded:
                nested_skill_dirs.append(rel_d)

        for fname in sorted(filenames):
            if fname in ignored_names or any(fname.lower().endswith(sfx) for sfx in ignored_suffixes):
                continue
            fp = parent / fname
            rel_f = fname if rel_parent == "." else f"{rel_parent}/{fname}"
            if len(records) >= max_files:
                if strict:
                    raise ValueError(f"Package exceeds file count limit ({max_files}): {rel_f}")
                skipped_items.append(rel_f)
                continue
            if is_symlink_or_reparse(fp):
                if strict:
                    raise ValueError(f"Refused symlink or reparse point file: {rel_f}")
                skipped_items.append(rel_f)
                continue
            try:
                info = fp.lstat()
            except OSError as exc:
                if strict:
                    raise ValueError(f"Cannot inspect package file {rel_f}: {exc}") from exc
                skipped_items.append(rel_f)
                continue
            if not stat.S_ISREG(info.st_mode):
                if strict:
                    raise ValueError(f"Refused non-regular package file: {rel_f}")
                skipped_items.append(rel_f)
                continue
            if info.st_size > max_file_bytes:
                if strict:
                    raise ValueError(f"Package file exceeds size limit ({max_file_bytes} B): {rel_f}")
                skipped_items.append(rel_f)
                continue
            if total_bytes + int(info.st_size) > max_total_bytes:
                if strict:
                    raise ValueError(f"Package exceeds total byte limit ({max_total_bytes} B): {rel_f}")
                skipped_items.append(rel_f)
                continue
            ext = fp.suffix.lower()
            raw = fp.read_bytes()
            if len(raw) > max_file_bytes or total_bytes + len(raw) > max_total_bytes:
                if strict:
                    raise ValueError(f"Package file grew beyond budget while reading: {rel_f}")
                skipped_items.append(rel_f)
                continue
            sha = hashlib.sha256(raw).hexdigest()
            if ext in _RASTER_IMAGE_EXTS:
                total_bytes += len(raw)
                if is_valid_raster_image(ext, raw):
                    valid_binary_assets.append(rel_f)
                else:
                    skipped_items.append(rel_f)
            else:
                if b"\x00" in raw:
                    total_bytes += len(raw)
                    skipped_items.append(rel_f)
                else:
                    try:
                        raw.decode("utf-8")
                    except UnicodeDecodeError:
                        total_bytes += len(raw)
                        skipped_items.append(rel_f)
                    else:
                        if text_snapshot_bytes + len(raw) > max_text_snapshot_bytes:
                            if strict:
                                raise ValueError(f"Package text snapshot exceeds limit ({max_text_snapshot_bytes} B): {rel_f}")
                            skipped_items.append(rel_f)
                            continue
                        total_bytes += len(raw)
                        text_snapshot_bytes += len(raw)
                        if include_bytes_snapshot:
                            file_bytes[rel_f] = raw
            records.append([rel_f, int(info.st_size), sha])
            file_hashes[rel_f] = sha

    records.sort(key=lambda r: r[0])
    manifest_sha = compute_manifest_sha256(file_hashes)
    return {
        "files": [r[0] for r in records],
        "records": records,
        "file_hashes": file_hashes,
        "file_bytes": file_bytes if include_bytes_snapshot else {},
        "valid_binary_assets": sorted(set(valid_binary_assets)),
        "nested_skill_dirs": sorted(set(nested_skill_dirs)),
        "skipped": sorted(set(skipped_items)),
        "manifest_sha256": manifest_sha if not skipped_items else None,
        "total_bytes": total_bytes,
    }


def _replace_directory_locked(
    stage: Path,
    dst: Path,
    *,
    allow_overwrite: bool = True,
    before_swap: Any = None,
    after_swap: Any = None,
    restore_on_rollback: Any = None,
    recovery_dir: Path | None = None,
) -> None:
    """Explicit state-machine directory swap: INIT -> BACKUP_MOVED -> SWAPPED -> COMMITTED | ROLLING_BACK -> ROLLED_BACK | RECOVERY_FAILED."""
    validate_ancestor_chain(stage)
    validate_ancestor_chain(dst)
    if not stage.is_dir():
        raise ValueError(f"Invalid staging directory: {stage}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() and is_symlink_or_reparse(dst):
        raise ValueError(f"Refused symlink destination directory: {dst}")
    if not allow_overwrite and dst.exists():
        raise FileExistsError(f"Destination already exists and overwrite is disabled: {dst}")
    had_target = dst.exists()
    backup_dir: Path | None = None
    backup_moved = False
    backup_restored = False
    prov_restored = False
    marker_persisted = False
    pre_swap_marker_dir: Path | None = None
    state = "INIT"
    before_ran = False
    try:
        if had_target:
            backup_dir = dst.parent / f".{dst.name}.bak-{uuid.uuid4().hex[:8]}"
            if recovery_dir is not None:
                _write_recovery_marker(
                    recovery_dir,
                    backup_dir,
                    dst,
                    "swap_in_progress",
                    state="SWAP_IN_PROGRESS",
                )
                pre_swap_marker_dir = backup_dir
                marker_persisted = True
        if before_swap is not None:
            before_swap()
            before_ran = True
        if had_target and backup_dir is not None:
            os.replace(dst, backup_dir)
            backup_moved = True
            state = "BACKUP_MOVED"
        os.replace(stage, dst)
        state = "SWAPPED"
        if after_swap is not None:
            after_swap()
        state = "COMMITTED"
    except Exception as exc:
        prev_state = state
        state = "ROLLING_BACK"
        rb_errors: list[str] = []
        stage_restored = prev_state != "SWAPPED"
        if prev_state == "SWAPPED":
            if dst.exists() and not stage.exists():
                try:
                    os.replace(dst, stage)
                    stage_restored = True
                except OSError as rb_exc:
                    rb_errors.append(f"restore_stage: {rb_exc}")
            else:
                rb_errors.append("restore_stage: destination missing or stage path occupied")
        if backup_moved and backup_dir is not None:
            if backup_dir.exists():
                if not dst.exists():
                    try:
                        os.replace(backup_dir, dst)
                        backup_restored = True
                    except OSError as rb_exc:
                        rb_errors.append(f"restore_backup: {rb_exc}")
                else:
                    rb_errors.append("restore_backup: destination still occupied after failed stage rollback")
            else:
                rb_errors.append("restore_backup: backup directory disappeared unexpectedly")
        elif had_target and not backup_moved and not dst.exists():
            rb_errors.append("restore_backup: original target missing despite backup not moved")
        if before_ran and not rb_errors and restore_on_rollback is not None:
            try:
                restore_on_rollback()
                prov_restored = True
            except Exception as rb_exc:
                rb_errors.append(f"restore_provenance: {rb_exc}")
        elif not before_ran or restore_on_rollback is None:
            prov_restored = True
        if rb_errors:
            state = "RECOVERY_FAILED"
            if recovery_dir is not None and backup_dir is not None and (backup_moved or backup_dir.exists()):
                try:
                    _write_recovery_marker(
                        recovery_dir,
                        backup_dir,
                        dst,
                        f"{exc} | {'; '.join(rb_errors)}",
                        state="RECOVERY_FAILED",
                    )
                    marker_persisted = True
                except OSError as mk_exc:
                    marker_persisted = False
                    rb_errors.append(f"write_recovery_marker: {mk_exc}")
            detail = "; ".join(rb_errors)
            if backup_restored:
                status_note = "directory restored" if prov_restored else "directory restored with provenance restore failed"
            elif backup_moved and backup_dir is not None and backup_dir.exists():
                status_note = f"backup retained at {backup_dir} (marker_persisted={marker_persisted})"
            elif not had_target and not stage_restored:
                status_note = "initial install destination not rolled back"
            else:
                status_note = "recovery incomplete"
            msg = f"Directory swap failed ({exc}); rollback failed ({detail}); {status_note}"
            raise RuntimeError(msg) from exc
        state = "ROLLED_BACK"
        if pre_swap_marker_dir is not None:
            _remove_recovery_marker(recovery_dir, pre_swap_marker_dir)
        raise
    finally:
        if state == "COMMITTED":
            if backup_moved and backup_dir is not None and backup_dir.exists():
                _remove_readonly_and_rmtree(backup_dir)
            if pre_swap_marker_dir is not None:
                _remove_recovery_marker(recovery_dir, pre_swap_marker_dir)


def atomic_replace_directory(
    stage_dir: Path,
    dst_dir: Path,
    *,
    lock_path: Path | None = None,
    allow_overwrite: bool = True,
) -> None:
    """Cross-platform locked directory swap with automatic backup rollback on second replace failure (HIGH-04)."""
    stage = Path(stage_dir)
    dst = Path(dst_dir)
    lk = lock_path if lock_path is not None else (dst.parent / f".swap_{normalized_lock_key(dst)}.lock")
    with file_lock(lk):
        _replace_directory_locked(stage, dst, allow_overwrite=allow_overwrite)


def atomic_replace_directory_with_provenance(
    stage_dir: Path,
    dst_dir: Path,
    *,
    state_dir: Path,
    root_id: str,
    rel_path: str,
    provenance_entry: dict[str, Any] | None = None,
    lock_path: Path | None = None,
    allow_overwrite: bool = True,
) -> None:
    """Fixed lock-order transaction: stage_* -> swap_* -> provenance_registry.lock -> revoke -> swap -> record/remove (with rollback restore)."""
    stage = Path(stage_dir)
    dst = Path(dst_dir)
    sdir = Path(state_dir)
    lk = lock_path if lock_path is not None else (sdir / "locks" / f"swap_{normalized_lock_key(dst)}.lock")
    with file_lock(lk):
        with file_lock(sdir / "locks" / "provenance_registry.lock"):
            old_entry = _get_provenance_unlocked(sdir, root_id, rel_path)
            restore_fn = (
                (lambda: _record_provenance_unlocked(sdir, root_id, rel_path, old_entry))
                if (old_entry is not None and is_valid_sha256_hex(old_entry.get("verified_manifest_sha256")))
                else None
            )
            _replace_directory_locked(
                stage,
                dst,
                allow_overwrite=allow_overwrite,
                before_swap=lambda: _remove_provenance_unlocked(sdir, root_id, rel_path),
                after_swap=(
                    (lambda: _record_provenance_unlocked(sdir, root_id, rel_path, provenance_entry))
                    if provenance_entry is not None
                    else None
                ),
                restore_on_rollback=restore_fn,
                recovery_dir=sdir / "recovery",
            )


def copy_manifest_files(
    src_dir: Path,
    dst_dir: Path,
    rel_paths: list[str],
    *,
    expected_file_hashes: dict[str, str] | None = None,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Copy ONLY approved regular manifest files into dst_dir and verify copied digest."""
    src = Path(src_dir)
    dst = Path(dst_dir)
    if is_symlink_or_reparse(src):
        raise ValueError(f"Refused symlink source root: {src.name}")
    src_resolved = src.resolve()
    dst.mkdir(parents=True, exist_ok=True)
    dst_resolved = dst.resolve()

    for rel in sorted(set(rel_paths)):
        norm_rel = rel.replace("\\", "/").lstrip("/")
        if not norm_rel or ".." in norm_rel.split("/") or ":" in norm_rel or "\x00" in norm_rel:
            raise ValueError(f"Invalid manifest relative path: {rel!r}")
        sp = src / norm_rel
        if is_symlink_or_reparse(sp):
            raise ValueError(f"Refused symlink file during staging: {norm_rel}")
        sp_real = sp.resolve()
        if not sp_real.is_relative_to(src_resolved):
            raise ValueError(f"Source file escapes package root: {norm_rel}")
        try:
            info = sp.lstat()
        except OSError as exc:
            raise ValueError(f"Missing or unreadable source file {norm_rel}: {exc}") from exc
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Refused non-regular source file: {norm_rel}")
        dp = (dst / norm_rel)
        if not dp.resolve().is_relative_to(dst_resolved):
            raise ValueError(f"Destination path escapes staging root: {norm_rel}")
        dp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(sp_real, dp)
        if expected_file_hashes and norm_rel in expected_file_hashes:
            copied_sha = compute_file_sha256(dp)
            if copied_sha != expected_file_hashes[norm_rel]:
                raise ValueError(f"Integrity mismatch after copying {norm_rel}")

    staged = build_package_manifest(dst)
    if expected_manifest_sha256 and staged["manifest_sha256"] != expected_manifest_sha256:
        raise ValueError(
            f"Staged manifest SHA-256 mismatch (expected {expected_manifest_sha256}, got {staged['manifest_sha256']})"
        )
    return staged


def atomic_write_json(path: Path, data: Any) -> None:
    """Atomically write UTF-8 JSON using temp file + fsync + os.replace (with brief Windows retry)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                os.replace(tmp_path, target)
                return
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.02 * (attempt + 1))
        if last_err is not None:
            raise last_err
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
