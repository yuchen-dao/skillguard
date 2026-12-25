"""Optional, user-supplied CC-CEDICT data. No downloading or executable assets."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tempfile
import zlib

CEDICT_FILENAME = "cedict_1_0_ts_utf-8_mdbg.txt.gz"
CEDICT_SOURCE = "https://www.mdbg.net/chinese/dictionary?page=cc-cedict"
CEDICT_ATTRIBUTION = "CC-CEDICT contributors; published by MDBG Chinese Dictionary"
CEDICT_LICENSE = "CC-BY-SA-4.0"
CEDICT_LICENSE_URL = "https://creativecommons.org/licenses/by-sa/4.0/"
_MAX_INPUT = 32 * 1024 * 1024
_MAX_CONTENT = 64 * 1024 * 1024
_MAX_ENTRIES = 500_000
_MAX_LINE_CHARS = 8192
_LINE_RE = re.compile(r"^(\S+)\s+(\S+)\s+\[[^\]]+\]\s+/(.+)/\s*$")
_HEADER_KEYS = {"version", "subversion", "format", "charset", "generated", "date", "entries"}


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest_path(path: Path) -> Path:
    return path.with_name(path.name + ".json")


def _bounded_read(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise ValueError("Expected a regular dictionary data file")
    with path.open("rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Dictionary data exceeds the size bound")
    return data


def _parse(payload: bytes):
    if len(payload) > _MAX_CONTENT:
        raise ValueError("Dictionary content exceeds the size bound")
    # Preserve original bytes for hashes and archive; BOM is only ignored in parsing.
    try:
        text = payload.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("Dictionary content must be valid UTF-8") from exc
    headers = {}
    rows = []
    for raw in io.StringIO(text, newline=None):
        line = raw.strip()
        if not line:
            continue
        if len(line) > _MAX_LINE_CHARS:
            raise ValueError("Dictionary line exceeds the size bound")
        if line.startswith("#"):
            m = re.fullmatch(r"#!\s*([a-zA-Z]+)\s*=\s*(.*?)\s*", line)
            if m and m[1].lower() in _HEADER_KEYS:
                key, value = m[1].lower(), m[2]
                if not value or len(value) > 128 or any(ord(c) < 32 or ord(c) == 127 for c in value):
                    raise ValueError("Invalid dictionary header value")
                if key in headers and headers[key] != value:
                    raise ValueError("Conflicting dictionary headers")
                headers[key] = value
            continue
        m = _LINE_RE.fullmatch(line)
        if not m:
            raise ValueError("Invalid CC-CEDICT entry format")
        rows.append((m[1], m[2], m[3]))
        if len(rows) > _MAX_ENTRIES:
            raise ValueError("Dictionary entry count exceeds the bound")
    if not rows:
        raise ValueError("Dictionary has no valid entries")
    declared = headers.get("entries")
    if declared is not None and (not declared.isascii() or not declared.isdecimal() or int(declared) != len(rows)):
        raise ValueError("Dictionary entry count does not match its header")
    return headers, rows


def read_dictionary(path: Path):
    """Read an explicitly selected .txt/.gz; reject malformed or partial datasets."""
    if path.suffix.lower() not in {".gz", ".txt"}:
        raise ValueError("Dictionary source must be a .txt or .gz file")
    raw = _bounded_read(path, _MAX_INPUT)
    if path.suffix.lower() == ".gz":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as fh:
                payload = fh.read(_MAX_CONTENT + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise ValueError("Dictionary gzip could not be decoded") from exc
    else:
        payload = raw
    headers, rows = _parse(payload)
    info = {"file_sha256": _sha(raw), "content_sha256": _sha(payload),
            "entry_count": len(rows), "upstream_headers": headers}
    return payload, rows, info


def read_installed_dictionary(path: Path):
    """Check a local data file and, when present, its measured import manifest."""
    _, rows, info = read_dictionary(path)
    meta_path = manifest_path(path)
    if not meta_path.exists():
        return rows, info, None  # existing manually placed dictionaries remain supported
    try:
        meta = json.loads(_bounded_read(meta_path, 65536).decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Dictionary import manifest could not be read") from exc
    if not isinstance(meta, dict) or meta.get("schema_version") != 1:
        raise ValueError("Unsupported dictionary import manifest")
    if any(meta.get(k) != info[k] for k in ("file_sha256", "content_sha256", "entry_count", "upstream_headers")):
        raise ValueError("Dictionary import manifest does not match data")
    if (meta.get("source_url") != CEDICT_SOURCE or meta.get("license") != CEDICT_LICENSE or
            meta.get("license_url") != CEDICT_LICENSE_URL or meta.get("attribution") != CEDICT_ATTRIBUTION or
            meta.get("provenance") != "user_supplied_not_authenticated" or
            not isinstance(meta.get("data_version"), str) or not meta["data_version"].strip() or
            not isinstance(meta.get("source_file_sha256"), str) or
            not re.fullmatch(r"[0-9a-f]{64}", meta["source_file_sha256"])):
        raise ValueError("Dictionary import manifest metadata is incomplete")
    return rows, info, meta


def _atomic_write(path: Path, data: bytes):
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".cedict-", delete=False) as fh:
            temp = Path(fh.name)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def import_dictionary(source: Path, output_dir: Path, *, data_version: str,
                      source_sha256: str | None = None, replace: bool = False):
    """Create the deterministic local archive plus attribution/measurement sidecar."""
    if not data_version.strip() or len(data_version) > 120 or any(ord(c) < 32 or ord(c) == 127 for c in data_version):
        raise ValueError("Provide the dictionary release/version label (up to 120 characters)")
    payload, _, info = read_dictionary(source)
    if source_sha256 is not None:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", source_sha256) or source_sha256.lower() != info["file_sha256"]:
            raise ValueError("Dictionary source SHA-256 does not match")
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=buf, mode="wb", mtime=0, compresslevel=9) as fh:
        fh.write(payload)
    archive = buf.getvalue()
    if len(archive) > _MAX_INPUT:
        raise ValueError("Dictionary archive exceeds the size bound")
    meta = {"schema_version": 1, "source_url": CEDICT_SOURCE, "attribution": CEDICT_ATTRIBUTION,
            "license": CEDICT_LICENSE, "license_url": CEDICT_LICENSE_URL,
            "data_version": data_version.strip(), "provenance": "user_supplied_not_authenticated",
            "source_file_sha256": info["file_sha256"], "file_sha256": _sha(archive),
            "content_sha256": info["content_sha256"], "entry_count": info["entry_count"],
            "upstream_headers": info["upstream_headers"]}
    meta_bytes = (json.dumps(meta, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    dest = output_dir / CEDICT_FILENAME
    sidecar = manifest_path(dest)
    if not replace:
        for path, expected in ((dest, archive), (sidecar, meta_bytes)):
            if path.exists() and _bounded_read(path, max(_MAX_INPUT, len(expected))) != expected:
                raise ValueError("Dictionary asset already exists; use --replace to replace it")
    output_dir.mkdir(parents=True, exist_ok=True)
    # Each replacement is atomic. If interrupted between the two files, the
    # reader rejects the mismatched pair until an explicit re-import.
    _atomic_write(sidecar, meta_bytes)
    _atomic_write(dest, archive)
    return {"path": str(dest), "manifest_path": str(sidecar), **meta}
