"""Resilient HTTPS client with OS truststore TLS support and thread-safe ETag disk caching."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import ssl
import threading
import time
import urllib.error
import urllib.request


def build_ssl_contexts() -> list[ssl.SSLContext]:
    """Build ordered SSL contexts handling both proxy SSL_CERT_FILE overrides and Windows/macOS OS trust stores."""
    contexts: list[ssl.SSLContext] = []
    if os.environ.get("SSL_CERT_FILE") or os.environ.get("SSL_CERT_DIR"):
        contexts.append(ssl.create_default_context())
    try:
        import truststore  # type: ignore[import-untyped]

        contexts.append(truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    except Exception:
        pass
    if not (os.environ.get("SSL_CERT_FILE") or os.environ.get("SSL_CERT_DIR")):
        contexts.append(ssl.create_default_context())
    try:
        import certifi  # type: ignore[import-untyped]

        contexts.append(ssl.create_default_context(cafile=certifi.where()))
    except Exception:
        pass
    return contexts


def _is_cert_verify_error(exc: BaseException) -> bool:
    if isinstance(exc, (ssl.SSLCertVerificationError, ssl.SSLError)):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (ssl.SSLCertVerificationError, ssl.SSLError)):
            return True
    msg = str(exc)
    return "CERTIFICATE_VERIFY_FAILED" in msg or "cert" in msg.casefold() or "证书" in msg


def urlopen_resilient(
    req: urllib.request.Request,
    *,
    timeout: float = 12.0,
    max_bytes: int | None = None,
) -> tuple[bytes, dict[str, str], int]:
    """Execute an HTTPS request retrying across verified OS/certifi TLS stores; returns (body, lower_headers, status)."""
    contexts = build_ssl_contexts()
    last_exc: BaseException | None = None

    for ctx in contexts:
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                data = resp.read(max_bytes) if max_bytes is not None else resp.read()
                hdrs = {str(k).casefold(): str(v) for k, v in resp.headers.items()}
                status = int(getattr(resp, "status", 200) or 200)
                return data, hdrs, status
        except urllib.error.HTTPError as exc:
            hdrs = {str(k).casefold(): str(v) for k, v in exc.headers.items()} if exc.headers else {}
            if exc.code == 304:
                return b"", hdrs, 304
            raise
        except (ssl.SSLError, urllib.error.URLError, OSError) as exc:
            last_exc = exc
            if _is_cert_verify_error(exc):
                continue
            raise

    if last_exc is not None:
        raise last_exc
    raise RuntimeError("No SSL contexts available")


class DiskHTTPCache:
    """Thread-safe ETag + TTL disk cache for GitHub API JSON and raw blobs."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = Path(cache_dir)
        self._lock = threading.Lock()
        self.last_response_headers: dict[str, str] = {}

    def _entry_paths(self, url: str) -> tuple[Path, Path]:
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.meta.json", self.cache_dir / f"{digest}.bin"

    def _read_entry(self, meta_path: Path, bin_path: Path) -> tuple[dict | None, bytes | None]:
        if not meta_path.is_file() or not bin_path.is_file():
            return None, None
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            data = bin_path.read_bytes()
            return meta, data
        except (OSError, ValueError):
            return None, None

    def _write_entry(self, meta_path: Path, bin_path: Path, meta: dict, body: bytes | None) -> None:
        with self._lock:
            try:
                self.cache_dir.mkdir(parents=True, exist_ok=True)
                if body is not None:
                    tmp_bin = bin_path.with_name(f"{bin_path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
                    tmp_bin.write_bytes(body)
                    os.replace(tmp_bin, bin_path)
                tmp_meta = meta_path.with_name(f"{meta_path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
                tmp_meta.write_text(json.dumps(meta, ensure_ascii=True), encoding="utf-8")
                os.replace(tmp_meta, meta_path)
            except OSError:
                pass

    def get_bytes(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 12.0,
        ttl_seconds: int = 21_600,
        max_bytes: int | None = None,
    ) -> bytes:
        meta_path, bin_path = self._entry_paths(url)
        with self._lock:
            meta, cached_body = self._read_entry(meta_path, bin_path)

        now = int(time.time())
        if meta and cached_body is not None:
            age = now - int(meta.get("fetched_at") or 0)
            if age < ttl_seconds:
                return cached_body[:max_bytes] if max_bytes is not None else cached_body

        req_headers = dict(headers or {})
        if meta and meta.get("etag") and cached_body is not None:
            req_headers["If-None-Match"] = str(meta["etag"])

        req = urllib.request.Request(url, headers=req_headers, method="GET")
        try:
            body, resp_headers, status = urlopen_resilient(req, timeout=timeout, max_bytes=max_bytes)
        except Exception:
            if cached_body is not None:
                return cached_body[:max_bytes] if max_bytes is not None else cached_body
            raise

        with self._lock:
            self.last_response_headers = resp_headers

        if status == 304 and cached_body is not None:
            updated_meta = {
                "url": url,
                "etag": resp_headers.get("etag") or meta.get("etag"),
                "fetched_at": now,
            }
            self._write_entry(meta_path, bin_path, updated_meta, None)
            return cached_body[:max_bytes] if max_bytes is not None else cached_body

        if max_bytes is not None and len(body) >= max_bytes:
            return body

        new_meta = {
            "url": url,
            "etag": resp_headers.get("etag"),
            "fetched_at": now,
        }
        self._write_entry(meta_path, bin_path, new_meta, body)
        return body

    def get_json(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 12.0,
        ttl_seconds: int = 21_600,
    ) -> dict:
        raw = self.get_bytes(url, headers=headers, timeout=timeout, ttl_seconds=ttl_seconds)
        return json.loads(raw.decode("utf-8"))
