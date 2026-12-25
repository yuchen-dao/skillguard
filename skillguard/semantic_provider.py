"""Optional, host-injected retrieval hints. Not a content or safety auditor."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import json
import re
import time
from typing import Protocol

# Conservative byte limits, not estimates of a model's token usage.
MAX_INPUT_BYTES = 640
MAX_PROBE_BYTES = 80
MAX_DEADLINE_MS = 700
CACHE_TTL_SEC = 600
CACHE_MAX = 128
_POLICY_VERSION = 1
_WORDS = re.compile(r"[a-z][a-z0-9-]{0,27}(?: [a-z][a-z0-9-]{0,27}){0,3}", re.ASCII)


@dataclass(frozen=True)
class SemanticQueryRequest:
    task: str
    keywords: tuple[str, ...]
    required_entities: tuple[str, ...]
    alternatives: tuple[tuple[str, ...], ...]
    primary_anchor: str
    max_probe_bytes: int
    deadline_ms: int


class SemanticProvider(Protocol):
    """Trusted cooperative in-process planner, supplied by the host in code.

    No candidate content, tool handles or environment context are provided.
    The provider returns at most one ordinary search term phrase, not a decision.
    Implementations must respect deadline_ms; this interface is not a sandbox.
    """
    def suggest_query(self, request: SemanticQueryRequest) -> str | None: ...


_STATES = frozenset({
    "disabled", "local_hit", "offline", "unavailable", "not_needed",
    "budget_exhausted", "input_too_large", "empty", "invalid_response",
    "provider_error", "deadline_exceeded", "accepted", "cache_hit",
    "not_available",
})


def semantic_status(requested: bool, state: str) -> dict:
    return {
        "requested": requested is True,
        "state": state,
        "stage": "query_planning",
        "attempts": 0,
        "accepted_probes": 0,
        "issued_probes": 0,
        "cache_hit": False,
        "usage_kind": "not_measured",
        "input_tokens": None,
        "output_tokens": None,
        "max_input_bytes": MAX_INPUT_BYTES,
        "max_probe_bytes": MAX_PROBE_BYTES,
        "max_deadline_ms": MAX_DEADLINE_MS,
        "content_review": "not_performed",
    }


def project_semantic_status(value: object) -> dict:
    """Closed vocabulary; never return the request, probe, model or error text."""
    if not isinstance(value, dict):
        return semantic_status(False, "not_available")
    state = value.get("state")
    state = state if isinstance(state, str) and state in _STATES else "not_available"
    out = semantic_status(value.get("requested") is True, state)
    for k in ("attempts", "accepted_probes", "issued_probes"):
        v = value.get(k)
        if type(v) is int and 0 <= v <= 1:
            out[k] = v
    out["cache_hit"] = value.get("cache_hit") is True
    return out


class SemanticPlanner:
    """One optional hint. Process-local bounded cache, no remote adapter."""
    def __init__(self, provider: SemanticProvider | None = None):
        self._provider = provider
        # Per-instance namespace: replacing a provider requires a new planner.
        self._cache: OrderedDict[str, tuple[float, str]] = OrderedDict()

    @property
    def configured(self) -> bool:
        return self._provider is not None

    def propose(self, *, task: str, keywords: tuple[str, ...],
                required_entities: tuple[str, ...], alternatives: tuple[tuple[str, ...], ...],
                primary_anchor: str, remaining_ms: int) -> tuple[str | None, dict]:
        status = semantic_status(True, "unavailable")
        if self._provider is None:
            return None, status
        deadline_ms = min(MAX_DEADLINE_MS, remaining_ms)
        if deadline_ms <= 0:
            status["state"] = "budget_exhausted"
            return None, status
        payload = (task, keywords, required_entities, alternatives, primary_anchor)
        encoded = json.dumps((_POLICY_VERSION, payload), ensure_ascii=False,
                             separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_INPUT_BYTES:
            status["state"] = "input_too_large"
            return None, status
        key = hashlib.sha256(encoded).hexdigest()
        now = time.monotonic()
        hit = self._cache.get(key)
        if hit and hit[0] > now:
            self._cache.move_to_end(key)
            status.update(state="cache_hit", accepted_probes=1, cache_hit=True)
            return hit[1], status
        self._cache.pop(key, None)
        request = SemanticQueryRequest(task, keywords, required_entities, alternatives,
                                       primary_anchor, MAX_PROBE_BYTES, deadline_ms)
        status["attempts"] = 1
        try:
            result = self._provider.suggest_query(request)
        except Exception:
            status["state"] = "provider_error"
            return None, status
        # Cooperative in-process calls cannot be forcibly cancelled. Discard a
        # late response; a non-cooperative provider is not suitable for this API.
        if (time.monotonic() - now) * 1000 >= deadline_ms:
            status["state"] = "deadline_exceeded"
            return None, status
        if result is None:
            status["state"] = "empty"
            return None, status
        if type(result) is not str or len(result) > MAX_PROBE_BYTES:
            status["state"] = "invalid_response"
            return None, status
        probe = result.strip().lower()
        if not probe:
            status["state"] = "empty"
            return None, status
        if not _WORDS.fullmatch(probe) or len(probe.encode("ascii")) > MAX_PROBE_BYTES:
            status["state"] = "invalid_response"
            return None, status
        self._cache[key] = (time.monotonic() + CACHE_TTL_SEC, probe)
        if len(self._cache) > CACHE_MAX:
            self._cache.popitem(last=False)
        status.update(state="accepted", accepted_probes=1)
        return probe, status
