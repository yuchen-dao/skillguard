"""Optional lightweight LLM query expander & task-utility judge (OpenAI-compatible HTTP API via stdlib)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from .http_client import urlopen_resilient


def is_llm_configured() -> bool:
    return bool(os.environ.get("SKILLGUARD_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY"))


def refine_search_queries(task: str, base_queries: list[str], *, use_llm: bool = False, timeout: float = 6.0) -> dict:
    """Optionally spend ~120 tokens to expand a vague user task into crisp English GitHub skill search queries."""
    api_key = os.environ.get("SKILLGUARD_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")
    if not (use_llm and api_key and task.strip()):
        return {"queries": base_queries, "used_llm": False, "model": None}

    base_url = (os.environ.get("SKILLGUARD_LLM_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
    model = os.environ.get("SKILLGUARD_LLM_MODEL") or "gpt-4o-mini"
    payload = {
        "model": model,
        "temperature": 0.0,
        "max_tokens": 120,
        "messages": [
            {
                "role": "system",
                "content": (
                    "Convert the user's task into 2 concise English technical keyword queries (2-4 words each) "
                    "for searching GitHub Agent Skill repositories (SKILL.md). Return strict JSON: "
                    '{"queries": ["query1", "query2"]}.'
                ),
            },
            {"role": "user", "content": task[:400]},
        ],
    }
    req = urllib.request.Request(
        f"{base_url}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            "User-Agent": "SkillGuard-Plugin/1.0",
        },
        method="POST",
    )
    try:
        raw_body, _, _ = urlopen_resilient(req, timeout=timeout)
        data = json.loads(raw_body.decode("utf-8"))
        content = data["choices"][0]["message"]["content"].strip()
        start = content.find("{")
        end = content.rfind("}")
        parsed = json.loads(content[start : end + 1]) if (start != -1 and end > start) else {}
        llm_queries = [str(q).strip() for q in parsed.get("queries", []) if str(q).strip()][:3]
        merged = list(dict.fromkeys([*llm_queries, *base_queries]))[:4]
        return {"queries": merged, "used_llm": bool(llm_queries), "model": model}
    except (OSError, urllib.error.URLError, ValueError, KeyError, IndexError):
        return {"queries": base_queries, "used_llm": False, "model": None}
