"""Pure-Python UTF-8 Stdio MCP JSON-RPC 2.0 Server ('skillguard_engine') with zero external MCP SDK dependencies."""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import Any

from .library_manager import SkillLibraryManager

SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18"}

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "resolve_skill_for_task",
        "description": (
            "Search the local curated SkillGuard library first; if no high-tier (A/B) skill matches and online search is enabled, "
            "search GitHub skill repositories live, vet candidates against security/integrity/fluff gates (blocking D-tier and "
            "filtering C_fluff), and return a compact token-saving brief tailored to the task."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task": {"type": "string", "description": "Natural-language task description (English or Chinese)."},
                "keywords": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional extra technical keywords to sharpen discovery.",
                },
                "enable_online_search": {
                    "type": "boolean",
                    "default": True,
                    "description": "Whether to search public GitHub skill repositories when local library has no A/B match.",
                },
                "use_llm": {
                    "type": "boolean",
                    "default": False,
                    "description": "Optional lightweight LLM query expansion (requires SKILLGUARD_LLM_API_KEY or OPENAI_API_KEY).",
                },
                "sub_category": {
                    "type": "string",
                    "description": "Optional L2 sub-discipline filter (e.g. chemistry-molecular-materials, geoscience-climate-gis, dl-computer-vision-3d).",
                },
                "min_tier": {
                    "type": "string",
                    "enum": ["A", "B", "C"],
                    "default": "B",
                    "description": "Minimum acceptable intrinsic quality tier (default 'B' to drop C_fluff prose bloat and D-tier defects).",
                },
                "token_budget": {
                    "type": "integer",
                    "default": 1400,
                    "description": "Maximum approximate prompt tokens for the returned progressive skill brief.",
                },
            },
            "required": ["task"],
        },
    },
    {
        "name": "inspect_skill",
        "description": (
            "Audit a local skill directory, standalone .md file, or GitHub repo/URL and return its anti-fluff A/B/C/D scorecard, "
            "L1->L2 hierarchical discipline tags, security/spec findings, and Tier-3 sandbox evaluation skeleton."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path_or_url": {"type": "string", "description": "Local path or GitHub repo/URL (e.g. owner/repo)."},
                "enable_semantic_views": {"type": "boolean", "default": True},
            },
            "required": ["path_or_url"],
        },
    },
    {
        "name": "import_skill_collection",
        "description": (
            "Batch-vet a local skill collection directory or remote GitHub skill repository and import only clean skills "
            "meeting min_tier (default B) into the persistent local curated library."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_path_or_url": {"type": "string", "description": "Local directory path or GitHub repo/URL."},
                "min_tier": {"type": "string", "enum": ["A", "B", "C"], "default": "B"},
                "max_online_skills": {"type": "integer", "default": 10},
            },
            "required": ["source_path_or_url"],
        },
    },
    {
        "name": "record_skill_outcome",
        "description": (
            "Record real task execution feedback (PASS or FAIL) for a skill. Promotes proven quarantined online skills into "
            "the permanent local library as A-tier, or demotes skills that hurt task outcomes to C-tier."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "skill_name": {"type": "string", "description": "Skill directory name in library or quarantine."},
                "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
                "task_gain_delta": {"type": "number", "description": "Optional measured gain/regression percentage points."},
                "notes": {"type": "string", "description": "Optional short outcome note."},
            },
            "required": ["skill_name", "verdict"],
        },
    },
    {
        "name": "library_status",
        "description": "Report local curated SkillGuard library health, A/B/C/D tier counts, L2 sub-domains, and model/online readiness.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "verify_skill_sandbox",
        "description": (
            "Run Tier-3 verification checks (syntax compilation, argparse CLI --help probe, bundled unittest suite, "
            "and filesystem mutation audit) inside a read-only networkless Docker container when available. "
            "Fails closed (STATIC_ONLY_NO_DOCKER) when Docker is unavailable unless SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC=1 "
            "(or CLI --allow-host-subprocess) is explicitly set. Strictly refuses D-tier skills."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Local skill directory path or skill name in library/quarantine."},
                "mode": {"type": "string", "enum": ["auto", "docker", "subprocess"], "default": "auto"},
                "timeout_sec": {"type": "integer", "default": 15},
                "apply_feedback": {
                    "type": "boolean",
                    "default": False,
                    "description": "Automatically promote PASS quarantined skills or demote FAIL skills in the ledger.",
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "read_skill_section",
        "description": (
            "Read a specific Markdown section from a vetted (A/B/C) skill by canonical skill_id and section name/path. "
            "Strictly blocks D-tier quarantined skills and path traversal."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "skill_id": {
                    "type": "string",
                    "description": "Canonical skill ID or name from the brief's omitted sections TOC.",
                },
                "section": {
                    "type": "string",
                    "description": "Target section heading or breadcrumb path (e.g. 'CLI Reference / Advanced Flags').",
                },
                "max_tokens": {
                    "type": "integer",
                    "default": 1200,
                    "description": "Maximum tokens to return (clamped server-side to [200, 2000]).",
                },
            },
            "required": ["skill_id", "section"],
        },
    },
]


class SkillGuardMCPServer:
    def __init__(self, manager: SkillLibraryManager | None = None) -> None:
        self.manager = manager or SkillLibraryManager()

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "resolve_skill_for_task":
            return self.manager.resolve_for_task(
                task=str(args["task"]),
                keywords=tuple(args.get("keywords") or ()),
                enable_online_search=bool(args.get("enable_online_search", True)),
                use_llm=bool(args.get("use_llm", False)),
                sub_category=args.get("sub_category"),
                min_tier=str(args.get("min_tier", "B")),
                token_budget=int(args.get("token_budget", 1400)),
            )
        if name == "inspect_skill":
            return self.manager.inspect_target(
                str(args["path_or_url"]),
                enable_semantic_views=bool(args.get("enable_semantic_views", True)),
            )
        if name == "import_skill_collection":
            return self.manager.import_collection(
                str(args["source_path_or_url"]),
                min_tier=str(args.get("min_tier", "B")),
                max_online_skills=int(args.get("max_online_skills", 10)),
            )
        if name == "record_skill_outcome":
            return self.manager.record_outcome(
                skill_name=str(args["skill_name"]),
                verdict=str(args["verdict"]),
                task_gain_delta=args.get("task_gain_delta"),
                notes=str(args.get("notes", "")),
            )
        if name == "library_status":
            return self.manager.get_status()
        if name == "verify_skill_sandbox":
            return self.manager.verify_skill_sandbox(
                target=str(args["target"]),
                mode=str(args.get("mode", "auto")),
                timeout_sec=int(args.get("timeout_sec", 15)),
                apply_feedback=bool(args.get("apply_feedback", False)),
                allow_host_subprocess=False,
                caller_context="mcp",
            )
        if name == "read_skill_section":
            return self.manager.read_skill_section(
                skill_id=str(args["skill_id"]),
                section=str(args["section"]),
                max_tokens=int(args.get("max_tokens", 1200)),
            )
        raise ValueError(f"Unknown tool: {name}")

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        msg_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        # Notifications have no 'id' and must not receive responses
        if msg_id is None:
            return None

        try:
            if method == "initialize":
                req_ver = str(params.get("protocolVersion") or "2024-11-05")
                proto = req_ver if req_ver in SUPPORTED_PROTOCOLS else "2024-11-05"
                result: Any = {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "skillguard_engine", "version": "1.4.3"},
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS_SPEC}
            elif method == "resources/list":
                result = {"resources": []}
            elif method == "prompts/list":
                result = {"prompts": []}
            elif method == "tools/call":
                tname = str(params.get("name") or "")
                targs = params.get("arguments") or {}
                try:
                    payload = self._call_tool(tname, targs)
                    result = {
                        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                        "isError": False,
                    }
                except Exception as exc:
                    result = {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)}, ensure_ascii=False)}],
                        "isError": True,
                    }
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            return {"jsonrpc": "2.0", "id": msg_id, "result": result}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32603, "message": str(exc)},
            }

    def serve_stdio(self) -> None:
        """Serve JSON-RPC 2.0 over binary UTF-8 stdin/stdout (supports both newline and Content-Length framing)."""
        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer

        while True:
            raw_line = stdin.readline()
            if not raw_line:
                break
            stripped = raw_line.strip()
            if not stripped:
                continue

            use_content_length = False
            if stripped.lower().startswith(b"content-length:"):
                use_content_length = True
                length = int(stripped.split(b":", 1)[1].strip())
                while True:
                    hdr = stdin.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                body = stdin.read(length)
            else:
                body = stripped

            try:
                msg = json.loads(body.decode("utf-8"))
            except Exception as exc:
                err = json.dumps(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
                    ensure_ascii=False,
                ).encode("utf-8")
                stdout.write(err + b"\n")
                stdout.flush()
                continue

            resp = self.handle_message(msg)
            if resp is None:
                continue
            out_bytes = json.dumps(resp, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if use_content_length:
                stdout.write(f"Content-Length: {len(out_bytes)}\r\n\r\n".encode("ascii") + out_bytes)
            else:
                stdout.write(out_bytes + b"\n")
            stdout.flush()


def main() -> int:
    os.environ.setdefault("HF_HUB_DISABLE_PROGRESS_BARS", "1")
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
    os.environ.setdefault("TQDM_DISABLE", "1")
    logging.basicConfig(
        level=logging.WARNING,
        stream=sys.stderr,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    SkillGuardMCPServer().serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
