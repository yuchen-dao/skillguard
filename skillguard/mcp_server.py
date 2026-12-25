"""Pure-Python UTF-8 Stdio MCP JSON-RPC 2.0 Server ('skillguard_engine') with zero external MCP SDK dependencies."""

from __future__ import annotations

import json
import logging
import re
import os
import sys
from typing import Any

from . import __version__
from .decision_contract import DECISION_ENUMS, LEAF_ENUMS
from .semantic_provider import project_semantic_status
from .library_manager import SkillLibraryManager
from .local_search_hints import MAX_SEARCH_HINTS, MAX_SEARCH_HINT_LENGTH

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
                "search_hints": {
                    "type": "array", "maxItems": MAX_SEARCH_HINTS, "uniqueItems": True,
                    "items": {"type": "string", "minLength": 1, "maxLength": MAX_SEARCH_HINT_LENGTH},
                    "description": "Optional public English technical terms for local ties and supplemental discovery. Up to four words each, 256 ASCII bytes total. May be sent to GitHub when online. Never include private information.",
                },
                "enable_online_search": {
                    "type": "boolean",
                    "default": True,
                    "description": "Whether to search public GitHub skill repositories when local library has no A/B match.",
                },
                "use_llm": {
                    "type": "boolean",
                    "default": False,
                    "description": "Optional query hint from a host-injected cooperative SemanticProvider; disabled by default. No model or API credentials are configured by this flag.",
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
            "Record caller-reported task feedback (PASS or FAIL), not a sandbox run or publisher attestation. "
            "Reported success for document-only skills is not execution evidence or grounds for automatic promotion. "
            "Existing eligibility and negative outcome rules still apply."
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
            "Fails closed (STATIC_ONLY_NO_DOCKER) when Docker is unavailable; MCP calls always keep "
            "allow_host_subprocess=False (unsandboxed host subprocess fallback is only available via explicit "
            "CLI --allow-host-subprocess or direct Python API opt-in). "
            "Strictly refuses D-tier skills."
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
                    "description": "Copy selected.skill_id or the omitted-sections hint; a raw dot is not a skill ID.",
                },
                "section": {
                    "type": "string",
                    "description": "Target section heading or breadcrumb path (e.g. 'CLI Reference > Advanced Flags').",
                },
                "max_tokens": {
                    "type": "integer",
                    "default": 1200,
                    "description": "Maximum positive integer tokens to return (clamped server-side to [200, 2000]; responses report requested_max_tokens, effective_max_tokens, and clamped).",
                },
                "root_id": {
                    "type": "string",
                    "description": "Optional root identity ('library', 'quarantine', or 'extra:<n>'), paired with rel_path.",
                },
                "rel_path": {
                    "type": "string",
                    "description": "Optional canonical relative path paired with root_id. For a mounted root, copy the pair and the opaque skill_id from resolve.",
                },
            },
            "required": ["skill_id", "section"],
        },
    },
]


_PUBLIC_FIELDS = frozenset({
    "path", "root_id", "rel_path", "source_url", "quality_tier", "score", "substance_score",
    "name", "audit_status", "reason", "demotion_reasons", "review_reasons", "requires_fetch", "source_origin",
    "audited_body_available", "owner", "repo", "branch", "prefix", "commit_sha", "status",
    "inventory_complete", "repo_tree_truncated", "partial_fetch", "remote_file_count", "downloaded_file_count", "skill_id",
}) | frozenset(LEAF_ENUMS)
_CANDIDATE_GROUPS = {
    "quarantined_blocked", "quarantined", "blocked", "review", "skipped_low_tier_fluff", "skipped_incomplete_fetch",
    "skipped_low_tier", "unvetted", "offline_snapshot_candidates", "candidates", "shortlist", "selected", "alternatives",
}


def project_prompt_safe_result(result):
    """Project untrusted candidate records before serializing tool output."""
    def clean(key, text):
        if key == "reason":
            return "Request failed"
        limit = 300 if key in {"source_url", "target", "url"} and text.startswith(("https://", "http://")) else (
            140 if key in {"review_reasons", "demotion_reasons", "summary"} else 80)
        return re.sub(r"[\x00-\x1f\x7f]", "", text)[:limit]

    def project(value, group=""):
        if isinstance(value, list):
            return [project(item, group) for item in value]
        if not isinstance(value, dict):
            if isinstance(value, str) and group in _PUBLIC_FIELDS | {"summary", "target", "url", "logical_name"}:
                return clean(group, value)
            return value
        assessment = value.get("assessment")
        if isinstance(assessment, dict) and (
            group == "unvetted" or "source_url" in value or group in _CANDIDATE_GROUPS
            or assessment.get("quality_tier") == "D"
        ):
            value = {**value, **{k: assessment[k] for k in ("quality_tier", "audit_status", "review_reasons")
                                 if k in assessment and k not in value}}
        if value.get("source_type") == "local" and value.get("quality_tier") == "D":
            value = {"audit_status": "blocked", **value}
        brief = value.get("brief")
        offline = group == "offline_snapshot_candidates" or value.get("source_origin") == "offline_snapshot" or value.get("requires_fetch")
        unsafe = (
            value.get("quality_tier") == "D" or value.get("vetted") is False
            or value.get("quarantined") is True or value.get("blocked") is True
            or value.get("unvetted") is True or value.get("audit_status") == "D"
            or value.get("source_origin") in {"quarantined", "unvetted", "blocked"}
            or bool(value.get("review_reasons"))
            or (isinstance(assessment, dict) and (assessment.get("quality_tier") == "D"
                or assessment.get("audit_status") in {"blocked", "D"} or bool(assessment.get("review_reasons"))))
            or value.get("status") in {"blocked", "unvetted", "quarantined", "skipped_low_tier"}
            or (offline and "candidates" not in value)
        )
        if unsafe or group in _CANDIDATE_GROUPS or "source_url" in value or ("path" in value and "description" in value):
            record = {}
            if "promoted_to_library" in value and value["promoted_to_library"] is None:
                record["promoted_to_library"] = None
            for key in _PUBLIC_FIELDS.intersection(value):
                field = value[key]
                if key in LEAF_ENUMS:
                    if key == "documentation_form" and (unsafe or value.get("quality_tier") not in {"A", "B"}):
                        field = "not_determined"
                    if isinstance(field, str) and field in LEAF_ENUMS[key]:
                        record[key] = field
                    continue
                if isinstance(field, (str, int, float, bool)) or field is None:
                    record[key] = clean(key, field) if isinstance(field, str) else field
                elif key in {"demotion_reasons", "review_reasons"} and isinstance(field, list):
                    record[key] = [clean(key, item) for item in field if isinstance(item, str)]
            if not unsafe and type(value.get("execution_grounded")) is bool:
                record["execution_grounded"] = value["execution_grounded"]
            if offline:
                record.update(requires_fetch=True, audited_body_available=False,
                              candidate_state="review_pending", quality_status="not_determined")
            if (not unsafe and group in {"selected", "alternatives"}
                    and isinstance(brief, dict) and brief.get("allowed") is True
                    and brief.get("quality_tier", "A") in ("A", "B", "C")
                    and not brief.get("review_reasons")
                    and value.get("quality_tier", brief.get("quality_tier")) in {"A", "B", "C"}):
                record["brief"] = {
                    k: v for k, v in brief.items()
                    if k in {"allowed", "sliced", "quality_tier", "brief_markdown", "full_package_tokens",
                             "injected_tokens", "tokens_saved", "savings_pct", "substance_score"}
                    and (isinstance(v, (bool, int, float)) or (k in {"brief_markdown", "quality_tier"} and isinstance(v, str)))
                }
                for key in ("abs_path", "logical_name"):
                    if isinstance(value.get(key), str):
                        record[key] = clean(key, value[key])
            return record
        output = {}
        for key, item in value.items():
            if key in {"raw_error", "raw_error_body", "error_body", "response_body", "raw_body",
                       "skill_md", "raw_skill_md", "remote_error", "description", "body"}:
                continue
            if key == "decision":
                if isinstance(item, dict):
                    output[key] = {k: v for k, v in item.items() if k in DECISION_ENUMS
                                   and isinstance(v, str) and v in DECISION_ENUMS[k]}
            elif key == "semantic":
                output[key] = project_semantic_status(item)
            elif key in LEAF_ENUMS:
                if isinstance(item, str) and item in LEAF_ENUMS[key]:
                    output[key] = item
            elif key == "reason":
                output[key] = "Request failed"
            elif key == "errors" and item:
                output[key] = ["Request failed"]
            elif key == "error" and item:
                output[key] = "Request failed"
            else:
                output[key] = project(item, "unvetted" if key == "skills" and value.get("source_type") == "github" else key)
        return output

    return project(result)


class SkillGuardMCPServer:
    def __init__(self, manager: SkillLibraryManager | None = None) -> None:
        self.manager = manager or SkillLibraryManager()

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        return project_prompt_safe_result(self._dispatch_tool(name, args))

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "resolve_skill_for_task":
            for flag in ("use_llm", "enable_online_search"):
                if flag in args and type(args[flag]) is not bool:
                    raise ValueError(f"{flag} must be a boolean")
            return self.manager.resolve_for_task(
                task=str(args["task"]),
                keywords=tuple(args.get("keywords") or ()),
                enable_online_search=bool(args.get("enable_online_search", True)),
                use_llm=bool(args.get("use_llm", False)),
                sub_category=args.get("sub_category"),
                min_tier=str(args.get("min_tier", "B")),
                token_budget=int(args.get("token_budget", 1400)),
                **({"search_hints": args["search_hints"]} if "search_hints" in args else {}),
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
                root_id=str(args["root_id"]) if args.get("root_id") is not None else None,
                rel_path=str(args["rel_path"]) if args.get("rel_path") is not None else None,
                max_tokens=args.get("max_tokens", 1200),
            )
        raise ValueError(f"Unknown tool: {name}")

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
            }
        msg_id = msg.get("id")
        method = msg.get("method")
        if msg.get("jsonrpc") != "2.0" or not isinstance(method, str) or not method.strip():
            return {
                "jsonrpc": "2.0",
                "id": msg_id if "id" in msg else None,
                "error": {"code": -32600, "message": "Invalid Request: require jsonrpc='2.0' and non-empty string method"},
            }

        # Valid notifications have no 'id' key and must not receive responses; explicit id:null receives a response
        if "id" not in msg:
            return None

        if "params" not in msg:
            params: dict[str, Any] = {}
        else:
            raw_params = msg["params"]
            if not isinstance(raw_params, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
                }
            params = raw_params

        try:
            if method == "initialize":
                req_ver = str(params.get("protocolVersion") or "2024-11-05")
                proto = req_ver if req_ver in SUPPORTED_PROTOCOLS else "2024-11-05"
                result: Any = {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "skillguard_engine", "version": __version__},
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
                tname = params.get("name")
                if not isinstance(tname, str) or not tname:
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32602, "message": "Invalid params: 'name' must be a non-empty string"},
                    }
                if "arguments" not in params:
                    targs: dict[str, Any] = {}
                else:
                    raw_args = params["arguments"]
                    if not isinstance(raw_args, dict):
                        return {
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "error": {"code": -32602, "message": "Invalid params: 'arguments' must be a JSON object"},
                        }
                    targs = raw_args
                if tname == "resolve_skill_for_task":
                    for flag in ("use_llm", "enable_online_search"):
                        if flag in targs and type(targs[flag]) is not bool:
                            return {"jsonrpc": "2.0", "id": msg_id, "error": {
                                "code": -32602, "message": f"Invalid params: '{flag}' must be a boolean"}}
                    if "search_hints" in targs:
                        raw_hints = targs["search_hints"]
                        if not isinstance(raw_hints, list) or any(type(x) is not str for x in raw_hints):
                            return {"jsonrpc": "2.0", "id": msg_id, "error": {
                                "code": -32602, "message": "Invalid params: 'search_hints' must be an array of strings"}}
                if tname == "read_skill_section" and "max_tokens" in targs:
                    mt = targs["max_tokens"]
                    if isinstance(mt, bool) or not isinstance(mt, int) or mt <= 0:
                        return {
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "error": {"code": -32602, "message": "Invalid params: 'max_tokens' must be a positive integer"},
                        }
                if tname in {"resolve_skill_for_task", "import_skill_collection"} and "min_tier" in targs:
                    from .library_manager import normalize_min_tier
                    try:
                        targs = {**targs, "min_tier": normalize_min_tier(targs["min_tier"])}
                    except ValueError as exc:
                        return {
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "error": {"code": -32602, "message": "Invalid min_tier"},
                        }
                try:
                    payload = self._call_tool(tname, targs)
                    result = {
                        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                        "isError": False,
                    }
                except Exception as exc:
                    result = {
                        "content": [{"type": "text", "text": json.dumps({"error": "Tool execution failed"}, ensure_ascii=False)}],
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
                "error": {"code": -32603, "message": "Request failed"},
            }

    def serve_stdio(self) -> None:
        """Serve JSON-RPC 2.0 over binary UTF-8 stdin/stdout (supports bounded NDJSON and strict Content-Length framing)."""
        import re as _re

        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer
        max_header_line = 8192
        max_headers = 64
        max_body = 16 * 1024 * 1024
        strict_len_re = _re.compile(rb"[0-9]{1,10}")

        def _safe_json_bytes(obj: dict) -> bytes:
            # H10: handle lone surrogates (e.g. "\ud800") without raising UnicodeEncodeError
            raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
            try:
                return raw.encode("utf-8")
            except UnicodeEncodeError:
                return json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("ascii")

        def _write_frame(payload: bytes, use_cl: bool) -> None:
            if use_cl:
                stdout.write(f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload)
            else:
                stdout.write(payload + b"\n")
            stdout.flush()

        def _emit_err(code: int, message: str, use_cl: bool) -> None:
            _write_frame(_safe_json_bytes({"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}}), use_cl)

        while True:
            raw_line = stdin.readline(max_body + 1)
            if not raw_line:
                break
            if len(raw_line) > max_body and not raw_line.endswith(b"\n"):
                _emit_err(-32700, "Request line exceeds maximum allowed size", False)
                break
            stripped = raw_line.strip()
            if not stripped:
                continue

            use_content_length = False
            first_low = stripped.lower()
            if first_low.startswith((b"content-length:", b"content-type:")):
                use_content_length = True
                if len(raw_line) > max_header_line:
                    _emit_err(-32700, "Header line exceeds maximum allowed size", True)
                    break
                header_lines = [stripped]
                hdr_count = 1
                bad_hdr = False
                while True:
                    hdr = stdin.readline(max_header_line + 1)
                    if not hdr:
                        bad_hdr = True
                        _emit_err(-32700, "Unexpected EOF while reading headers", True)
                        break
                    if len(hdr) > max_header_line:
                        bad_hdr = True
                        _emit_err(-32700, "Header line exceeds maximum allowed size", True)
                        break
                    if hdr in (b"\r\n", b"\n"):
                        break
                    hdr_count += 1
                    if hdr_count > max_headers:
                        bad_hdr = True
                        _emit_err(-32700, "Too many headers", True)
                        break
                    header_lines.append(hdr.strip())
                if bad_hdr:
                    break
                cl_values = [h.split(b":", 1)[1].strip() for h in header_lines if h.lower().startswith(b"content-length:")]
                if len(cl_values) == 0:
                    _emit_err(-32700, "Missing Content-Length header", True)
                    break
                if len(cl_values) > 1:
                    _emit_err(-32700, "Duplicate Content-Length header", True)
                    break
                raw_len = cl_values[0]
                if not strict_len_re.fullmatch(raw_len):
                    _emit_err(-32700, "Invalid Content-Length header", True)
                    break
                length = int(raw_len)
                if length < 0 or length > max_body:
                    _emit_err(-32700, "Content-Length out of allowed bounds", True)
                    break
                chunks = bytearray()
                while len(chunks) < length:
                    part = stdin.read(length - len(chunks))
                    if not part:
                        break
                    chunks.extend(part)
                if len(chunks) < length:
                    _emit_err(-32700, "Truncated Content-Length body", True)
                    break
                body = bytes(chunks)
            else:
                body = stripped

            try:
                msg = json.loads(body.decode("utf-8"))
            except Exception as exc:
                _emit_err(-32700, f"Parse error: {exc}", use_content_length)
                continue

            if not isinstance(msg, dict):
                _emit_err(-32600, "Invalid Request: expected JSON object", use_content_length)
                continue

            resp = self.handle_message(msg)
            if resp is None:
                continue
            _write_frame(_safe_json_bytes(resp), use_content_length)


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
