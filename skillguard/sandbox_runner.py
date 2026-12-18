"""Optional Tier-3 isolated sandbox verification runner (Docker read-only / scrubbed subprocess)."""

from __future__ import annotations

import ast
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

from .engine import assess_skill

_SENSITIVE_ENV_NAME_RE = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|COOKIE|AUTH|PRIVATE|BEARER|AWS_|OPENAI|ANTHROPIC)",
    re.I,
)


def _scrubbed_env() -> dict[str, str]:
    clean: dict[str, str] = {}
    for k, v in os.environ.items():
        if _SENSITIVE_ENV_NAME_RE.search(k):
            continue
        clean[k] = v
    clean["PYTHONDONTWRITEBYTECODE"] = "1"
    clean["NO_PROXY"] = "*"
    clean["HTTP_PROXY"] = "http://127.0.0.1:0"
    clean["HTTPS_PROXY"] = "http://127.0.0.1:0"
    return clean


def _snapshot_tree(root: Path) -> dict[str, str]:
    snap: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in {"__pycache__", ".pytest_cache"})
        for fn in sorted(filenames):
            if fn.endswith(".pyc"):
                continue
            p = Path(dirpath) / fn
            if p.is_symlink():
                continue
            rel = p.relative_to(root).as_posix()
            snap[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return snap


def _script_has_cli_entrypoint(py_path: Path) -> bool:
    try:
        src = py_path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(src)
    except (OSError, SyntaxError):
        return False
    has_cli_lib = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(a.name.split(".")[0] in {"argparse", "click", "typer"} for a in node.names):
            has_cli_lib = True
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] in {"argparse", "click", "typer"}:
            has_cli_lib = True
    return has_cli_lib and ("__main__" in src or "ArgumentParser" in src or "argparse" in src)


def _docker_available() -> bool:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False
    try:
        proc = subprocess.run([docker_bin, "info"], capture_output=True, text=True, timeout=4)
        return proc.returncode == 0
    except Exception:
        return False


_DOCKER_HARDENING_FLAGS = (
    "network=none",
    "read-only",
    "cap-drop=ALL",
    "no-new-privileges",
    "user=65534:65534",
    "pids-limit=64",
    "memory=256m",
    "cpus=1",
)


def build_docker_run_cmd(
    *,
    image: str = "python:3.12-slim",
    skill_dir: Path,
    script_relpath: str = "",
    cmd_args: list[str] | tuple[str, ...] | None = None,
    docker_bin: str = "docker",
    memory_limit: str = "256m",
    cpus: str = "1",
    pids_limit: int = 64,
) -> list[str]:
    """Assemble hardened Docker run command matching Security Model & Boundaries."""
    cmd = [
        docker_bin,
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user",
        "65534:65534",
        f"--pids-limit={pids_limit}",
        f"--memory={memory_limit}",
        f"--memory-swap={memory_limit}",
        f"--cpus={cpus}",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "-e",
        "HOME=/tmp",
        "-e",
        "TMPDIR=/tmp",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-v",
        f"{Path(skill_dir).resolve()}:/skill:ro",
        "-w",
        "/skill",
        image,
    ]
    if cmd_args is not None:
        cmd.extend(["python3", "-B", *cmd_args])
    else:
        rel = script_relpath.lstrip("/")
        cmd.extend(["python3", "-B", f"/skill/{rel}"])
    return cmd


def _run_probe_subprocess(tmp_skill: Path, checks_plan: list[tuple[str, list[str]]], timeout_sec: int, *, use_docker: bool) -> list[dict]:
    env = _scrubbed_env()
    results: list[dict] = []
    docker_bin = shutil.which("docker") if use_docker else None

    for check_name, cmd_args in checks_plan:
        t0 = time.perf_counter()
        if use_docker and docker_bin:
            exec_cmd = build_docker_run_cmd(
                image="python:3.12-slim",
                skill_dir=tmp_skill,
                cmd_args=cmd_args,
                docker_bin=docker_bin,
            )
        else:
            exec_cmd = [sys.executable, "-B", *cmd_args]

        try:
            proc = subprocess.run(
                exec_cmd,
                cwd=str(tmp_skill),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            dur = round((time.perf_counter() - t0) * 1000, 1)
            results.append({
                "check": check_name,
                "passed": proc.returncode == 0,
                "returncode": proc.returncode,
                "duration_ms": dur,
                "output_tail": (proc.stdout + "\n" + proc.stderr).strip()[-400:],
            })
        except subprocess.TimeoutExpired:
            dur = round((time.perf_counter() - t0) * 1000, 1)
            results.append({
                "check": check_name,
                "passed": False,
                "returncode": -1,
                "duration_ms": dur,
                "output_tail": f"Timed out after {timeout_sec}s",
            })
    return results


def run_tier3_sandbox_probe(
    skill_dir: Path | str,
    assessment: dict | None = None,
    *,
    mode: str = "auto",
    timeout_sec: int = 15,
    allow_host_subprocess: bool = False,
    caller_context: str = "cli",
) -> dict:
    """Safely verify shortlisted A/B/C skills inside Docker (fail-closed if Docker unavailable unless opted in)."""
    src = Path(skill_dir)
    rep = assessment or assess_skill(src)
    pkg_name = str(rep.get("name") or src.name)

    if rep.get("quality_tier") == "D" or rep.get("review_reasons"):
        return {
            "schema": "tier3-sandbox-eval-v1",
            "package": pkg_name,
            "mode": "refused",
            "isolation_level": "blocked",
            "executed": False,
            "verdict": "REFUSED_D_TIER",
            "review_reasons": list(rep.get("review_reasons") or []),
            "checks": [],
            "unexpected_mutations": [],
            "duration_ms": 0.0,
        }

    if not src.is_dir():
        return {
            "schema": "tier3-sandbox-eval-v1",
            "package": pkg_name,
            "mode": "skipped",
            "isolation_level": "static_only",
            "executed": False,
            "verdict": "SKIPPED",
            "reason": "Standalone markdown skill has no runnable package directory.",
            "checks": [],
            "unexpected_mutations": [],
            "duration_ms": 0.0,
        }

    if mode not in {"auto", "docker", "subprocess"}:
        raise ValueError("mode must be one of: auto, docker, subprocess")
    docker_ok = _docker_available()
    use_docker = (mode == "docker" and docker_ok) or (mode == "auto" and docker_ok)

    if not use_docker:
        # MCP callers cannot elevate into unsandboxed host execution unless explicitly enabled by host operator
        if caller_context == "mcp" and os.environ.get("SKILLGUARD_ALLOW_UNSAFE_HOST_EXEC") != "1":
            allow_host_subprocess = False
        if not allow_host_subprocess:
            return {
                "schema": "tier3-sandbox-eval-v1",
                "package": pkg_name,
                "mode": "static_only",
                "isolation_level": "static_only",
                "executed": False,
                "verdict": "STATIC_ONLY_NO_DOCKER",
                "reason": (
                    "Docker is unavailable (fail-closed: dynamic host execution blocked). "
                    "Start Docker for OS container isolation or pass --allow-host-subprocess in CLI for trusted skills."
                ),
                "checks": [],
                "unexpected_mutations": [],
                "duration_ms": 0.0,
            }
        effective_mode = "unsandboxed_host_subprocess"
        isolation_level = "unsandboxed_host_subprocess"
    else:
        effective_mode = "docker"
        isolation_level = "docker_container"

    t_start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="skillguard_sbx_") as tmp:
        tmp_skill = Path(tmp) / "skill"
        shutil.copytree(src, tmp_skill, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"))

        before = _snapshot_tree(tmp_skill)
        py_files = sorted(
            p.relative_to(tmp_skill).as_posix()
            for p in tmp_skill.rglob("*.py")
            if "__pycache__" not in p.parts
        )[:25]

        checks_plan: list[tuple[str, list[str]]] = []
        if py_files:
            checks_plan.append(("python_syntax_compile", ["-m", "py_compile", *py_files]))
            for rel_py in py_files:
                if rel_py.startswith("scripts/") and _script_has_cli_entrypoint(tmp_skill / rel_py):
                    checks_plan.append((f"cli_help_probe:{rel_py}", [rel_py, "--help"]))

        tests_dir = tmp_skill / "tests"
        if tests_dir.is_dir() and any(
            tests_dir.glob("test_*.py")
        ) or (tests_dir.is_dir() and any(tests_dir.glob("*_test.py"))):
            checks_plan.append(("bundled_unit_tests", ["-m", "unittest", "discover", "-s", "tests"]))

        if not checks_plan:
            return {
                "schema": "tier3-sandbox-eval-v1",
                "package": pkg_name,
                "mode": effective_mode,
                "isolation_level": isolation_level,
                "executed": False,
                "verdict": "SKIPPED",
                "reason": "No Python scripts or bundled tests discovered for automated Tier-3 verification.",
                "checks": [],
                "unexpected_mutations": [],
                "duration_ms": round((time.perf_counter() - t_start) * 1000, 1),
                **(
                    {"hardening_flags": list(_DOCKER_HARDENING_FLAGS)}
                    if isolation_level == "docker_container"
                    else {}
                ),
            }

        checks = _run_probe_subprocess(tmp_skill, checks_plan, max(3, int(timeout_sec)), use_docker=use_docker)
        after = _snapshot_tree(tmp_skill)

        mutations: list[str] = []
        for rel, sha in after.items():
            if rel not in before:
                mutations.append(f"created:{rel}")
            elif before[rel] != sha:
                mutations.append(f"modified:{rel}")
        for rel in before:
            if rel not in after:
                mutations.append(f"deleted:{rel}")

        all_passed = all(c["passed"] for c in checks) and not mutations
        verdict = "PASS" if all_passed else "FAIL"
        return {
            "schema": "tier3-sandbox-eval-v1",
            "package": pkg_name,
            "mode": effective_mode,
            "isolation_level": isolation_level,
            "executed": True,
            "verdict": verdict,
            "checks_passed": sum(1 for c in checks if c["passed"]),
            "checks_failed": sum(1 for c in checks if not c["passed"]),
            "checks": checks,
            "unexpected_mutations": mutations,
            "duration_ms": round((time.perf_counter() - t_start) * 1000, 1),
            **(
                {"warning": "NOT an OS sandbox; host filesystem and raw network are not isolated."}
                if isolation_level == "unsandboxed_host_subprocess"
                else (
                    {"hardening_flags": list(_DOCKER_HARDENING_FLAGS)}
                    if isolation_level == "docker_container"
                    else {}
                )
            ),
        }
