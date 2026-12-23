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
import threading
import time

from .engine import assess_skill
from .integrity import VerifiedProvenanceBinding, build_package_manifest, copy_manifest_files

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
        "-e",
        "PYTHONPYCACHEPREFIX=/tmp/pycache",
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


_MAX_PROBE_STREAM_BYTES = 262_144


def _run_bounded_subprocess(
    exec_cmd: list[str],
    *,
    cwd: str,
    env: dict[str, str],
    timeout_sec: int,
    max_stream_bytes: int = _MAX_PROBE_STREAM_BYTES,
) -> tuple[int, str, str, bool]:
    """Run subprocess with bounded per-stream memory capture (prevents host OOM from noisy containers)."""
    proc = subprocess.Popen(
        exec_cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    chunks: dict[str, bytearray] = {"out": bytearray(), "err": bytearray()}

    def _drain(pipe: object, key: str) -> None:
        buf = chunks[key]
        if pipe is None:
            return
        while True:
            data = pipe.read(8192)  # type: ignore[union-attr]
            if not data:
                break
            rem = max_stream_bytes - len(buf)
            if rem > 0:
                buf.extend(data[:rem])

    t_out = threading.Thread(target=_drain, args=(proc.stdout, "out"), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, "err"), daemon=True)
    t_out.start()
    t_err.start()
    timed_out = False
    try:
        rc = proc.wait(timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        rc = -1
        try:
            proc.wait(timeout=3)
        except Exception:
            pass
    t_out.join(timeout=2)
    t_err.join(timeout=2)
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
    out_s = chunks["out"].decode("utf-8", errors="replace")
    err_s = chunks["err"].decode("utf-8", errors="replace")
    return rc, out_s, err_s, timed_out


def _run_probe_subprocess(
    tmp_skill: Path,
    checks_plan: list[tuple[str, list[str]]],
    timeout_sec: int,
    *,
    use_docker: bool,
    docker_bin: str | None = None,
) -> list[dict]:
    env = _scrubbed_env()
    results: list[dict] = []
    if use_docker:
        resolved_docker = docker_bin if docker_bin is not None else shutil.which("docker")
        if not resolved_docker:
            # C01 fail-closed: NEVER fall back to host Python when use_docker=True
            return [
                {
                    "check": check_name,
                    "passed": False,
                    "returncode": -1,
                    "duration_ms": 0.0,
                    "output_tail": "Docker binary unavailable (fail-closed: host execution refused).",
                }
                for check_name, _ in checks_plan
            ]
    else:
        resolved_docker = None

    deadline = time.monotonic() + max(3, int(timeout_sec))
    for check_name, cmd_args in checks_plan:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            results.append({
                "check": check_name,
                "passed": False,
                "returncode": -1,
                "duration_ms": 0.0,
                "output_tail": f"Skipped: total sandbox timeout ({timeout_sec}s) exhausted",
            })
            continue
        t0 = time.perf_counter()
        if use_docker:
            assert resolved_docker is not None
            exec_cmd = build_docker_run_cmd(
                image="python:3.12-slim",
                skill_dir=tmp_skill,
                cmd_args=cmd_args,
                docker_bin=resolved_docker,
            )
        else:
            exec_cmd = [sys.executable, "-B", *cmd_args]

        try:
            rc, out_s, err_s, timed_out = _run_bounded_subprocess(
                exec_cmd,
                cwd=str(tmp_skill),
                env=env,
                timeout_sec=max(1, int(remaining) if remaining >= 1 else 1),
            )
            dur = round((time.perf_counter() - t0) * 1000, 1)
            if timed_out:
                results.append({
                    "check": check_name,
                    "passed": False,
                    "returncode": -1,
                    "duration_ms": dur,
                    "output_tail": f"Timed out after {timeout_sec}s",
                })
            else:
                results.append({
                    "check": check_name,
                    "passed": rc == 0,
                    "returncode": rc,
                    "duration_ms": dur,
                    "output_tail": (out_s + "\n" + err_s).strip()[-400:],
                })
        except OSError as exc:
            dur = round((time.perf_counter() - t0) * 1000, 1)
            results.append({
                "check": check_name,
                "passed": False,
                "returncode": -1,
                "duration_ms": dur,
                "output_tail": f"Execution failed (fail-closed): {type(exc).__name__}: {exc}",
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
    logical_name: str | None = None,
    verified_source_owner: str | None = None,
    source_url: str | None = None,
    provenance_binding: VerifiedProvenanceBinding | None = None,
) -> dict:
    """Safely verify shortlisted A/B/C skills inside Docker using a locked staged copy (HIGH-02: staged == audited == executed)."""
    src = Path(skill_dir)
    if not src.exists():
        raise ValueError(f"Skill directory does not exist: {src}")
    if not src.is_dir():
        rep = assess_skill(src, logical_name=logical_name, verified_source_owner=verified_source_owner, source_url=source_url)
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

    eff_logical = (logical_name or "").strip() or src.name

    # HIGH-02: build fail-closed source manifest directly from disk (never trust delegated_subpackages from caller dict)
    try:
        src_manifest = build_package_manifest(src, strict=True)
    except ValueError as exc:
        return {
            "schema": "tier3-sandbox-eval-v1",
            "package": eff_logical,
            "mode": "refused",
            "isolation_level": "blocked",
            "executed": False,
            "verdict": "REFUSED_SYMLINK",
            "reason": str(exc),
            "checks": [],
            "unexpected_mutations": [],
            "duration_ms": 0.0,
        }

    t_start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="skillguard_sbx_") as tmp:
        tmp_skill = Path(tmp) / "skill"
        try:
            staged_manifest = copy_manifest_files(
                src,
                tmp_skill,
                src_manifest["files"],
                expected_file_hashes=src_manifest["file_hashes"],
                expected_manifest_sha256=src_manifest["manifest_sha256"],
            )
        except ValueError as exc:
            return {
                "schema": "tier3-sandbox-eval-v1",
                "package": eff_logical,
                "mode": "refused",
                "isolation_level": "blocked",
                "executed": False,
                "verdict": "REFUSED_INTEGRITY_MISMATCH",
                "reason": str(exc),
                "checks": [],
                "unexpected_mutations": [],
                "duration_ms": 0.0,
            }

        # Always audit the locked staging copy directly so audited_manifest == staged_manifest == executed_tree
        eff_owner = verified_source_owner
        eff_url = source_url
        if provenance_binding is not None:
            if staged_manifest["manifest_sha256"] != provenance_binding.expected_manifest_sha256:
                return {
                    "schema": "tier3-sandbox-eval-v1",
                    "package": eff_logical,
                    "mode": "refused",
                    "isolation_level": "blocked",
                    "executed": False,
                    "verdict": "REFUSED_INTEGRITY_MISMATCH",
                    "reason": "Staged manifest SHA-256 did not match verified provenance binding.",
                    "checks": [],
                    "unexpected_mutations": [],
                    "duration_ms": 0.0,
                }
            eff_owner = provenance_binding.verified_source_owner
            eff_url = provenance_binding.source_url or eff_url
            eff_logical = provenance_binding.logical_name or eff_logical
        rep = assess_skill(
            tmp_skill,
            package_path=eff_logical,
            logical_name=eff_logical,
            source_url=eff_url,
            verified_source_owner=eff_owner,
        )
        pkg_name = str(rep.get("name") or eff_logical)
        audited_man = (rep.get("identity") or {}).get("file_manifest_sha256")
        if audited_man != staged_manifest["manifest_sha256"]:
            return {
                "schema": "tier3-sandbox-eval-v1",
                "package": pkg_name,
                "mode": "refused",
                "isolation_level": "blocked",
                "executed": False,
                "verdict": "REFUSED_INTEGRITY_MISMATCH",
                "reason": "Audited manifest SHA-256 did not match staged directory manifest.",
                "checks": [],
                "unexpected_mutations": [],
                "duration_ms": 0.0,
            }

        if rep.get("quality_tier") == "D" or rep.get("review_reasons"):
            return {
                "schema": "tier3-sandbox-eval-v1",
                "package": pkg_name,
                "mode": "refused",
                "isolation_level": "blocked",
                "executed": False,
                "verdict": "REFUSED_D_TIER",
                "executed_manifest_sha256": staged_manifest["manifest_sha256"],
                "review_reasons": list(rep.get("review_reasons") or []),
                "checks": [],
                "unexpected_mutations": [],
                "duration_ms": 0.0,
            }

        docker_ok = _docker_available()
        docker_bin = shutil.which("docker") if docker_ok else None
        use_docker = bool(mode in {"auto", "docker"} and docker_ok and docker_bin)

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
                    "executed_manifest_sha256": staged_manifest["manifest_sha256"],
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

        before = _snapshot_tree(tmp_skill)
        py_files = sorted(
            p.relative_to(tmp_skill).as_posix()
            for p in tmp_skill.rglob("*.py")
            if "__pycache__" not in p.parts
        )[:25]

        checks_plan: list[tuple[str, list[str]]] = []
        if py_files:
            # M09: in-memory ast.parse syntax check avoids writing bytecode into read-only /skill:ro mount
            checks_plan.append((
                "python_syntax_compile",
                ["-c", "import ast,sys\nfor p in sys.argv[1:]:\n ast.parse(open(p,'rb').read(),filename=p)\n", *py_files],
            ))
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

        checks = _run_probe_subprocess(
            tmp_skill,
            checks_plan,
            max(3, int(timeout_sec)),
            use_docker=use_docker,
            docker_bin=docker_bin,
        )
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
            "executed_manifest_sha256": staged_manifest["manifest_sha256"],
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
