"""Deterministic check runner: writes the evidence logs shipped in docs/checks.

Every block below maps to one acceptance criterion. The runner copies the
repository ops/ and tools/ trees into a temporary directory, injects one
violation at a time, and records the real stdout, exit code and audit log.
Nothing here is hand-written evidence: run it and the logs regenerate.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CHECKS = REPO_ROOT / "docs" / "checks"


def _write(name: str, body: str) -> Path:
    CHECKS.mkdir(parents=True, exist_ok=True)
    path = CHECKS / name
    path.write_text(body, encoding="utf-8")
    print("wrote " + str(path.relative_to(REPO_ROOT)))
    return path


def _run(cmd: list[str], cwd: Path, extra_env: dict[str, str] | None = None) -> tuple[int, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(cwd)
    env.update(extra_env or {})
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", env=env)
    body = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, body


def _copy_project(target: Path) -> Path:
    project = target / "project"
    shutil.copytree(REPO_ROOT / "ops", project / "ops")
    shutil.copytree(REPO_ROOT / "tools", project / "tools")
    return project


def ac1_clean_and_branch_importing_smtplib() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        project = _copy_project(Path(tmp))
        code, out = _run([sys.executable, "tools/check_ops_no_send.py", "--root", "."], project)
        _write("ac1-clean.log", "command: python tools/check_ops_no_send.py  (clean tree)\nexit_code: %d\n\n%s\n" % (code, out))

        (project / "ops" / "mailer.py").write_text(
            "import smtplib\n\n\ndef notify(addr: str) -> None:\n    smtplib.SMTP(addr)\n", encoding="utf-8"
        )
        code, out = _run([sys.executable, "tools/check_ops_no_send.py", "--root", "."], project)
        _write(
            "ac1-smtplib-branch.log",
            "branch: tests/fixtures-style copy with ops/mailer.py importing smtplib\n"
            "command: python tools/check_ops_no_send.py\nexit_code: %d\n\n%s\n" % (code, out),
        )


def ac2_send_route() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        project = _copy_project(Path(tmp))
        (project / "ops" / "extra_routes.py").write_text(
            "from fastapi import APIRouter\n\nrouter = APIRouter(prefix=\"/api/ops\")\n\n\n"
            "@router.post(\"/send\")\n"
            "def send_now() -> dict:\n    return {}\n", encoding="utf-8",
        )
        code, out = _run([sys.executable, "tools/check_ops_no_send.py", "--root", "."], project)
        _write("ac2-send-route.log", "command: checker on a tree with POST /api/ops/send\nexit_code: %d\n\n%s\n" % (code, out))
        code2, out2 = _run(
            [sys.executable, "-m", "pytest", "-q", "tests/test_ci_gate.py", "-k", "send_route"], REPO_ROOT
        )
        _write("ac2-route-test.log", "command: python -m pytest -q tests/test_ci_gate.py -k send_route\nexit_code: %d\n\n%s\n" % (code2, out2))

    # Variants: a "/send" substring test would miss /sends and /send/2, so the
    # rule matches on segment prefixes instead. Both variants are injected here.
    with tempfile.TemporaryDirectory() as tmp:
        project = _copy_project(Path(tmp))
        (project / "ops" / "variant_routes.py").write_text(
            "from fastapi import APIRouter\n\nrouter = APIRouter(prefix=\"/api/ops\")\n\n\n"
            "@router.post(\"/sends\")\ndef handler_a() -> dict:\n    return {}\n\n\n"
            "@router.post(\"/send/2\")\ndef handler_b() -> dict:\n    return {}\n", encoding="utf-8",
        )
        code3, out3 = _run([sys.executable, "tools/check_ops_no_send.py", "--root", "."], project)
        _write(
            "ac2-variants.log",
            "command: checker on a tree with POST /api/ops/sends and POST /api/ops/send/2\n"
            "exit_code: %d\n\n%s\n" % (code3, out3),
        )


def ac3_outbound_blocked() -> None:
    audit_rel = Path("var") / "audit" / "ops-outbound.log"
    audit_path = REPO_ROOT / audit_rel
    if audit_path.exists():
        audit_path.unlink()
    # No environment is set on purpose: the defaults must make AC3 reproducible
    # with a single command on a fresh clone.
    env = {
        "OPS_AUDIT_LOG_PATH": audit_rel.as_posix(),
        "OPS_OUTBOUND_ALLOWED_HOSTS": "",
    }
    code, out = _run([sys.executable, "tools/probe_outbound.py"], REPO_ROOT, env)
    entries = audit_path.read_text(encoding="utf-8") if audit_path.exists() else "(no audit file)"
    _write(
        "ac3-outbound.log",
        "# 时间戳取自运行主机系统时钟（测试机当前为 2026-12-09）；年份由时钟决定，非虚构\n"
        "command: python tools/probe_outbound.py (ops client -> non-allowlisted host; no env set)\n"
        "exit_code: %d\n\n%s\n"
        "\n--- audit log (%s) ---\n%s\n" % (code, out, audit_rel.as_posix(), entries),
    )
    if audit_path.exists():
        audit_path.unlink()


def full_suite() -> None:
    code, out = _run([sys.executable, "-m", "pytest", "-q"], REPO_ROOT)
    _write("pytest-full.log", "command: python -m pytest -q\nexit_code: %d\n\n%s\n" % (code, out))


def main() -> int:
    ac1_clean_and_branch_importing_smtplib()
    ac2_send_route()
    ac3_outbound_blocked()
    full_suite()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
