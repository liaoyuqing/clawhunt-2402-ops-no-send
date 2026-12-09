"""AC1 and AC2: the CI gate must go red on a real, injected violation.

Each test builds a throwaway copy of the repository, injects exactly one
forbidden construct, and runs the CI script as a subprocess - the same way CI
does - so a passing test proves the gate is live rather than vacuous.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from fastapi import APIRouter, FastAPI

from app.main import create_app
from ops.policy import assert_app_policy, ops_route_paths
from ops.route_guard import RouteGuardError, guard_router
from tools.check_ops_no_send import collect, format_violations

REPO_ROOT = Path(__file__).resolve().parents[1]


def _copy_project(tmp_path: Path) -> Path:
    target = tmp_path / "project"
    shutil.copytree(REPO_ROOT / "ops", target / "ops")
    shutil.copytree(REPO_ROOT / "tools", target / "tools")
    return target


def _run_checker(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(root / "tools" / "check_ops_no_send.py"), "--root", str(root)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=str(root),
    )


def test_clean_tree_passes(tmp_path: Path) -> None:
    root = _copy_project(tmp_path)
    result = _run_checker(root)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "RESULT: PASS" in result.stdout


def test_branch_that_imports_smtplib_fails_ci(tmp_path: Path) -> None:
    root = _copy_project(tmp_path)
    (root / "ops" / "mailer.py").write_text(
        "import smtplib\n\n\ndef notify(addr: str) -> None:\n    smtplib.SMTP(addr)\n",
        encoding="utf-8",
    )
    result = _run_checker(root)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "VIOLATION ops/mailer.py:1 banned-import imports smtplib" in result.stdout
    assert "RESULT: FAIL" in result.stdout


def test_branch_that_imports_httpx_outside_clients_fails_ci(tmp_path: Path) -> None:
    root = _copy_project(tmp_path)
    (root / "ops" / "rogue_client.py").write_text(
        "import requests\n\n\ndef ping(url: str) -> int:\n    return requests.get(url).status_code\n",
        encoding="utf-8",
    )
    result = _run_checker(root)
    assert result.returncode == 1
    assert "direct-http-import imports requests" in result.stdout


def test_branch_that_adds_send_route_fails_ci(tmp_path: Path) -> None:
    root = _copy_project(tmp_path)
    (root / "ops" / "extra_routes.py").write_text(
        "from fastapi import APIRouter\n\nrouter = APIRouter(prefix=\"/api/ops\")\n\n\n"
        "@router.post(\"/send\")\n"
        "def send_now() -> dict:\n    return {}\n",
        encoding="utf-8",
    )
    result = _run_checker(root)
    assert result.returncode == 1
    assert "banned-route route /api/ops/send contains segment /send" in result.stdout


def test_live_send_route_is_rejected_by_route_guard() -> None:
    app = FastAPI()
    router = APIRouter(prefix="/api/ops")

    @router.post("/send")
    def send_now() -> dict:
        return {}

    with pytest.raises(RouteGuardError) as excinfo:
        guard_router(router)
    assert excinfo.value.segment == "send"
    assert "/api/ops/send" in str(excinfo.value)


def test_policy_checks_every_real_ops_route() -> None:
    assert ops_route_paths() == ["/api/ops/drafts", "/api/ops/healthz"]
    assert assert_app_policy() == ["/api/ops/drafts", "/api/ops/healthz"]
    assert create_app() is not None
    violations = collect(REPO_ROOT)
    assert violations == [], format_violations(violations)
