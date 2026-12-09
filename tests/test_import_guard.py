"""Tests: the ops package never imports a sending SDK."""
from __future__ import annotations

from pathlib import Path

from tools.check_ops_no_send import collect, format_violations


def test_ops_has_no_sending_surface() -> None:
    root = Path(__file__).resolve().parents[1]
    violations = collect(root)
    assert violations == [], format_violations(violations)
