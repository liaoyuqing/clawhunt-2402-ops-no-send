"""Tests: route guard blocks banned segments."""
from __future__ import annotations

import pytest

from ops.route_guard import RouteGuardError, banned_segment_in, guard_route_path


def test_send_segment_is_banned() -> None:
    assert banned_segment_in("/api/ops/send") == "send"


def test_clean_segment_passes() -> None:
    assert banned_segment_in("/api/ops/drafts") is None


def test_guard_raises() -> None:
    with pytest.raises(RouteGuardError):
        guard_route_path("/api/ops/publish")
