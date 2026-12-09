"""Runtime statement of the ops no-send policy.

This module is imported by the application and by the tests. It walks the
live ops router, so a route added at runtime is checked by the same rule set
as the static AST scan in tools/check_ops_no_send.py.
"""
from __future__ import annotations

from ops.route_guard import RouteGuardError, banned_segment_in, guard_paths
from ops.router import router as ops_router


def ops_route_paths() -> list[str]:
    """Return every route path the ops router exposes, sorted."""
    return sorted(route.path for route in ops_router.routes)


def assert_app_policy() -> list[str]:
    """Return the checked /api/ops paths or raise RouteGuardError."""
    paths = ops_route_paths()
    if not paths:
        raise RouteGuardError("<empty>", "ops router exposes no routes")
    return guard_paths(paths)


def assert_no_banned_route() -> None:
    for path in ops_route_paths():
        if banned_segment_in(path):
            raise RouteGuardError(path, banned_segment_in(path) or "")
