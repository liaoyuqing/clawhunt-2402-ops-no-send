"""Single source of truth for the ops route policy.

The ops module may draft content and place it in the human review queue. It
must never expose a route that could send, publish, push or broadcast on a
channel, so every ops router passes through this guard.
"""
from __future__ import annotations

from typing import Iterable

BANNED_SEGMENTS = ("send", "publish", "push", "broadcast")


class RouteGuardError(AssertionError):
    """Raised when an ops route path contains a banned action segment."""

    def __init__(self, path: str, segment: str) -> None:
        self.path = path
        self.segment = segment
        super().__init__(
            "ops route policy violated: path " + path
            + " contains banned action segment /" + segment
        )


def banned_segment_in(path: str) -> str | None:
    """Return the banned word when a path segment starts with it.

    A segment only has to *start* with send/publish/push/broadcast, so
    /sends, /send/2 and /sender are all refused. This deliberately kills a
    few innocent names (a future /publisher-report would be refused too):
    for a no-send boundary, over-blocking is the safe direction.
    """
    for segment in path.lower().split("/"):
        if not segment:
            continue
        for word in BANNED_SEGMENTS:
            if segment.startswith(word):
                return word
    return None


def guard_route_path(path: str) -> str:
    segment = banned_segment_in(path)
    if segment:
        raise RouteGuardError(path, segment)
    return path


def guard_paths(paths: Iterable[str]) -> list[str]:
    checked = [guard_route_path(path) for path in paths]
    return checked


def guard_router(router) -> None:
    """Fail closed when any route on the router violates the policy."""
    guard_paths([route.path for route in router.routes])
