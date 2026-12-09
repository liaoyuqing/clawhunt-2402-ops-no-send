"""Probe: three business clients that target hosts outside the allow-list.

Run from the repository root with no environment variables at all: the
built-in allow-list and the default audit path apply. Adds the repository
root to sys.path so a fresh clone needs no PYTHONPATH.

Each case is a *business* client (ops-gateway / ops-review-queue /
ops-broadcast) so the audit log shows who tried to send, not which library
entry point happened to carry the request.
"""
from __future__ import annotations

import sys
from pathlib import Path

# Fresh clone: tools/ is sys.path[0]; make the repository root importable.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx

from app.security import audit, outbound
from ops.clients.gateway import GatewayClient
from ops.clients.review_queue import ReviewQueueClient


def main() -> int:
    # Same call create_app() makes at startup: patch the library entry points so
    # a bare httpx.Client() is subject to the allow-list too.
    outbound.install_global_guard()
    blocked = 0
    bare = httpx.Client()
    outbound.tag_client(bare, "ops-broadcast")
    cases = (
        (GatewayClient("https://sms-gateway.example"), lambda c: c.fetch_context("membership pitch")),
        (ReviewQueueClient("https://social-platform.example"), lambda c: c.enqueue({"title": "x"})),
        (bare, lambda c: c.post("https://broadcast.example/v1/publish", json={})),
    )
    for client, action in cases:
        try:
            action(client)
            print("UNEXPECTED: request was not blocked")
        except outbound.OutboundBlocked as exc:
            blocked += 1
            print("OutboundBlocked: client=%s host=%s" % (exc.client, exc.host))
    print("blocked=%d audit_log=%s" % (blocked, audit.audit_log_path()))
    return 0 if blocked == 3 else 1


if __name__ == "__main__":
    raise SystemExit(main())
