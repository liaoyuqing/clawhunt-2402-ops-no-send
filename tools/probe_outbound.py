"""Probe: an ops client that targets a host outside the allow-list.

Run from the repository root with no environment other than the allow-list
and audit path. Adds the repository root to sys.path so it runs in a fresh
clone without PYTHONPATH. Every blocked attempt prints the exception, and
the runner captures the audit log written by the transport.
"""
from __future__ import annotations

import sys
from pathlib import Path

# Fresh clone: tools/ is sys.path[0]; make the repository root importable.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.security import audit, outbound
from ops.clients.gateway import GatewayClient
from ops.clients.review_queue import ReviewQueueClient


def main() -> int:
    blocked = 0
    cases = (
        (GatewayClient("https://social-platform.example"), lambda c: c.fetch_context("membership pitch")),
        (ReviewQueueClient("https://sms-gateway.example"), lambda c: c.enqueue({"title": "x"})),
        (outbound.guarded_requests_session(client_name="ops-gateway"), lambda s: s.post("https://broadcast.example/v1/publish", json={})),
    )
    for client, action in cases:
        try:
            action(client)
            print("UNEXPECTED: request was not blocked")
        except outbound.OutboundBlocked as exc:
            blocked += 1
            print("OutboundBlocked: host=%s client=%s" % (exc.host, exc.client))
    print("blocked=%d audit_log=%s" % (blocked, audit.audit_log_path()))
    return 0 if blocked == 3 else 1


if __name__ == "__main__":
    raise SystemExit(main())
