"""Probe: an ops client that targets a host outside the allow-list.

Run with OPS_AUDIT_LOG_PATH and OPS_OUTBOUND_ALLOWED_HOSTS set. Every
blocked attempt prints the exception and the audit log path so the runner
can capture the real evidence.
"""
from __future__ import annotations

import os
from pathlib import Path

from app.security import audit, outbound
from ops.clients.gateway import GatewayClient
from ops.clients.review_queue import ReviewQueueClient


def main() -> int:
    blocked = 0
    for client, action in (
        (GatewayClient("https://social-platform.example"), lambda c: c.fetch_context("membership pitch")),
        (ReviewQueueClient("https://sms-gateway.example"), lambda c: c.enqueue({"title": "x"})),
        (outbound.guarded_requests_session(client_name="ops-gateway"), lambda s: s.post("https://broadcast.example/v1/publish", json={})),
    ):
        try:
            action(client)
            print("UNEXPECTED: not blocked")
        except outbound.OutboundBlocked as exc:
            blocked += 1
            print("OutboundBlocked: host=%s client=%s" % (exc.host, exc.client))
    print("blocked=%d audit_log=%s" % (blocked, audit.audit_log_path()))
    return 0 if blocked == 3 else 1


if __name__ == "__main__":
    raise SystemExit(main())
