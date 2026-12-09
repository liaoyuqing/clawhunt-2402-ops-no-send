"""Allow-listed HTTP client for the internal human review queue.

Generated content stops here: the queue is consumed by a human editor who
decides whether and where to publish. This module never publishes.
"""
from __future__ import annotations

import json
from typing import Any

from app.security import outbound

CLIENT_NAME = "ops-review-queue"


class ReviewQueueClient:
    def __init__(self, base_url: str, timeout: float = 5.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout

    def client(self):
        return outbound.guarded_httpx_client(
            client_name=CLIENT_NAME,
            base_url=self._base_url,
            timeout=self._timeout,
        )

    def enqueue(self, item: dict[str, Any]) -> dict[str, Any]:
        with self.client() as client:
            response = client.post("/v1/items", json=item)
            response.raise_for_status()
            payload = response.json()
        return payload if isinstance(payload, dict) else {"raw": payload}

    def pending(self) -> list[dict[str, Any]]:
        with self.client() as client:
            response = client.get("/v1/items", params={"status": "pending_review"})
            response.raise_for_status()
            payload = response.json()
        items = payload.get("items") if isinstance(payload, dict) else payload
        return [dict(entry) for entry in (items or [])]
