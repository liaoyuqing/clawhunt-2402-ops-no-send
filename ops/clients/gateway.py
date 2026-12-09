"""Allow-listed HTTP client for the internal content gateway.

This is one of only two modules in the ops package allowed to perform HTTP.
It never imports httpx or requests directly: the transport whitelist lives in
app.security.outbound, which raises OutboundBlocked before any network I/O.
"""
from __future__ import annotations

from typing import Any

from app.security import outbound

CLIENT_NAME = "ops-gateway"


class GatewayClient:
    def __init__(self, base_url: str, timeout: float = 5.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout

    def client(self):
        return outbound.guarded_httpx_client(
            client_name=CLIENT_NAME,
            base_url=self._base_url,
            timeout=self._timeout,
        )

    def fetch_context(self, topic: str) -> dict[str, Any]:
        with self.client() as client:
            response = client.get("/v1/context", params={"topic": topic})
            response.raise_for_status()
            payload = response.json()
        return payload if isinstance(payload, dict) else {"items": payload}
