"""Environment-only configuration for the ops assist module."""
from __future__ import annotations

import os
from dataclasses import dataclass

GATEWAY_URL_ENV = "OPS_GATEWAY_URL"
REVIEW_QUEUE_URL_ENV = "OPS_REVIEW_QUEUE_URL"


class OpsConfigError(RuntimeError):
    """Raised when a required ops integration endpoint is not configured."""


@dataclass(frozen=True)
class OpsEndpoints:
    gateway_url: str
    review_queue_url: str


def load_endpoints() -> OpsEndpoints:
    gateway_url = os.environ.get(GATEWAY_URL_ENV, "").strip()
    review_queue_url = os.environ.get(REVIEW_QUEUE_URL_ENV, "").strip()
    missing = [
        name
        for name, value in (
            (GATEWAY_URL_ENV, gateway_url),
            (REVIEW_QUEUE_URL_ENV, review_queue_url),
        )
        if not value
    ]
    if missing:
        raise OpsConfigError(
            "missing required environment variable(s): " + ", ".join(missing)
        )
    return OpsEndpoints(
        gateway_url=gateway_url.rstrip("/"),
        review_queue_url=review_queue_url.rstrip("/"),
    )
