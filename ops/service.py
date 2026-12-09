"""Drafting service: text is produced and queued, never sent.

Every code path in this module ends at the review queue. There is no branch
that talks to a mail, SMS, messaging or social platform, and no branch that
performs an outbound request to any host other than the configured gateway
and review queue (enforced by app.security.outbound).
"""
from __future__ import annotations

from app.settings import OpsEndpoints
from ops.clients.review_queue import ReviewQueueClient
from ops.models import DraftRequest, ReviewQueueItem


def draft_body(request: DraftRequest) -> str:
    """Compose a plain draft from the brief. No channel-specific formatting."""
    return (
        "Draft for review: " + request.title + "\n\n"
        + request.brief.strip() + "\n\n"
        + "This text is a draft. A human editor decides publication."
    )


def build_item(request: DraftRequest) -> ReviewQueueItem:
    return ReviewQueueItem(
        title=request.title.strip(),
        body=draft_body(request),
        channel="manual",
    )


def submit_to_review(
    request: DraftRequest,
    endpoints: OpsEndpoints,
    queue_client: ReviewQueueClient | None = None,
) -> dict:
    item = build_item(request)
    client = queue_client or ReviewQueueClient(endpoints.review_queue_url)
    return client.enqueue(item.as_dict())
