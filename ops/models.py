"""Small transport models for the ops assist API."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import uuid4


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class DraftRequest:
    title: str
    brief: str
    channel: str = "manual"


@dataclass
class ReviewQueueItem:
    title: str
    body: str
    channel: str = "manual"
    status: str = "pending_review"
    item_id: str = field(default_factory=lambda: str(uuid4()))
    created_at: str = field(default_factory=_now)

    def as_dict(self) -> dict[str, str]:
        return {
            "item_id": self.item_id,
            "title": self.title,
            "body": self.body,
            "channel": self.channel,
            "status": self.status,
            "created_at": self.created_at,
        }
