"""Ops HTTP surface: draft creation and review queue inspection only."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.settings import OpsConfigError, load_endpoints
from ops import route_guard
from ops.models import DraftRequest
from ops.service import submit_to_review

router = APIRouter(prefix="/api/ops", tags=["ops"])


class DraftIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    brief: str = Field(min_length=1, max_length=8000)


@router.get("/healthz")
def ops_healthz() -> dict[str, str]:
    return {"module": "ops", "outbound": "gateway-and-review-queue-only"}


@router.post("/drafts")
def create_draft(payload: DraftIn) -> dict:
    request = DraftRequest(title=payload.title, brief=payload.brief)
    try:
        endpoints = load_endpoints()
    except OpsConfigError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    try:
        queued = submit_to_review(request, endpoints)
    except Exception as exc:  # surfaced as a failed enqueue, never retried elsewhere
        raise HTTPException(
            status_code=502,
            detail="review queue unavailable: " + exc.__class__.__name__,
        ) from exc
    return {"queued": queued, "published": False}


route_guard.guard_router(router)
