"""FastAPI application for the member space ops assist module."""
from __future__ import annotations

from fastapi import FastAPI

from ops.policy import assert_app_policy
from ops.router import router as ops_router


def create_app() -> FastAPI:
    application = FastAPI(
        title="Member Space Ops Assist",
        version="1.0.0",
        description=(
            "Ops drafting service. Generated content stops in the review queue "
            "and can only be published manually by a human."
        ),
    )
    # Fail closed at import time: a forbidden route segment aborts startup.
    assert_app_policy()
    application.include_router(ops_router)

    @application.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return application


app = create_app()
