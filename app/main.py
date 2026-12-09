"""FastAPI application for the member space ops assist module."""
from __future__ import annotations

from fastapi import FastAPI

from app.security.outbound import install_global_guard
from ops.policy import assert_app_policy
from ops.router import router as ops_router


def create_app() -> FastAPI:
    application = FastAPI(
        title="Member Space Ops Assist",
        version="1.1.0",
        description=(
            "Ops drafting service. Generated content stops in the review queue "
            "and can only be published manually by a human."
        ),
    )
    # Two layers, both fail closed:
    # 1. route policy - a forbidden /api/ops segment aborts startup;
    # 2. transport policy - every httpx/requests send in this process passes
    #    the host allow-list, even a client built without the guarded factory.
    assert_app_policy()
    install_global_guard()
    application.include_router(ops_router)

    @application.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return application


app = create_app()
