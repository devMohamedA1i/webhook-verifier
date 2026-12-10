"""FastAPI dependency and demo receiver for signed webhooks."""

from __future__ import annotations

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse

from .core import WebhookVerificationError, verify_webhook


def signed_body_dependency(
    secret,
    tolerance_seconds=300,
    timestamp_header="x-webhook-timestamp",
    signature_header="x-webhook-signature",
):
    async def dependency(request: Request):
        body = await request.body()
        try:
            verify_webhook(
                secret,
                body,
                request.headers.get(timestamp_header),
                request.headers.get(signature_header),
                tolerance_seconds=tolerance_seconds,
            )
        except WebhookVerificationError as exc:
            from fastapi import HTTPException

            raise HTTPException(status_code=401, detail=str(exc)) from exc
        return body

    return dependency


def create_app(secret, tolerance_seconds=300):
    app = FastAPI(title="py-webhook-verifier demo", version="0.1.0")
    dependency = signed_body_dependency(secret, tolerance_seconds)

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.post("/webhook")
    async def webhook(body: bytes = Depends(dependency)):
        return {"received": True, "bytes": len(body)}

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        return JSONResponse(status_code=500, content={"detail": "internal error"})

    return app
