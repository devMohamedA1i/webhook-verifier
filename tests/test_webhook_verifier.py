import time

import pytest
from fastapi.testclient import TestClient

from py_webhook_verifier import (
    WebhookVerificationError,
    compute_signature,
    create_app,
    verify_webhook,
)
from py_webhook_verifier.cli import build_parser


def signed(secret="s3cr3t", body=b'{"id":1}', ts=None):
    ts = int(time.time()) if ts is None else ts
    return ts, compute_signature(secret, body, ts)


def test_valid_signature():
    ts, sig = signed()
    assert verify_webhook("s3cr3t", b'{"id":1}', str(ts), sig)


def test_tamper_and_wrong_secret():
    ts, sig = signed()
    with pytest.raises(WebhookVerificationError):
        verify_webhook("s3cr3t", b'{"id":2}', str(ts), sig)
    with pytest.raises(WebhookVerificationError):
        verify_webhook("wrong", b'{"id":1}', str(ts), sig)


def test_stale_and_missing():
    ts, sig = signed(ts=int(time.time()) - 1000)
    with pytest.raises(WebhookVerificationError):
        verify_webhook("s3cr3t", b'{"id":1}', str(ts), sig, tolerance_seconds=300)
    with pytest.raises(WebhookVerificationError):
        verify_webhook("s3cr3t", b'{"id":1}', "", sig)


def test_fastapi_receiver_rejects_bad_signature():
    app = create_app("s3cr3t")
    ts, sig = signed()
    with TestClient(app) as client:
        ok = client.post(
            "/webhook",
            content=b'{"id":1}',
            headers={
                "x-webhook-timestamp": str(ts),
                "x-webhook-signature": sig,
                "content-type": "application/json",
            },
        )
        bad = client.post(
            "/webhook",
            content=b'{"id":1}',
            headers={
                "x-webhook-timestamp": str(ts),
                "x-webhook-signature": "sha256=bad",
                "content-type": "application/json",
            },
        )
        missing = client.post("/webhook", content=b'{"id":1}')
        assert ok.status_code == 200 and ok.json()["received"] is True
        assert bad.status_code == 401
        assert missing.status_code == 401


def test_cli_parser():
    args = build_parser().parse_args(["verify", "--timestamp", "123", "--signature", "sha256=x"])
    assert args.command == "verify"
    assert args.tolerance == 300
