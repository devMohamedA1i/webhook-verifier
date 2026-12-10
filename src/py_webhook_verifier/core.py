"""HMAC webhook signature and replay-window verification."""

from __future__ import annotations

import hashlib
import hmac
import time


def compute_signature(secret, body, timestamp):
    message = f"{int(timestamp)}.".encode() + body
    return "sha256=" + hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


class WebhookVerificationError(ValueError):
    pass


def verify_webhook(secret, body, timestamp, signature, tolerance_seconds=300, now=None):
    if not secret:
        raise WebhookVerificationError("webhook secret is not configured")
    if not timestamp:
        raise WebhookVerificationError("missing webhook timestamp")
    if not signature:
        raise WebhookVerificationError("missing webhook signature")
    try:
        ts = int(timestamp)
    except (TypeError, ValueError) as exc:
        raise WebhookVerificationError("invalid webhook timestamp") from exc
    current = time.time() if now is None else float(now)
    if abs(current - ts) > tolerance_seconds:
        raise WebhookVerificationError("webhook timestamp outside tolerance")
    expected = compute_signature(secret, body, ts)
    if not hmac.compare_digest(expected, signature):
        raise WebhookVerificationError("invalid webhook signature")
    return True
