"""HMAC webhook signature and replay-window verification."""

from __future__ import annotations

import hashlib
import hmac
import math
import time


def compute_signature(secret, body, timestamp):
    if not secret:
        raise ValueError("webhook secret is not configured")
    if isinstance(timestamp, bool):
        raise ValueError("invalid webhook timestamp")
    message = f"{int(timestamp)}.".encode() + body
    return "sha256=" + hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


class WebhookVerificationError(ValueError):
    pass


def verify_webhook(secret, body, timestamp, signature, tolerance_seconds=300, now=None):
    if not secret:
        raise WebhookVerificationError("webhook secret is not configured")
    if timestamp is None or timestamp == "" or isinstance(timestamp, bool):
        raise WebhookVerificationError("missing or invalid webhook timestamp")
    if not isinstance(signature, str) or not signature:
        raise WebhookVerificationError("missing webhook signature")
    try:
        ts = int(timestamp)
    except (TypeError, ValueError) as exc:
        raise WebhookVerificationError("invalid webhook timestamp") from exc
    current = time.time() if now is None else float(now)
    tolerance = float(tolerance_seconds)
    if not math.isfinite(current) or not math.isfinite(tolerance) or tolerance < 0:
        raise WebhookVerificationError("invalid verification time window")
    if abs(current - ts) > tolerance:
        raise WebhookVerificationError("webhook timestamp outside tolerance")
    expected = compute_signature(secret, body, ts)
    if not hmac.compare_digest(expected, signature):
        raise WebhookVerificationError("invalid webhook signature")
    return True
