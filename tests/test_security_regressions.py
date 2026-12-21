import pytest

from py_webhook_verifier.core import WebhookVerificationError, compute_signature, verify_webhook


def test_rejects_bool_timestamp_and_non_finite_now():
    sig = compute_signature("sec", b"hi", 1)
    with pytest.raises(WebhookVerificationError):
        verify_webhook("sec", b"hi", True, sig, now=1)
    with pytest.raises(WebhookVerificationError):
        verify_webhook("sec", b"hi", 1, sig, now=float("nan"))
    with pytest.raises(WebhookVerificationError):
        verify_webhook("sec", b"hi", 1, 12345, now=1)
