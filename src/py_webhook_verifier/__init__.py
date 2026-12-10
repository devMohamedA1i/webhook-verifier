"""FastAPI dependency for HMAC-signed webhooks with replay protection."""

from .app import create_app, signed_body_dependency
from .core import WebhookVerificationError, compute_signature, verify_webhook

__version__ = "0.1.0"
__all__ = [
    "WebhookVerificationError",
    "compute_signature",
    "create_app",
    "signed_body_dependency",
    "verify_webhook",
]
