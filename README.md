# py-webhook-verifier

Drop-in FastAPI dependency verifying HMAC-SHA256 signatures and timestamp replay windows for incoming webhooks.

Built in Python for FastAPI and modern backend engineering—production-ready, async-friendly, and tested offline without external services.

## Problem

Webhook endpoints need proof that a request came from the expected sender and arrived recently. This package verifies both properties before application code reads the payload as trusted input.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Run the demo receiver:

```bash
export WEBHOOK_SECRET='replace-with-a-long-secret'
py-webhook-verifier serve --port 8080
```

3. Verify a body from the CLI:

```bash
printf '%s' '{"id":1}' | py-webhook-verifier verify --timestamp 1700000000 --signature 'sha256=...'
```

## Architecture

Signatures cover `timestamp.body` and are compared in constant time. `signed_body_dependency` reads the raw body once, verifies `x-webhook-timestamp` and `x-webhook-signature`, and returns the bytes to the endpoint. Timestamps outside the tolerance window are rejected to limit replay.

## Usage

```python
from fastapi import Depends, FastAPI
from py_webhook_verifier import signed_body_dependency

app = FastAPI()
verify = signed_body_dependency("shared-secret", tolerance_seconds=300)


@app.post("/webhook")
async def webhook(body: bytes = Depends(verify)):
    return {"bytes": len(body)}
```

CLI commands: `verify [body] --timestamp TS --signature SIG [--secret-env NAME] [--tolerance SECONDS]` and `serve [--secret-env NAME] [--host HOST] [--port PORT] [--tolerance SECONDS]`.

## License

Apache-2.0. See [LICENSE](LICENSE).
