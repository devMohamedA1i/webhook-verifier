"""CLI for py-webhook-verifier."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import uvicorn

from . import __version__
from .app import create_app
from .core import verify_webhook


def build_parser():
    p = argparse.ArgumentParser(
        prog="py-webhook-verifier",
        description="Verify signed webhooks and run a FastAPI receiver.",
    )
    sub = p.add_subparsers(dest="command", required=True)
    v = sub.add_parser("verify", help="verify a body file against headers")
    v.add_argument("body", nargs="?", default="-", help="body file, or - for stdin")
    v.add_argument("--secret-env", default="WEBHOOK_SECRET")
    v.add_argument("--timestamp", required=True)
    v.add_argument("--signature", required=True)
    v.add_argument("--tolerance", type=int, default=300)
    s = sub.add_parser("serve", help="run the demo receiver")
    s.add_argument("--secret-env", default="WEBHOOK_SECRET")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--tolerance", type=int, default=300)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        secret = os.environ.get(args.secret_env, "")
        if not secret:
            raise ValueError(f"{args.secret_env} is not set")
        if args.command == "verify":
            body = sys.stdin.buffer.read() if args.body == "-" else Path(args.body).read_bytes()
            verify_webhook(secret, body, args.timestamp, args.signature, args.tolerance)
            print("signature valid")
            return 0
        uvicorn.run(create_app(secret, args.tolerance), host=args.host, port=args.port)
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
