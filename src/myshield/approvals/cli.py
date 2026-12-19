"""Administrator-only approval commands."""

import argparse
import json
import sqlite3
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from myshield.approvals.runtime import ApprovalRuntime, initialize
from myshield.config import load_config


def main(arguments: list[str]) -> None:
    parser = argparse.ArgumentParser(description="Trusted local approval administration")
    commands = parser.add_subparsers(dest="action", required=True)
    init = commands.add_parser("init")
    grant = commands.add_parser("grant")
    revoke = commands.add_parser("revoke")
    for command in (init, grant, revoke):
        command.add_argument("--config", type=Path, required=True)
    grant.add_argument("--session", required=True)
    grant.add_argument("--tool", required=True)
    grant.add_argument("--document", required=True)
    grant.add_argument("--ttl-seconds", type=int, default=300)
    revoke.add_argument("--id", required=True)
    args = parser.parse_args(arguments)
    try:
        path = args.config.resolve()
        config = load_config(path)
        if args.action == "init":
            initialize(config, path.parent)
            print("Approval storage initialized.")
            return
        runtime = ApprovalRuntime(config, path.parent)
        if args.action == "revoke":
            print(
                "Revoked."
                if runtime.store.revoke(args.id, now=datetime.now(UTC))
                else "Not revoked."
            )
            return
        if not 1 <= args.ttl_seconds <= 900:
            raise ValueError("TTL must be between 1 and 900 seconds")
        now = datetime.now(UTC)
        request = runtime.request(args.session, args.tool, args.document, now=now)
        if not sys.stdin.isatty():
            raise ValueError("Approval requires an interactive terminal")
        print(
            json.dumps(
                {
                    "principal": request.principal,
                    "session": request.session,
                    "server": request.tool.server,
                    "tool": request.tool.name,
                    "risk": request.risk.value,
                    "arguments": request.arguments,
                    "fingerprint": request.tool_fingerprint,
                    "policy_revision": request.policy_revision,
                    "ttl_seconds": args.ttl_seconds,
                },
                indent=2,
                ensure_ascii=True,
            )
        )
        if input("Type APPROVE to authorize this exact operation: ") != "APPROVE":
            print("Approval cancelled.")
            return
        now = datetime.now(UTC)
        request = runtime.request(args.session, args.tool, args.document, now=now)
        expires = min(
            now + timedelta(seconds=args.ttl_seconds),
            max(
                g.expires_at
                for g in config.grants
                if g.tool == args.tool and args.document in g.documents
            ),
        )
        identifier = runtime.store.issue(request, now=now, expires_at=expires)
        print(f"Approval ID: {identifier}")
    except (OSError, ValueError, sqlite3.Error, EOFError):
        print(
            "Approval operation failed. Check the trusted configuration and local storage.",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
