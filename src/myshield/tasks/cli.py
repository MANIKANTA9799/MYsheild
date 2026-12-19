"""Interactive local task administration. Never exposed as an MCP tool."""

import argparse
import json
import sqlite3
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from myshield.config import load_config
from myshield.local_files import require_session_id
from myshield.tasks.runtime import TaskRuntime, initialize


def _confirm(details: dict[str, object]) -> bool:
    if not sys.stdin.isatty():
        raise ValueError("Task review requires an interactive terminal")
    print(json.dumps(details, indent=2, ensure_ascii=True))
    return input("Type APPROVE to authorize this task change: ") == "APPROVE"


def main(arguments: list[str]) -> None:
    parser = argparse.ArgumentParser(description="Trusted local task administration")
    commands = parser.add_subparsers(dest="action", required=True)
    init = commands.add_parser("init")
    create = commands.add_parser("create")
    expand = commands.add_parser("expand")
    show = commands.add_parser("show")
    revoke = commands.add_parser("revoke")
    for command in (init, create, expand, show, revoke):
        command.add_argument("--config", type=Path, required=True)
    create.add_argument("--session", required=True)
    create.add_argument("--purpose", required=True)
    create.add_argument("--ttl-seconds", type=int, default=3600)
    create.add_argument("--allow", action="append", default=[])
    expand.add_argument("--id", required=True)
    expand.add_argument("--revision", type=int, required=True)
    expand.add_argument("--allow", action="append", required=True)
    show.add_argument("--id", required=True)
    revoke.add_argument("--id", required=True)
    args = parser.parse_args(arguments)
    try:
        path = args.config.resolve()
        config = load_config(path)
        if args.action == "init":
            initialize(config, path.parent)
            print("Task storage initialized.")
            return
        runtime = TaskRuntime(config, path.parent)
        now = datetime.now(UTC)
        if args.action == "create":
            require_session_id(args.session)
            if not 1 <= args.ttl_seconds <= 86400:
                raise ValueError("Invalid task lifetime")
            scopes = runtime.parse_scopes(args.allow, now=now)
            if not _confirm(
                {
                    "action": "create",
                    "principal": config.principal,
                    "session": args.session,
                    "purpose": args.purpose,
                    "scopes": args.allow,
                    "ttl_seconds": args.ttl_seconds,
                    "policy_revision": runtime.policy_revision,
                }
            ):
                print("Task creation cancelled.")
                return
            now = datetime.now(UTC)
            scopes = runtime.parse_scopes(args.allow, now=now)
            task = runtime.store.create(
                principal=config.principal,
                session=args.session,
                purpose=args.purpose,
                policy_revision=runtime.policy_revision,
                scopes=scopes,
                ceiling=runtime.ceiling(now=now),
                expires_at=now + timedelta(seconds=args.ttl_seconds),
            )
            print(f"Task ID: {task.id} revision {task.revision}")
            return
        task = runtime.store.get(args.id)
        if task.principal != config.principal:
            raise ValueError("Task does not match this configuration")
        if args.action == "show":
            print(
                json.dumps(
                    {
                        "id": task.id,
                        "purpose": task.purpose,
                        "session": task.session,
                        "revision": task.revision,
                        "expires_at": task.expires_at.isoformat(),
                        "revoked_at": task.revoked_at.isoformat() if task.revoked_at else None,
                        "scope_count": len(task.scopes),
                        "scopes": [
                            {
                                "server": scope.tool.server,
                                "tool": scope.tool.name,
                                "risk": scope.risk.value,
                                "fingerprint": scope.fingerprint,
                                "resource_digest": scope.resource_digest,
                            }
                            for scope in sorted(
                                task.scopes,
                                key=lambda s: (s.tool.server, s.tool.name, s.resource_digest),
                            )
                        ],
                    },
                    indent=2,
                    ensure_ascii=True,
                )
            )
            return
        if args.action == "revoke":
            print("Revoked." if runtime.store.revoke(task.id) else "Not revoked.")
            return
        scopes = runtime.parse_scopes(args.allow, now=now)
        if scopes & task.scopes or task.revision != args.revision:
            raise ValueError("Task revision or expansion is stale")
        if not _confirm(
            {
                "action": "expand",
                "id": task.id,
                "session": task.session,
                "purpose": task.purpose,
                "expected_revision": args.revision,
                "additions": args.allow,
                "policy_revision": runtime.policy_revision,
            }
        ):
            print("Expansion cancelled.")
            return
        now = datetime.now(UTC)
        scopes = runtime.parse_scopes(args.allow, now=now)
        updated = runtime.store.expand(
            task.id,
            principal=config.principal,
            session=task.session,
            policy_revision=runtime.policy_revision,
            expected_revision=args.revision,
            additions=scopes,
            ceiling=runtime.ceiling(now=now),
        )
        print(f"Task ID: {updated.id} revision {updated.revision}")
    except (OSError, ValueError, KeyError, sqlite3.Error, EOFError):
        print(
            "Task operation failed. Check configuration, revision and local storage.",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
