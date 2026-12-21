"""Read-only, bounded views of trusted local MyShield state."""

import json
import sqlite3
from contextlib import closing
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

from myshield.config import GatewayConfig
from myshield.coverage.inventory import read_inventory
from myshield.flow.report import read_recent_events
from myshield.local_files import local_path

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _timestamp(value: object) -> str | None:
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    try:
        return (_EPOCH + timedelta(microseconds=value)).isoformat()
    except OverflowError:
        return None


def _connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Database unavailable")
    connection = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=0.2)
    connection.execute("PRAGMA query_only = ON")
    connection.set_progress_handler(lambda: 1, 100_000)
    return connection


def _tasks(path: Path) -> list[dict[str, object]]:
    with closing(_connect(path)) as connection:
        rows = cast(
            list[tuple[object, ...]],
            connection.execute(
                "SELECT t.id, t.revision, t.expires_at, t.revoked_at, "
                "CASE WHEN length(r.scopes) <= 65536 THEN r.scopes END "
                "FROM tasks t JOIN task_revisions r ON r.task_id=t.id AND r.revision=t.revision "
                "ORDER BY t.created_at DESC LIMIT 100"
            ).fetchall(),
        )
    items: list[dict[str, object]] = []
    for identifier, revision, expires, revoked, scopes in rows:
        names: set[str] = set()
        if isinstance(scopes, str):
            decoded: object = json.loads(scopes)
            if isinstance(decoded, list):
                for scope in cast(list[object], decoded)[:100]:
                    if isinstance(scope, list):
                        parts = cast(list[object], scope)
                        if len(parts) == 5 and isinstance(parts[1], str):
                            names.add(parts[1][:64])
        expires_at = _timestamp(expires)
        state = (
            "revoked"
            if revoked is not None
            else (
                "expired"
                if expires_at is None or expires_at <= datetime.now(UTC).isoformat()
                else "active"
            )
        )
        items.append(
            {
                "id": str(identifier)[:64],
                "revision": revision,
                "expires_at": expires_at,
                "state": state,
                "tools": sorted(names),
            }
        )
    return items


def _approvals(path: Path) -> list[dict[str, object]]:
    with closing(_connect(path)) as connection:
        rows = cast(
            list[tuple[object, ...]],
            connection.execute(
                "SELECT id, created_at, expires_at, consumed_at, revoked_at "
                "FROM approvals ORDER BY created_at DESC LIMIT 100"
            ).fetchall(),
        )
    items: list[dict[str, object]] = []
    now = datetime.now(UTC).isoformat()
    for identifier, created, expires, consumed, revoked in rows:
        expiry = _timestamp(expires)
        state = (
            "revoked"
            if revoked is not None
            else "used"
            if consumed is not None
            else "expired"
            if expiry is None or expiry <= now
            else "available"
        )
        items.append(
            {
                "id": str(identifier)[:64],
                "created_at": _timestamp(created),
                "expires_at": expiry,
                "state": state,
            }
        )
    return items


def snapshot(
    config: GatewayConfig,
    base: Path,
    client_config: Path | None,
    executable: Path | None,
    config_path: Path,
) -> dict[str, object]:
    audit: dict[str, object] = {"available": False, "events": []}
    try:
        events, limited = read_recent_events(local_path(base, config.audit_path))
        audit = {
            "available": True,
            "window_limited": limited or len(events) > 100,
            "events": [asdict(event) for event in events[-100:]],
        }
    except (OSError, ValueError, UnicodeError):
        pass

    tasks: dict[str, object] = {
        "configured": config.tasks is not None,
        "available": False,
        "items": [],
    }
    if config.tasks:
        try:
            tasks = {
                "configured": True,
                "available": True,
                "items": _tasks(local_path(base, config.tasks.database)),
            }
        except (OSError, ValueError, sqlite3.Error):
            pass

    approvals: dict[str, object] = {
        "configured": config.approvals is not None,
        "available": False,
        "items": [],
    }
    if config.approvals:
        try:
            approvals = {
                "configured": True,
                "available": True,
                "items": _approvals(local_path(base, config.approvals.database)),
            }
        except (OSError, ValueError, sqlite3.Error):
            pass

    coverage: dict[str, object] = {
        "configured": client_config is not None,
        "available": False,
        "routes": [],
    }
    if client_config and executable:
        try:
            routes = read_inventory(client_config, executable, config_path)
            coverage = {
                "configured": True,
                "available": True,
                "routes": [asdict(route) for route in routes],
            }
        except (OSError, ValueError, UnicodeError):
            pass
    return {
        "gateway": {
            "server": config.server.id,
            "state": "configured",
            "limits": {
                "in_flight": config.max_in_flight,
                "per_minute": config.max_calls_per_minute,
                "per_session": config.max_calls_per_session,
            },
            "exposure_enabled": config.session_exposure is not None,
        },
        "permissions": [
            {
                "tool": grant.tool,
                "risk": grant.risk.value,
                "scope_count": len(grant.documents),
                "expires_at": grant.expires_at.isoformat(),
            }
            for grant in config.grants
        ],
        "audit": audit,
        "tasks": tasks,
        "approvals": approvals,
        "coverage": coverage,
    }
