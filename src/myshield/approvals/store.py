"""Transactional, local single-use approval storage for trusted callers."""

import hmac
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from uuid import uuid4

from myshield.approvals.binding import ApprovalRequest, RequestBinder
from myshield.policy.contracts import validate_aware_timestamp

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_SCHEMA_VERSION = 1
_MAX_LIFETIME = timedelta(minutes=15)


class Consumption(StrEnum):
    CONSUMED = "consumed"
    NOT_FOUND = "not_found"
    MISMATCH = "mismatch"
    EXPIRED = "expired"
    REVOKED = "revoked"
    ALREADY_USED = "already_used"


def _micros(value: datetime) -> int:
    validate_aware_timestamp(value)
    delta = value.astimezone(UTC) - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


class ApprovalStore:
    """Each operation uses its own connection; failures propagate to the caller."""

    def __init__(self, path: Path, binder: RequestBinder) -> None:
        self.path = path
        self.binder = binder
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=5.0, isolation_level=None)

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                if version == 0:
                    connection.execute(
                        """CREATE TABLE approvals (
                            id TEXT PRIMARY KEY,
                            binding_digest TEXT NOT NULL,
                            created_at INTEGER NOT NULL,
                            expires_at INTEGER NOT NULL,
                            consumed_at INTEGER,
                            revoked_at INTEGER,
                            CHECK (expires_at > created_at)
                        )"""
                    )
                    connection.execute("PRAGMA user_version = 1")
                elif version != _SCHEMA_VERSION:
                    raise ValueError("Unsupported approval database version")
                connection.commit()
            except BaseException:
                connection.rollback()
                raise

    def issue(self, request: ApprovalRequest, *, now: datetime, expires_at: datetime) -> str:
        """Call only after a trusted human approval of the exact request."""
        created = _micros(now)
        expires = _micros(expires_at)
        if not 0 < expires - created <= int(_MAX_LIFETIME / timedelta(microseconds=1)):
            raise ValueError("Approval lifetime must be positive and at most 15 minutes")
        digest = self.binder.digest(request)
        identifier = str(uuid4())
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO approvals (id, binding_digest, created_at, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (identifier, digest, created, expires),
            )
        return identifier

    def consume(self, identifier: str, request: ApprovalRequest, *, now: datetime) -> Consumption:
        """Atomically consume once. The caller must recheck policy before dispatch."""
        timestamp = _micros(now)
        digest = self.binder.digest(request)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT binding_digest, created_at, expires_at, consumed_at, revoked_at "
                    "FROM approvals WHERE id = ?",
                    (identifier,),
                ).fetchone()
                if row is None:
                    result = Consumption.NOT_FOUND
                elif not hmac.compare_digest(row[0], digest):
                    result = Consumption.MISMATCH
                elif row[4] is not None:
                    result = Consumption.REVOKED
                elif row[3] is not None:
                    result = Consumption.ALREADY_USED
                elif timestamp < row[1] or timestamp >= row[2]:
                    result = Consumption.EXPIRED
                else:
                    connection.execute(
                        "UPDATE approvals SET consumed_at = ? WHERE id = ?",
                        (timestamp, identifier),
                    )
                    result = Consumption.CONSUMED
                connection.commit()
                return result
            except BaseException:
                connection.rollback()
                raise

    def consume_matching(
        self, request: ApprovalRequest, *, now: datetime | None = None
    ) -> str | None:
        """Consume one matching approval without accepting an agent-supplied identifier."""
        digest = self.binder.digest(request)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                timestamp = _micros(now if now is not None else datetime.now(UTC))
                row = connection.execute(
                    "SELECT id FROM approvals WHERE binding_digest = ? "
                    "AND consumed_at IS NULL AND revoked_at IS NULL "
                    "AND created_at <= ? AND expires_at > ? ORDER BY created_at, id LIMIT 1",
                    (digest, timestamp, timestamp),
                ).fetchone()
                if row is None:
                    connection.commit()
                    return None
                identifier = str(row[0])
                connection.execute(
                    "UPDATE approvals SET consumed_at = ? WHERE id = ?", (timestamp, identifier)
                )
                connection.commit()
                return identifier
            except BaseException:
                connection.rollback()
                raise

    def revoke(self, identifier: str, *, now: datetime) -> bool:
        """Revoke an unused approval through a trusted administrative caller."""
        timestamp = _micros(now)
        with closing(self._connect()) as connection:
            cursor = connection.execute(
                "UPDATE approvals SET revoked_at = ? "
                "WHERE id = ? AND consumed_at IS NULL AND revoked_at IS NULL",
                (timestamp, identifier),
            )
            return cursor.rowcount == 1
