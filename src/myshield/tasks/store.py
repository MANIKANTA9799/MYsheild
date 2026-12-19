"""Transactional task revisions. Only trusted administration may mutate contracts."""

import json
import os
import sqlite3
import stat
from collections.abc import Callable
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast
from uuid import uuid4

from myshield.policy.contracts import Risk, ToolId, validate_aware_timestamp
from myshield.tasks.contracts import BoundScope, TaskContract, permits, require_label

_APP_ID = 0x4D535443
_VERSION = 1
_MAX_SCOPES = 100
_MAX_LIFETIME = timedelta(hours=24)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class ContractConflict(ValueError):
    """The expected revision is no longer current."""


class ContractInactive(ValueError):
    """The contract is expired or revoked."""


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _micros(value: datetime) -> int:
    validate_aware_timestamp(value)
    delta = value.astimezone(UTC) - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def _date(value: int) -> datetime:
    return _EPOCH + timedelta(microseconds=value)


def _encode(scopes: frozenset[BoundScope]) -> str:
    entries = [
        [
            scope.tool.server,
            scope.tool.name,
            scope.fingerprint,
            scope.risk.value,
            scope.resource_digest,
        ]
        for scope in scopes
    ]
    return json.dumps(sorted(entries), separators=(",", ":"), ensure_ascii=True)


def _decode(value: str) -> frozenset[BoundScope]:
    raw: object = json.loads(value)
    if not isinstance(raw, list):
        raise ValueError("Invalid stored scopes")
    entries = cast(list[object], raw)
    if len(entries) > _MAX_SCOPES:
        raise ValueError("Invalid stored scopes")
    scopes: set[BoundScope] = set()
    for entry in entries:
        if not isinstance(entry, list):
            raise ValueError("Invalid stored scope")
        fields = cast(list[object], entry)
        if len(fields) != 5 or not all(isinstance(item, str) for item in fields):
            raise ValueError("Invalid stored scope")
        server, name, fingerprint, risk, digest = cast(list[str], fields)
        scopes.add(BoundScope(ToolId(server, name), fingerprint, Risk(risk), digest))
    if len(scopes) != len(entries):
        raise ValueError("Duplicate stored scope")
    return frozenset(scopes)


class ContractStore:
    def __init__(self, path: Path, *, clock: Callable[[], datetime] = _utc_now) -> None:
        self.path = path.absolute()
        if self.path.is_symlink():
            raise ValueError("Contract database cannot be a symlink")
        try:
            descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            if not self.path.is_file():
                raise ValueError("Contract database must be a regular file") from None
        else:
            os.close(descriptor)
        if os.name != "nt" and stat.S_IMODE(self.path.stat().st_mode) & 0o077:
            raise ValueError("Contract database must be accessible only to its owner")
        self.clock = clock
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.path.as_uri() + "?mode=rw", uri=True, timeout=5.0, isolation_level=None
        )
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                app_id = connection.execute("PRAGMA application_id").fetchone()[0]
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                if app_id == 0 and version == 0:
                    tables = connection.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                    if tables:
                        raise ValueError("Contract database must be a dedicated database")
                    connection.execute(
                        """CREATE TABLE tasks (
                            id TEXT PRIMARY KEY, principal TEXT NOT NULL, session TEXT NOT NULL,
                            policy_revision TEXT NOT NULL, revision INTEGER NOT NULL,
                            created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                            revoked_at INTEGER, purpose TEXT NOT NULL,
                            CHECK (expires_at > created_at)
                        )"""
                    )
                    connection.execute(
                        """CREATE TABLE task_revisions (
                            task_id TEXT NOT NULL REFERENCES tasks(id),
                            revision INTEGER NOT NULL, created_at INTEGER NOT NULL,
                            scopes TEXT NOT NULL, PRIMARY KEY (task_id, revision)
                        )"""
                    )
                    connection.execute(f"PRAGMA application_id = {_APP_ID}")
                    connection.execute(f"PRAGMA user_version = {_VERSION}")
                elif app_id != _APP_ID or version != _VERSION:
                    raise ValueError("Unsupported contract database")
                connection.commit()
            except BaseException:
                connection.rollback()
                raise

    @staticmethod
    def _validate_scopes(scopes: frozenset[BoundScope], ceiling: frozenset[BoundScope]) -> None:
        if len(scopes) > _MAX_SCOPES or not scopes <= ceiling:
            raise ValueError("Task scope exceeds the policy ceiling or size limit")

    def create(
        self,
        *,
        principal: str,
        session: str,
        policy_revision: str,
        purpose: str,
        scopes: frozenset[BoundScope],
        ceiling: frozenset[BoundScope],
        expires_at: datetime,
    ) -> TaskContract:
        """Create only after a trusted caller approves the initial scope."""
        for label in (principal, session, policy_revision, purpose):
            require_label(label)
        self._validate_scopes(scopes, ceiling)
        expiry = _micros(expires_at)
        identifier = str(uuid4())
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing = connection.execute(
                    "SELECT 1 FROM tasks WHERE principal = ? AND session = ? LIMIT 1",
                    (principal, session),
                ).fetchone()
                if existing is not None:
                    raise ContractConflict("A task already exists for this session")
                created = _micros(self.clock())
                if not 0 < expiry - created <= int(_MAX_LIFETIME / timedelta(microseconds=1)):
                    raise ValueError("Task lifetime must be positive and at most 24 hours")
                connection.execute(
                    "INSERT INTO tasks VALUES (?, ?, ?, ?, 1, ?, ?, NULL, ?)",
                    (identifier, principal, session, policy_revision, created, expiry, purpose),
                )
                connection.execute(
                    "INSERT INTO task_revisions VALUES (?, 1, ?, ?)",
                    (identifier, created, _encode(scopes)),
                )
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
        return TaskContract(
            identifier,
            principal,
            session,
            policy_revision,
            1,
            scopes,
            _date(created),
            _date(expiry),
            None,
            purpose,
        )

    @staticmethod
    def _get(connection: sqlite3.Connection, identifier: str) -> TaskContract:
        row = connection.execute(
            "SELECT t.id, t.principal, t.session, t.policy_revision, t.revision, "
            "r.scopes, t.created_at, t.expires_at, t.revoked_at, t.purpose "
            "FROM tasks t JOIN task_revisions r ON r.task_id = t.id AND r.revision = t.revision "
            "WHERE t.id = ?",
            (identifier,),
        ).fetchone()
        if row is None:
            raise KeyError("Task not found")
        return TaskContract(
            str(row[0]),
            str(row[1]),
            str(row[2]),
            str(row[3]),
            int(row[4]),
            _decode(str(row[5])),
            _date(int(row[6])),
            _date(int(row[7])),
            None if row[8] is None else _date(int(row[8])),
            str(row[9]),
        )

    def get(self, identifier: str) -> TaskContract:
        with closing(self._connect()) as connection:
            return self._get(connection, identifier)

    def for_session(self, principal: str, session: str) -> TaskContract | None:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT id FROM tasks WHERE principal = ? AND session = ? LIMIT 2",
                (principal, session),
            ).fetchall()
            if len(rows) > 1:
                raise ContractConflict("Ambiguous task session")
            return None if not rows else self._get(connection, str(rows[0][0]))

    def authorize(
        self,
        identifier: str,
        *,
        principal: str,
        session: str,
        policy_revision: str,
        scope: BoundScope,
        ceiling: frozenset[BoundScope],
    ) -> bool:
        """Read the latest revision and revocation state for each authorization check."""
        with closing(self._connect()) as connection:
            current = self._get(connection, identifier)
        return permits(
            current,
            principal=principal,
            session=session,
            policy_revision=policy_revision,
            scope=scope,
            ceiling=ceiling,
            now=self.clock(),
        )

    def expand(
        self,
        identifier: str,
        *,
        principal: str,
        session: str,
        policy_revision: str,
        expected_revision: int,
        additions: frozenset[BoundScope],
        ceiling: frozenset[BoundScope],
    ) -> TaskContract:
        """Apply a reviewed expansion using optimistic concurrency."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                current = self._get(connection, identifier)
                now = self.clock()
                stamp = _micros(now)
                if current.principal != principal or current.session != session:
                    raise ValueError("Task identity mismatch")
                if current.policy_revision != policy_revision:
                    raise ContractConflict("Policy revision changed")
                if (
                    current.revoked_at is not None
                    or not current.created_at <= now < current.expires_at
                ):
                    raise ContractInactive("Task is inactive")
                if current.revision != expected_revision:
                    raise ContractConflict("Task revision changed")
                if not additions or additions & current.scopes:
                    raise ValueError("Expansion must contain only new scopes")
                scopes = current.scopes | additions
                self._validate_scopes(scopes, ceiling)
                revision = current.revision + 1
                connection.execute(
                    "INSERT INTO task_revisions VALUES (?, ?, ?, ?)",
                    (identifier, revision, stamp, _encode(scopes)),
                )
                connection.execute(
                    "UPDATE tasks SET revision = ? WHERE id = ?", (revision, identifier)
                )
                result = self._get(connection, identifier)
                connection.commit()
                return result
            except BaseException:
                connection.rollback()
                raise

    def revoke(self, identifier: str) -> bool:
        """Revoke through a trusted administrator, regardless of the current revision."""
        with closing(self._connect()) as connection:
            stamp = _micros(self.clock())
            cursor = connection.execute(
                "UPDATE tasks SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (stamp, identifier),
            )
            return cursor.rowcount == 1

    def history(self, identifier: str) -> tuple[tuple[int, datetime, frozenset[BoundScope]], ...]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT revision, created_at, scopes FROM task_revisions "
                "WHERE task_id = ? ORDER BY revision",
                (identifier,),
            ).fetchall()
        return tuple((int(row[0]), _date(int(row[1])), _decode(str(row[2]))) for row in rows)
