"""Trusted task administration and gateway bindings."""

import os
import secrets
from datetime import UTC, datetime
from pathlib import Path

from myshield.config import GatewayConfig, config_revision
from myshield.local_files import local_path, require_private_file, require_session_id
from myshield.policy.contracts import Risk, ToolDefinition, ToolId
from myshield.protocol.definitions import document_resource, valid_identifier
from myshield.tasks.contracts import BoundScope, ScopeBinder, TaskContract, permits
from myshield.tasks.store import ContractStore


def _paths(config: GatewayConfig, base: Path) -> tuple[Path, Path]:
    if config.tasks is None:
        raise ValueError("Task storage is not configured")
    database = local_path(base, config.tasks.database)
    key = local_path(base, config.tasks.key_file)
    if database.absolute() == key.absolute():
        raise ValueError("Task database and key must be separate")
    return database, key


def initialize(config: GatewayConfig, base: Path) -> None:
    database, key = _paths(config, base)
    if database.exists() or key.exists() or database.is_symlink() or key.is_symlink():
        raise FileExistsError("Task files already exist")
    descriptor = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(secrets.token_bytes(32))
        stream.flush()
        os.fsync(stream.fileno())
    ContractStore(database)


def approval_revision(task: TaskContract) -> str:
    return f"task:{task.id}:{task.revision}"


class TaskRuntime:
    def __init__(self, config: GatewayConfig, base: Path) -> None:
        database, key = _paths(config, base)
        require_private_file(database)
        require_private_file(key)
        if key.stat().st_size != 32:
            raise ValueError("Invalid task key")
        self.binder = ScopeBinder(key.read_bytes())
        self.store = ContractStore(database)
        self.config = config
        self.policy_revision = config_revision(config, base)
        self.definitions: dict[str, set[tuple[str, Risk]]] = {}
        for grant in config.grants:
            self.definitions.setdefault(grant.tool, set()).add((grant.fingerprint, grant.risk))

    def _scope(self, tool: str, document: str, now: datetime) -> BoundScope:
        if (
            not valid_identifier(tool)
            or "__" in tool
            or document_resource({"document": document}) is None
            or tool in self.config.denied_tools
        ):
            raise ValueError("Invalid or denied scope")
        definitions = self.definitions.get(tool, set())
        if len(definitions) != 1:
            raise ValueError("Missing or ambiguous tool definition")
        fingerprint, risk = next(iter(definitions))
        if risk is Risk.UNKNOWN or not any(
            grant.tool == tool and document in grant.documents and now < grant.expires_at
            for grant in self.config.grants
        ):
            raise ValueError("Scope is outside the current policy ceiling")
        definition = ToolDefinition(ToolId(self.config.server.id, tool), fingerprint, risk)
        return self.binder.bind(definition, document)

    def ceiling(self, *, now: datetime) -> frozenset[BoundScope]:
        result: set[BoundScope] = set()
        for grant in self.config.grants:
            if grant.tool in self.config.denied_tools or len(self.definitions[grant.tool]) != 1:
                continue
            if grant.risk is Risk.UNKNOWN or now >= grant.expires_at:
                continue
            definition = ToolDefinition(
                ToolId(self.config.server.id, grant.tool), grant.fingerprint, grant.risk
            )
            result.update(self.binder.bind(definition, document) for document in grant.documents)
        return frozenset(result)

    def parse_scopes(self, values: list[str], *, now: datetime) -> frozenset[BoundScope]:
        scopes: set[BoundScope] = set()
        for value in values:
            tool, separator, document = value.partition("=")
            if not separator:
                raise ValueError("Scope must be TOOL=DOCUMENT")
            scopes.add(self._scope(tool, document, now))
        if len(scopes) != len(values):
            raise ValueError("Duplicate task scope")
        return frozenset(scopes)

    def authorized(
        self, session: str, tool: str, document: str, *, now: datetime | None = None
    ) -> TaskContract | None:
        require_session_id(session)
        task = self.store.for_session(self.config.principal, session)
        if task is None:
            return None
        checked_at = now if now is not None else datetime.now(UTC)
        try:
            scope = self._scope(tool, document, checked_at)
        except ValueError:
            return None
        if not permits(
            task,
            principal=self.config.principal,
            session=session,
            policy_revision=self.policy_revision,
            scope=scope,
            ceiling=frozenset({scope}),
            now=checked_at,
        ):
            return None
        return task
