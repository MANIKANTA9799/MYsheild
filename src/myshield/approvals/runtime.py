"""Trusted local approval setup and request construction."""

import hashlib
import json
import os
import secrets
import stat
from datetime import datetime
from pathlib import Path
from uuid import UUID

from myshield.approvals.binding import ApprovalRequest, RequestBinder
from myshield.approvals.store import ApprovalStore
from myshield.config import GatewayConfig
from myshield.policy.contracts import Risk, ToolId
from myshield.protocol.definitions import document_resource, valid_identifier


def _path(base: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else base / path


def _private_file(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Approval storage must be a regular local file")
    if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError("Approval files must be accessible only to their owner")


def _paths(config: GatewayConfig, base: Path) -> tuple[Path, Path]:
    if config.approvals is None:
        raise ValueError("Approvals are not configured")
    database = _path(base, config.approvals.database)
    key_file = _path(base, config.approvals.key_file)
    if database.absolute() == key_file.absolute():
        raise ValueError("Approval database and key must be separate files")
    return database, key_file


def initialize(config: GatewayConfig, base: Path) -> None:
    """Create new files exclusively. Never replace existing approval state."""
    database, key_file = _paths(config, base)
    if database.exists() or key_file.exists() or database.is_symlink() or key_file.is_symlink():
        raise FileExistsError("Approval files already exist")
    descriptor = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(secrets.token_bytes(32))
        stream.flush()
        os.fsync(stream.fileno())
    descriptor = os.open(database, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(descriptor)
    ApprovalStore(database, RequestBinder(key_file.read_bytes()))


class ApprovalRuntime:
    def __init__(self, config: GatewayConfig, base: Path) -> None:
        database, key_file = _paths(config, base)
        _private_file(database)
        _private_file(key_file)
        key = key_file.read_bytes()
        if len(key) != 32:
            raise ValueError("Invalid approval key")
        self.store = ApprovalStore(database, RequestBinder(key))
        self.config = config
        payload = json.dumps(
            {"config": config.model_dump(mode="json"), "base": str(base.resolve())},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        self.policy_revision = hashlib.sha256(payload).hexdigest()

    def request(self, session: str, tool: str, document: str, *, now: datetime) -> ApprovalRequest:
        parsed = UUID(session)
        if parsed.version != 4 or str(parsed) != session:
            raise ValueError("Invalid gateway session")
        if not valid_identifier(tool) or "__" in tool:
            raise ValueError("Invalid tool")
        if document_resource({"document": document}) is None:
            raise ValueError("Invalid document ID")
        if tool in self.config.denied_tools:
            raise ValueError("Tool is denied")
        candidates = [
            grant
            for grant in self.config.grants
            if grant.tool == tool and document in grant.documents and now < grant.expires_at
        ]
        bindings = {(grant.fingerprint, grant.risk) for grant in candidates}
        if len(bindings) != 1:
            raise ValueError("Missing or ambiguous scoped grant")
        fingerprint, risk = next(iter(bindings))
        if risk not in (Risk.WRITE, Risk.DESTRUCTIVE):
            raise ValueError("Tool does not require approval")
        return ApprovalRequest(
            principal=self.config.principal,
            session=session,
            tool=ToolId(self.config.server.id, tool),
            resource=document,
            tool_fingerprint=fingerprint,
            risk=risk,
            policy_revision=self.policy_revision,
            contract_revision="document-contract-v1",
            arguments={"document": document},
        )
