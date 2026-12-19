"""Exact task scopes and their privacy-preserving bindings."""

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from datetime import datetime

from myshield.policy.contracts import Risk, ToolDefinition, ToolId, validate_aware_timestamp

_DIGEST = re.compile(r"[0-9a-f]{64}")


def require_label(value: str) -> None:
    if not value.strip() or len(value) > 512:
        raise ValueError("Labels must contain 1 to 512 nonblank characters")


@dataclass(frozen=True, slots=True)
class BoundScope:
    tool: ToolId
    fingerprint: str
    risk: Risk
    resource_digest: str

    def __post_init__(self) -> None:
        ToolDefinition(self.tool, self.fingerprint, self.risk)
        if self.risk is Risk.UNKNOWN or not _DIGEST.fullmatch(self.resource_digest):
            raise ValueError("Invalid task scope")


class ScopeBinder:
    """Bind logical resources using a trusted local key."""

    def __init__(self, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("Scope key must contain at least 32 bytes")
        self._key = key

    def bind(self, definition: ToolDefinition, resource: str) -> BoundScope:
        require_label(resource)
        payload = json.dumps(
            [
                definition.tool.server,
                definition.tool.name,
                definition.fingerprint,
                definition.risk.value,
                resource,
            ],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        digest = hmac.new(self._key, b"myshield-task-scope-v1\x00" + payload, hashlib.sha256)
        return BoundScope(
            definition.tool, definition.fingerprint, definition.risk, digest.hexdigest()
        )


@dataclass(frozen=True, slots=True)
class TaskContract:
    id: str
    principal: str
    session: str
    policy_revision: str
    revision: int
    scopes: frozenset[BoundScope]
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    purpose: str


def permits(
    contract: TaskContract,
    *,
    principal: str,
    session: str,
    policy_revision: str,
    scope: BoundScope,
    ceiling: frozenset[BoundScope],
    now: datetime,
) -> bool:
    """Check task scope and the current trusted policy ceiling together."""
    validate_aware_timestamp(now)
    return (
        contract.principal == principal
        and contract.session == session
        and contract.policy_revision == policy_revision
        and contract.revoked_at is None
        and contract.created_at <= now < contract.expires_at
        and scope in contract.scopes
        and scope in ceiling
    )
