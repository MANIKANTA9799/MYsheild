"""Types shared by trusted policy configuration and the gateway adapter."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class Risk(StrEnum):
    READ = "read"
    WRITE = "write"
    DESTRUCTIVE = "destructive"
    UNKNOWN = "unknown"


class DecisionKind(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    APPROVAL_REQUIRED = "approval_required"


class Reason(StrEnum):
    ALLOWED = "allowed"
    HARD_DENY = "hard_deny"
    UNKNOWN_TOOL = "unknown_tool"
    AMBIGUOUS_TOOL = "ambiguous_tool"
    UNKNOWN_RISK = "unknown_risk"
    NO_GRANT = "no_grant"
    STALE_DEFINITION = "stale_definition"
    EXPIRED = "expired"
    APPROVAL_REQUIRED = "approval_required"
    APPROVED = "approved"
    APPROVAL_UNAVAILABLE = "approval_unavailable"
    SESSION_EXPOSURE = "session_exposure"
    TASK_REQUIRED = "task_required"
    TASK_CHANGED = "task_changed"
    TASK_UNAVAILABLE = "task_unavailable"


def _require_text(value: str) -> None:
    if not value or not value.strip() or len(value) > 512:
        raise ValueError("Identifiers must contain 1 to 512 nonblank characters")


def validate_aware_timestamp(value: datetime) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamps must be timezone-aware")


def _require_fingerprint(value: str) -> None:
    if len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
        raise ValueError("Fingerprint must be a lowercase SHA-256 or HMAC-SHA-256 hex digest")


@dataclass(frozen=True, slots=True)
class ToolId:
    server: str
    name: str

    def __post_init__(self) -> None:
        _require_text(self.server)
        _require_text(self.name)


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    tool: ToolId
    fingerprint: str
    risk: Risk

    def __post_init__(self) -> None:
        _require_fingerprint(self.fingerprint)


@dataclass(frozen=True, slots=True)
class CallContext:
    """Identity and canonical resource must come from trusted gateway adapters."""

    principal: str
    session: str
    tool: ToolId
    resource: str

    def __post_init__(self) -> None:
        for value in (self.principal, self.session, self.resource):
            _require_text(value)


@dataclass(frozen=True, slots=True)
class Grant:
    principal: str
    session: str
    tool: ToolId
    resource: str
    fingerprint: str
    risk: Risk
    expires_at: datetime

    def __post_init__(self) -> None:
        for value in (self.principal, self.session, self.resource):
            _require_text(value)
        _require_fingerprint(self.fingerprint)
        validate_aware_timestamp(self.expires_at)


@dataclass(frozen=True, slots=True)
class PolicySnapshot:
    tools: tuple[ToolDefinition, ...] = ()
    grants: tuple[Grant, ...] = ()
    denied_tools: frozenset[ToolId] = frozenset()


@dataclass(frozen=True, slots=True)
class Decision:
    kind: DecisionKind
    reason: Reason
