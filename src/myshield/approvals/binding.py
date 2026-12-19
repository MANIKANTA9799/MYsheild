"""Versioned, keyed binding for an exact approval request."""

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import cast

from myshield.policy.contracts import CallContext, Risk, ToolDefinition, ToolId


def _validate_json(value: object, *, budget: list[int], depth: int = 0) -> None:
    if depth > 16:
        raise ValueError("Approval arguments exceed the nesting limit")
    budget[0] -= 1
    if budget[0] < 0:
        raise ValueError("Approval arguments exceed the item limit")
    if isinstance(value, str):
        budget[1] -= len(value)
        if budget[1] < 0:
            raise ValueError("Approval arguments exceed the text limit")
        return
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > 2**53 - 1:
            raise ValueError("Approval integer exceeds the supported range")
        return
    if isinstance(value, list):
        for item in cast(list[object], value):
            _validate_json(item, budget=budget, depth=depth + 1)
        return
    if isinstance(value, dict):
        for key, item in cast(dict[object, object], value).items():
            if not isinstance(key, str):
                raise ValueError("Approval object keys must be strings")
            _validate_json(key, budget=budget, depth=depth + 1)
            _validate_json(item, budget=budget, depth=depth + 1)
        return
    raise ValueError("Approval arguments must use supported JSON types")


@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    principal: str
    session: str
    tool: ToolId
    resource: str
    tool_fingerprint: str
    risk: Risk
    policy_revision: str
    contract_revision: str
    arguments: dict[str, object]

    def __post_init__(self) -> None:
        CallContext(self.principal, self.session, self.tool, self.resource)
        ToolDefinition(self.tool, self.tool_fingerprint, self.risk)
        if self.risk not in (Risk.WRITE, Risk.DESTRUCTIVE):
            raise ValueError("Only write or destructive requests can be approved")
        for revision in (self.policy_revision, self.contract_revision):
            if not revision.strip() or len(revision) > 128:
                raise ValueError("Invalid approval revision")


class RequestBinder:
    """The caller supplies a locally protected key shared by trusted processes."""

    def __init__(self, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("Approval key must contain at least 32 bytes")
        self._key = key

    def digest(self, request: ApprovalRequest) -> str:
        _validate_json(request.arguments, budget=[4096, 65536])
        payload = {
            "version": 1,
            "principal": request.principal,
            "session": request.session,
            "server": request.tool.server,
            "tool": request.tool.name,
            "resource": request.resource,
            "tool_fingerprint": request.tool_fingerprint,
            "risk": request.risk.value,
            "policy_revision": request.policy_revision,
            "contract_revision": request.contract_revision,
            "arguments": request.arguments,
        }
        encoded = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        if len(encoded) > 65536:
            raise ValueError("Approval request exceeds the size limit")
        return hmac.new(
            self._key, b"myshield-approval-v1\x00" + encoded, hashlib.sha256
        ).hexdigest()
