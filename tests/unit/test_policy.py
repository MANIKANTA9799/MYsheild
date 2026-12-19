from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from myshield.policy.contracts import (
    CallContext,
    DecisionKind,
    Grant,
    PolicySnapshot,
    Reason,
    Risk,
    ToolDefinition,
    ToolId,
)
from myshield.policy.evaluator import evaluate

NOW = datetime(2026, 1, 1, tzinfo=UTC)
TOOL = ToolId("trusted-server", "read_document")
FINGERPRINT = "a" * 64
DEFINITION = ToolDefinition(TOOL, FINGERPRINT, Risk.READ)
CALL = CallContext("developer", "session-1", TOOL, "docs/notes.txt")
GRANT = Grant(
    "developer",
    "session-1",
    TOOL,
    "docs/notes.txt",
    FINGERPRINT,
    Risk.READ,
    NOW + timedelta(minutes=5),
)
POLICY = PolicySnapshot((DEFINITION,), (GRANT,))


def test_scoped_read_is_allowed() -> None:
    decision = evaluate(CALL, POLICY, now=NOW)
    assert decision.kind is DecisionKind.ALLOW
    assert decision.reason is Reason.ALLOWED


def test_empty_policy_denies() -> None:
    assert evaluate(CALL, PolicySnapshot(), now=NOW).reason is Reason.UNKNOWN_TOOL


def test_hard_deny_overrides_grant() -> None:
    policy = replace(POLICY, denied_tools=frozenset({TOOL}))
    assert evaluate(CALL, policy, now=NOW).reason is Reason.HARD_DENY


@pytest.mark.parametrize(
    "call",
    [
        replace(CALL, principal="other"),
        replace(CALL, session="other"),
        replace(CALL, resource="docs/other.txt"),
        replace(CALL, tool=ToolId("other-server", TOOL.name)),
    ],
)
def test_scope_and_server_identity_are_exact(call: CallContext) -> None:
    assert evaluate(call, POLICY, now=NOW).kind is DecisionKind.DENY


def test_duplicate_definitions_fail_closed() -> None:
    policy = replace(POLICY, tools=(DEFINITION, DEFINITION))
    assert evaluate(CALL, policy, now=NOW).reason is Reason.AMBIGUOUS_TOOL


def test_changed_fingerprint_invalidates_grant() -> None:
    policy = replace(POLICY, tools=(replace(DEFINITION, fingerprint="b" * 64),))
    assert evaluate(CALL, policy, now=NOW).reason is Reason.STALE_DEFINITION


def test_changed_risk_invalidates_grant() -> None:
    policy = replace(POLICY, tools=(replace(DEFINITION, risk=Risk.WRITE),))
    assert evaluate(CALL, policy, now=NOW).reason is Reason.STALE_DEFINITION


def test_expiry_is_exclusive() -> None:
    assert evaluate(CALL, POLICY, now=GRANT.expires_at).reason is Reason.EXPIRED


@pytest.mark.parametrize("risk", [Risk.WRITE, Risk.DESTRUCTIVE, Risk.UNKNOWN])
def test_non_read_operations_cannot_be_allowed(risk: Risk) -> None:
    policy = PolicySnapshot(
        (replace(DEFINITION, risk=risk),),
        (replace(GRANT, risk=risk),),
    )
    decision = evaluate(CALL, policy, now=NOW)
    expected = DecisionKind.DENY if risk is Risk.UNKNOWN else DecisionKind.APPROVAL_REQUIRED
    assert decision.kind is expected


def test_missing_grant_denies() -> None:
    assert evaluate(CALL, replace(POLICY, grants=()), now=NOW).reason is Reason.NO_GRANT


def test_naive_time_and_invalid_fingerprint_are_rejected() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        evaluate(CALL, POLICY, now=NOW.replace(tzinfo=None))
    with pytest.raises(ValueError, match="Fingerprint"):
        replace(DEFINITION, fingerprint="invalid")
    with pytest.raises(ValueError, match="timezone-aware"):
        replace(GRANT, expires_at=NOW.replace(tzinfo=None))


def test_blank_resource_is_rejected() -> None:
    with pytest.raises(ValueError, match="Identifiers"):
        replace(CALL, resource=" ")
