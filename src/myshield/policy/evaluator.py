"""Pure policy evaluation. An allow decision alone does not dispatch a call."""

from datetime import datetime

from myshield.policy.contracts import (
    CallContext,
    Decision,
    DecisionKind,
    PolicySnapshot,
    Reason,
    Risk,
    validate_aware_timestamp,
)


def evaluate(call: CallContext, policy: PolicySnapshot, *, now: datetime) -> Decision:
    """Evaluate a trusted snapshot at an explicit time, with mandatory denies first."""
    validate_aware_timestamp(now)
    if call.tool in policy.denied_tools:
        return Decision(DecisionKind.DENY, Reason.HARD_DENY)

    definitions = tuple(item for item in policy.tools if item.tool == call.tool)
    if not definitions:
        return Decision(DecisionKind.DENY, Reason.UNKNOWN_TOOL)
    if len(definitions) != 1:
        return Decision(DecisionKind.DENY, Reason.AMBIGUOUS_TOOL)

    definition = definitions[0]
    if definition.risk is Risk.UNKNOWN:
        return Decision(DecisionKind.DENY, Reason.UNKNOWN_RISK)

    matching = tuple(
        grant
        for grant in policy.grants
        if grant.tool == call.tool
        and grant.principal == call.principal
        and grant.session == call.session
        and grant.resource == call.resource
    )
    if not matching:
        return Decision(DecisionKind.DENY, Reason.NO_GRANT)

    current = tuple(
        grant
        for grant in matching
        if grant.fingerprint == definition.fingerprint and grant.risk is definition.risk
    )
    if not current:
        return Decision(DecisionKind.DENY, Reason.STALE_DEFINITION)
    if not any(now < grant.expires_at for grant in current):
        return Decision(DecisionKind.DENY, Reason.EXPIRED)

    if definition.risk is not Risk.READ:
        return Decision(DecisionKind.APPROVAL_REQUIRED, Reason.APPROVAL_REQUIRED)
    return Decision(DecisionKind.ALLOW, Reason.ALLOWED)
