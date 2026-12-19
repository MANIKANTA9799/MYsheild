# Engineering learning record

## Decisions discussed

- Client-agnostic protocol core and Codex CLI as the first integration target.
- Default-deny authorization and limits of gateway coverage.
- Tool definition changes require revalidation.

## Next discussion

Review resource boundaries, dispatch-time checks, unknown outcomes and audit failure behavior during the first gateway slice. Record demonstrated reasoning after discussion.

## Gateway implementation

The stdio gateway now exercises scoped read grants, pinned definitions and sanitized audit events through real subprocess tests. Review [the gateway design](lld/gateway.md) for enforcement limits.

## Approval storage

The standalone approval store binds exact requests and consumes approvals atomically. Review the [approval design](lld/approvals.md) for the transaction boundary and key-management requirements. Human review and gateway integration remain pending.

## Trusted approval integration

The gateway now consumes exact, single-use approvals issued through the local administrator CLI. Review the [approval workflow](APPROVALS.md) and its OS trust assumptions.

## Task contracts

The task store preserves task identity across reviewed expansions. Its scope checks intersect task permissions with the current policy ceiling. Gateway dispatch integration remains pending.

## Task enforcement integration

The gateway can require a registered task for each call. The administrator CLI creates, expands and revokes tasks. Approval bindings include the current task revision.

## Inspection implementation

The gateway now blocks synthetic sensitive markers before dispatch and before returning results. Unsupported response modalities and inspection failures are blocked. The current rule does not provide general secret detection.

Credential patterns provide useful local signals, but matching a format does not establish validity. Audit reasons use an allowlist so detector output cannot introduce matched values into logs.
