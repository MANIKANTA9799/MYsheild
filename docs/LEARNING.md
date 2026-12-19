# Engineering learning record

## Decisions discussed

- Client-agnostic protocol core and Codex CLI as the first integration target.
- Default-deny authorization and limits of gateway coverage.
- Tool definition changes require revalidation.

## Next discussion

Review resource boundaries, dispatch-time checks, unknown outcomes and audit failure behavior during the first gateway slice. Record demonstrated reasoning after discussion.

## Gateway implementation

The stdio gateway now exercises scoped read grants, pinned definitions and sanitized audit events through real subprocess tests. Review [the gateway design](lld/gateway.md) for enforcement limits.
