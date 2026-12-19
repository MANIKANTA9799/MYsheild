# Policy evaluator

## Status

Implemented as a pure in-memory evaluator and used by the [stdio gateway](gateway.md). Durable policy storage remains planned.

## Interface

`evaluate(call, policy, now=...)` returns a `Decision` with a kind and stable reason code. `PolicySnapshot` contains trusted definitions, grants and mandatory tool denials. The caller supplies a timezone-aware clock value.

`CallContext` must be built by a trusted adapter from the bound principal and session, namespaced tool identity and a canonical resource. Agent-supplied identity or an unchecked path cannot establish these values.

## Precedence

1. Mandatory tool denial.
2. Missing or ambiguous tool definition and unknown risk.
3. Exact principal, session, tool and resource match.
4. Matching definition fingerprint and risk, then unexpired grant.
5. Reads may be allowed. Writes and destructive actions require approval and cannot be dispatched by this evaluator.

Expiry is exclusive. Identifiers and resource strings are compared exactly. Resource canonicalization and filesystem race protection belong to the future adapter and downstream execution boundary.

## Failure and concurrency

Invalid contract construction raises a validation error. The adapter must convert errors into a controlled denial. The evaluator reads an immutable snapshot and has no side effects. Dispatch must recheck current policy and tool definitions. Snapshot evaluation alone cannot prevent a change before execution.

The gateway supplies fingerprints from its registry and suspends observed drift. Approval bindings include the tool fingerprint and policy revision.

## Tests

`tests/unit/test_policy.py` covers default denial, hard denies, scope mismatches, duplicate definitions, stale grants, expiry, risk changes and invalid inputs. Gateway integration tests cover dispatch and approval enforcement.
