# Task permission contracts

## Status

Optional gateway enforcement and trusted local administration are implemented for the synthetic document contract. See [the setup guide](../TASKS.md).

## Model

A task has a stable ID, short administrator-supplied purpose, principal, gateway session, policy revision, expiry and current contract revision. A session has one task. Scope entries bind the namespaced tool, definition fingerprint, risk and an HMAC of the logical resource. Raw resource values are excluded from the database. Purpose and identity metadata are stored locally.

`ScopeBinder` uses a locally protected key. Its HMAC domain is separate from approval bindings. Changing the key changes resource bindings. Keep database, key and parent directory under trusted local control. POSIX file modes are checked. Windows ACLs require local verification.

## Interfaces

- The trusted CLI creates a task after interactive review. An empty initial scope is permitted. Lifetime is limited to 24 hours.
- Expansion adds reviewed scopes to the same task using an expected revision. It rejects identity mismatches, policy changes, expiry, revocation and scopes outside the current policy ceiling.
- Gateway authorization resolves the task using the configured principal and internally generated session. It checks the latest revision, scope, expiry, revocation and current policy ceiling.
- Revocation blocks subsequent checks. History preserves scope revisions.

The tool list describes potential policy grants so a client can discover tools before task registration. Calls remain blocked until the task authorizes them.

## Transactions and failure

SQLite uses a dedicated database with an application ID and schema version. Expansion takes an immediate write transaction, checks the expected revision, inserts the new revision and updates the current pointer. Concurrent expansions against one revision have one winner.

The gateway checks task authorization again before dispatch. Approval bindings include task ID and revision. An expansion invalidates older approvals through the changed binding. Storage failures block dispatch. A revocation after the final check cannot undo a dispatched operation.

The CLI requires a trusted OS account and terminal for creation and expansion. A same-user process with terminal or key access may impersonate the administrator. Local database rollback remains a risk.

## Tests

`tests/unit/test_task_contracts.py` covers scope intersection, revision conflicts, expiry, revocation, concurrent expansion, persistence and resource privacy. The stdio integration test covers registration, expansion, approval invalidation and revocation.
