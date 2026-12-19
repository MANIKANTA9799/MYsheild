# Task permission contracts

## Status

The standalone task store and scope checks are implemented. The gateway and administrator CLI do not yet use them. No existing gateway call is constrained by a task contract.

## Model

A task has a stable ID, a short administrator-supplied purpose, principal, session, policy revision, expiry and current contract revision. Scope entries bind the namespaced tool, definition fingerprint, risk and an HMAC of the logical resource. Raw resource values are excluded from the database. Purpose and identity metadata are stored locally, so keep them free of sensitive prompts and protect the database.

`ScopeBinder` requires a locally protected key of at least 32 bytes. Its HMAC domain is separate from approval bindings. Key provisioning and rotation are integration responsibilities. Changing the key changes all resource bindings.

## Interfaces

- `create` registers an approved initial scope within the trusted policy ceiling. An empty scope is permitted. Lifetime is limited to 24 hours.
- `expand` adds reviewed scopes to the same task using an expected revision. It rejects identity mismatches, policy changes, expiry, revocation and scopes outside the current ceiling.
- `authorize` loads the latest revision and checks identity, session, policy revision, expiry, revocation and scope against the current ceiling.
- `revoke` disables a task. `history` returns the immutable application-level scope revisions.

The caller must derive the ceiling from trusted current policy. The mutation methods require a trusted administrative caller to review the initial scope or expansion. The store does not authenticate administrators.

## Transactions and failures

SQLite uses a dedicated database with an application ID and schema version. Creation uses owner-only file mode on POSIX. Windows ACLs require local verification. Protect the parent directory against untrusted modification.

Expansion takes an immediate write transaction, checks the expected revision, inserts the new revision and updates the current pointer. Concurrent expansions against one revision have one winner. Revocation serializes with writes. Storage errors propagate and must block dispatch.

A snapshot can become stale immediately after reading. The future gateway integration must fetch and authorize at dispatch, bind approvals to the task ID and revision, and recheck policy and tool definitions. Revocation cannot undo an operation already dispatched.

## Tests

`tests/unit/test_task_contracts.py` covers scope intersection, identity, expiry, revocation, concurrent expansions, stale revisions, persistence, database versions and resource privacy.
