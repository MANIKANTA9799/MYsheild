# Approval store

## Status

Standalone trusted-process primitives are implemented. No MCP tool, CLI command or gateway dispatch can issue or consume approvals yet.

## Binding

`ApprovalRequest` binds the principal, session, namespaced tool, resource, risk, tool fingerprint, policy revision, contract revision and complete arguments. `RequestBinder` produces a versioned HMAC-SHA-256 digest using a caller-supplied local key of at least 32 bytes.

The first encoding accepts JSON null, booleans, strings, bounded integers, arrays and string-keyed objects. It rejects floating-point values, excessive depth, item counts and size. Objects are serialized with sorted keys and compact UTF-8 JSON. This is a versioned application encoding, not a general JSON canonicalization standard.

The database stores the digest, random approval ID and timestamps. It does not store raw arguments or identity fields. Trusted callers must keep the key outside the database and source control. Key provisioning, rotation and OS-backed storage are pending. Changing the key makes existing approvals unusable.

## Transactions

`issue` requires a trusted caller to obtain explicit human approval first. Lifetime is limited to 15 minutes. `consume` takes an immediate SQLite write transaction, checks the digest, validity window and state, then marks the approval consumed before returning. Concurrent consumers have one winner. `revoke` updates only unused, unrevoked approvals.

The validity interval includes creation and excludes expiry. Callers supply a trusted timezone-aware clock. Database failures propagate and must block dispatch. The schema uses SQLite `user_version` and rejects unknown versions.

## Integration requirements

Before dispatch, re-evaluate mandatory policy, tool drift and current revisions. Bind the exact immutable request that will be dispatched, consume the approval atomically, then dispatch at most once. A crash after consumption may leave an unknown outcome. Never automatically retry a non-idempotent action.

The local administrator must protect the database directory and key. A user controlling both can alter local state. This store does not authenticate administrators or provide tamper-proof audit evidence.

## Tests

`tests/unit/test_approvals.py` covers request changes, expiry, revocation, restart, key changes, schema rejection and concurrent consumption.
