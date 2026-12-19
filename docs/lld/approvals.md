# Approval store and workflow

## Status

The local administrator CLI and gateway integrate with the SQLite approval store. Approvals are optional and disabled unless configured. The first integration supports the synthetic document contract.

## Binding

`ApprovalRequest` binds the principal, session, namespaced tool, resource, risk, tool fingerprint, policy revision, contract revision and complete arguments. `RequestBinder` produces a versioned HMAC-SHA-256 digest using a locally protected 32-byte key.

The encoding accepts JSON null, booleans, strings, bounded integers, arrays and string-keyed objects. It rejects floating-point values and excessive depth, item counts and size. Objects use sorted keys and compact UTF-8 JSON. This is a versioned application encoding.

The database stores the digest, random approval ID and timestamps. It excludes raw arguments and identities. The policy revision covers the loaded configuration and its directory. The document contract revision is fixed until task contracts are implemented.

## Transactions

The administrator CLI displays the exact request and requires an interactive confirmation. Approval lifetime is limited to 15 minutes and the configured grant expiry. The gateway consumes a matching approval under an immediate SQLite transaction. Concurrent calls have one winner per approval. Revocation affects unused approvals.

Mandatory denials, scope checks, expiry and tool drift checks run before approval consumption. The gateway rechecks expiry after consumption and records a required audit event before dispatch. An audit failure after consumption can burn the approval without dispatch. A crash or lost response after dispatch can leave an unknown outcome. Do not retry automatically.

## Trust boundary

The CLI is outside the MCP interface. A terminal check and typed confirmation provide a local user workflow. They cannot authenticate a human against a process with the same OS privileges, access to the key, or control of the terminal. Keep agent shell access and administrator credentials separated where stronger guarantees are needed.

The administrator must protect the key, database and parent directory. POSIX file modes are checked. Windows ACLs must be verified by the administrator. Keep these files outside the repository and cloud-synced folders. Local administrators can modify or roll back SQLite state. Key rotation and OS credential-store integration remain planned.

## Tests

Store tests cover binding changes, expiry, revocation, restart and concurrent consumption. Gateway integration tests cover interactive approval, replay and mandatory denial. Tests simulate terminal confirmation.
