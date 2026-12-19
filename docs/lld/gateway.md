# Stdio gateway

## Scope

The initial gateway supports one explicitly trusted local server and a narrow synthetic document-ID contract. It is not a filesystem sandbox. The trusted administrator configures the command, principal, risk, document IDs, expiry and pinned tool fingerprint.

## Flow

1. Start the configured subprocess and discover its tools over MCP.
2. Compare discovered definitions to configured fingerprints and suspend mismatches for the gateway process lifetime.
3. Advertise tools with active scoped read grants, and approval-required tools when approval storage is configured. Names are prefixed by the configured server ID.
4. On every call, validate the exact document-ID argument shape, refresh discovery and evaluate the policy.
5. Persist a metadata-only dispatch intent before calling the downstream tool. Record completion or unknown outcome afterward.

The only supported input schema is the exact document-ID schema in `protocol/definitions.py`. IDs are logical identifiers. They must never be interpreted as filesystem paths without separate downstream controls.

## Interfaces and failure behavior

`Gateway` owns the session and in-memory suspension state. `discover` bounds pagination and tool counts. `AuditSink` appends JSON lines and flushes them to disk. A failed pre-dispatch audit blocks the call. A timeout after dispatch reports an unknown outcome and never retries automatically.

A changed or missing configured definition suspends the grant until the process is restarted with reviewed configuration. This state is not durable across restarts. Pinning metadata cannot prove downstream behavior or prevent a server from changing behavior after discovery.

Responses are forwarded as untrusted MCP content. Response inspection, transport-level size limits and resource-specific isolation remain planned. Optional [approval consumption](approvals.md) is integrated for write and destructive calls.

## Tests

Subprocess integration tests exercise actual stdio connections, hidden-tool calls, invalid arguments, grant drift and reversion, audit failure, and timeout without retry.

## Runtime limits and cancellation

Startup has a separate timeout from tool calls. A cancelled dispatch records an unknown outcome when the audit sink is available. Responses above `max_response_bytes` are rejected after decoding and recorded as rejected. This limit does not bound the SDK's transport buffer or memory used while decoding.

Multi-round-trip and task request fields are unsupported and rejected.

## Content inspection

Request and response inspection is a mandatory local gate for the supported document contract. See [inspection design](inspection.md) for supported content, failure handling and limits.
