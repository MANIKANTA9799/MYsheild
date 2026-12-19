# Threat model

## Scope

The planned local stdio gateway mediates only calls routed through it. No enforcement is implemented in the scaffold.

## Assets and actors

Assets include tool access, local data, credentials, policy and audit evidence. Actors include the trusted local administrator, the client, potentially compromised agents and potentially malicious downstream servers.

## Trust boundaries

Treat client arguments, tool definitions and results as untrusted. Trusted configuration establishes server identity and grants. Starting a local server executes code with its process privileges and requires explicit trust.

## Threats and intended controls

| Threat | Intended control | Residual risk |
| --- | --- | --- |
| Unauthorized tool call | Default deny and scoped grants | Direct routes bypass the gateway |
| Changed tool definition | Fingerprint and suspend stale grants | Metadata cannot prove implementation behavior |
| Prompt injection | Enforce policy outside the model | Allowed tools can still return hostile content |
| Sensitive data in logs | Metadata-only audit and keyed fingerprints | Metadata itself may be sensitive |
| Timeout after dispatch | Record unknown outcome; avoid blind retry | Side effects may already have occurred |
| Resource exhaustion | Bound requests, concurrency and timeouts | Local processes can exhaust resources |

Controls are planned until backed by implementation and tests. Future approval replay and policy drift require additional tests.

References include the [MCP transport specification](https://modelcontextprotocol.io/specification/latest/basic/transports) and [OWASP prompt injection guidance](https://genai.owasp.org/llm2026/llm012026-prompt-injection/).

## Content disclosure

The gateway inspects synthetic markers and selected credential formats in requests and responses. Unsupported response modalities fail closed. This control cannot identify arbitrary secrets or prevent downstream side effects. See [privacy](PRIVACY.md) and [inspection](../lld/inspection.md).

## Coverage reporting

The inventory inspects a single supplied configuration file. It cannot establish runtime mediation or resolve all Codex configuration layers. Direct route declarations require review, and wrappers can obscure actual behavior. See [coverage inventory](../COVERAGE.md).

## Executable integrity

An optional SHA-256 pin checks the configured executable before launch. Local file replacement can race the check. Scripts, dependencies and runtime behavior remain outside the pin. OS isolation is still required for stronger containment.

## Session controls

Configured session exposure blocks declared egress after potential sensitive access. State is process-local and resets on restart. Classification mistakes, unmediated routes and hidden downstream behavior remain outside this control. See ADR 0002.
