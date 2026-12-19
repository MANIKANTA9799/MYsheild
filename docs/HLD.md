# High-level design

## Local deployment

```mermaid
flowchart LR
    A[Codex or MCP client] -->|stdio| B[MyShield MCP server]
    B --> C[Validation and policy]
    C -->|authorized only| D[Downstream MCP client]
    D -->|stdio| E[Trusted mock server]
    C --> F[Sanitized audit metadata]
```

The pure policy evaluator lives in src/myshield/policy. The modular gateway calls it before dispatch and checks task scopes, optional approvals, inspection and session controls. Trusted configuration supplies server identity and grants. Tool metadata and arguments are untrusted.

Only routed calls are mediated. Direct client tools and downstream side effects remain outside the gateway boundary. A trusted server is not automatically authorized to use its tools.

The first slice uses explicit configuration and a mock downstream server over stdio. See [gateway design](lld/gateway.md). SQLite stores task contracts and single-use approvals. Required audit failures must prevent dispatch. Lost responses after dispatch have an unknown outcome.

Implementation details belong in component documents under [lld](lld/README.md).
