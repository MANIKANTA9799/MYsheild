# High-level design

## Planned first slice

```mermaid
flowchart LR
    A[Codex or MCP client] -->|stdio| B[MyShield MCP server]
    B --> C[Validation and policy]
    C -->|authorized only| D[Downstream MCP client]
    D -->|stdio| E[Trusted mock server]
    C --> F[Sanitized audit metadata]
```

The pure policy evaluator is implemented in src/myshield/policy. The gateway is planned as a modular Python process. Protocol adapters will call a deterministic policy evaluator before dispatch. Trusted configuration supplies server identity and grants. Tool metadata and arguments are untrusted.

Only routed calls are mediated. Direct client tools and downstream side effects remain outside the gateway boundary. A trusted server is not automatically authorized to use its tools.

The first slice uses explicit configuration and a mock downstream server over stdio. See [gateway design](lld/gateway.md). SQLite will be introduced when durable state is required. Required audit failures must prevent dispatch. Lost responses after dispatch have an unknown outcome.

Implementation details belong in component documents under [lld](lld/README.md).
