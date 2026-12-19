# ADR 0002 — Conservative session exposure

## Status

Proposed for production adoption. The local implementation is opt-in.

## Context

A permitted read can expose sensitive content to an agent that later calls an outbound tool. The gateway cannot observe the model's internal data flow.

## Decision

For configured sensitive document IDs, mark the gateway session as potentially exposed at dispatch. Block configured egress tools after exposure and block direct egress of a sensitive document. Keep the state until the gateway process ends. Include inferred classification in dispatch-intent audit metadata.

## Alternatives

Exact byte tracking cannot account for model transformations. Per-call checks alone miss transfers across tools. Persistent tracking could cover restarts but introduces identity, retention and recovery decisions.

## Consequences

The control can overblock after failed reads. It depends on complete trusted classifications and cannot track direct client routes, hidden downstream data or a new session. A previously dispatched operation cannot be recalled. Review the policy before enabling it.
