# Testing

Run the checks listed in the README after `uv sync --locked`.

The current tests verify package import and MCP SDK availability on Python 3.13. They do not verify gateway enforcement.

## First gateway acceptance tests

- An authorized mock call reaches the downstream server once.
- Denied and unknown calls never reach the downstream server.
- Malformed requests, changed tool definitions and upstream failures fail in a controlled manner.
- Audit failures prevent required-audit dispatch, and audit records exclude raw arguments and results.
- A lost response after dispatch records an unknown outcome without automatic retry.

## Stdio gateway evidence

`tests/integration/test_gateway.py` runs real MCP subprocesses against synthetic data. It checks authorized dispatch, direct denied calls, invalid arguments, definition drift and reversion, audit failure, and timeout without retry.

The opt-in Codex probe exercises discovery and a synthetic tool call through the Codex app-server. It requires a local Codex installation and is not part of the default CI suite.

## Approval store checks

The standalone store tests exact binding, concurrent consumption, restart, expiry, revocation, key mismatch and schema version rejection. Gateway approval integration remains pending.

## Integrated approval evidence

Gateway tests exercise trusted CLI confirmation, dispatch once, replay denial, mandatory denial and noninteractive rejection. Store tests cover matching consumption under concurrent callers.

## Task contract checks

`tests/unit/test_task_contracts.py` checks scope intersection, revision conflicts, expiry, revocation, concurrent expansion, persistence and resource privacy.

## Integrated task checks

The stdio integration test exercises task registration, scope expansion, approval invalidation and revocation. The task store tests duplicate session rejection and concurrent revisions.

## Inspection evidence

`tests/unit/test_inspection.py` covers nested data, split text, unsupported content, bounded inputs and detector failures. `test_synthetic_secret_is_blocked_at_both_boundaries` exercises the real stdio path with synthetic markers and an image response.

Credential-format tests use synthetic values, including near misses. The stdio integration test checks blocking and verifies that matched values stay out of audit records.

## Coverage evidence

`tests/unit/test_coverage.py` covers route classification, malformed input, output privacy and read-only configuration inspection.

## Dashboard evidence

The dashboard unit tests cover HTML escaping, empty inventories, state counts and exclusive file creation.

## Security Lab evidence

The lab runs synthetic gateway scenarios and verifies expected decisions and dispatch counts. Unit tests also check that an incorrect expectation produces a failed result.

## Flow evidence

Flow tests cover event correlation, uncertain outcomes, escaping, input limits and exclusive report creation.

## Launch integrity evidence

Launch tests cover matching and changed files, invalid pins, relative paths and refusal before spawning. A stdio integration test exercises a pinned interpreter.

## Release validation

The synthetic stdio smoke script checks the public client helper and audit outcomes. Session control tests cover rolling limits and concurrent exposure. Policy comparison and detector evaluation use synthetic fixtures. CI builds the source distribution and wheel.
