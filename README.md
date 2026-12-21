# MyShield

MyShield is a local-first security gateway and assessment workspace for AI agent tool access. It is being built incrementally.

## Current status

A local stdio gateway, synthetic document server, pinned tool definitions and metadata-only audit are implemented. The gateway supports one trusted server and logical document IDs. It does not provide filesystem isolation or protect direct client routes. See [local setup](docs/LOCAL_GATEWAY.md).

## Development

Install uv, then run from the repository root.

```powershell
uv sync --locked
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked pyright
```

Python 3.13 is the initial supported runtime. The lockfile records resolved dependencies. CI is configured for Windows and Linux; platform support depends on passing checks.

See [the product brief](docs/PRD.md), [architecture](docs/HLD.md), [threat model](docs/security/THREAT_MODEL.md) and [roadmap](docs/ROADMAP.md).

Optional [trusted local approvals](docs/APPROVALS.md) connect the administrator CLI to single-use gateway dispatch. Review the [trust boundary](docs/lld/approvals.md) before enabling them.

Optional [task permissions](docs/TASKS.md) enforce versioned scopes, expiry and revocation through the gateway and trusted administrator CLI.

## Local inspection

The gateway performs deterministic synthetic-marker and credential-format checks at request and response boundaries. Review the [inspection design](docs/lld/inspection.md) and [privacy notes](docs/security/PRIVACY.md) for coverage and limits.

## Coverage inventory

The read-only [coverage report](docs/COVERAGE.md) inspects a supplied Codex configuration and highlights direct routes. Runtime mediation requires separate verification.

## Security Lab

Run the [offline synthetic regression suite](docs/LAB.md) with `uv run --locked myshield lab`.

## Visual data flow

The [local flow report](docs/FLOW.md) renders audit metadata as a self-contained HTML view.

## Validate locally

Follow the [validation and release guide](docs/RELEASE.md) for the smoke test, permission proposals, policy comparison and remaining release gates. The custom-agent helper is available in myshield.client.

## Local web dashboard

~~~powershell
uv run --locked myshield ui --config examples/gateway.json
~~~

See the [dashboard guide](docs/WEB_UI.md) for coverage setup, security boundaries and frontend development.
