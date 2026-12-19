# MyShield

MyShield is a local-first security gateway and assessment workspace for AI agent tool access. It is being built incrementally.

## Current status

The foundation and pure in-memory policy evaluator are implemented. Gateway enforcement, tool discovery and audit persistence are not implemented yet. Do not use this version to protect real tools.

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
