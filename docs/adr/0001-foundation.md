# ADR 0001 — Local foundation

## Status

Accepted

## Context

The first gateway must run locally and interoperate with MCP clients. The owner selected Python 3.13, uv and a modular monolith.

## Decision

Use Python 3.13, uv with a committed lockfile, the official MCP Python SDK, pytest, Ruff, Pyright and GitHub Actions. Start with stdio and Codex CLI as the first integration target.

## Alternatives and consequences

Additional runtimes and transports increase the test matrix. A single process keeps deployment simple while limiting isolation. SDK v2 is bounded to its major version and requires protocol integration testing before gateway release.
