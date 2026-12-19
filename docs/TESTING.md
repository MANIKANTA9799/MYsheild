# Testing

Run the checks listed in the README after `uv sync --locked`.

The current tests verify package import and MCP SDK availability on Python 3.13. They do not verify gateway enforcement.

## First gateway acceptance tests

- An authorized mock call reaches the downstream server once.
- Denied and unknown calls never reach the downstream server.
- Malformed requests, changed tool definitions and upstream failures fail in a controlled manner.
- Audit failures prevent required-audit dispatch, and audit records exclude raw arguments and results.
- A lost response after dispatch records an unknown outcome without automatic retry.
