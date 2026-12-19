# Run the local gateway

From the repository root, install the locked environment with `uv sync --locked`.

## Inspect the synthetic server

```powershell
uv run --locked myshield inspect --config examples/gateway.json
```

Inspection starts the configured server. Only inspect commands you trust. Review the returned definition and fingerprint before granting access in the trusted configuration. The example grants only the synthetic read tool for the document ID `notes`. Its expiry is a demonstration value.

## Connect Codex CLI

The following command adds a local MCP server to Codex configuration. Review the paths and run it only when you want to add this connection.

```powershell
codex mcp add myshield -- "$PWD\.venv\Scripts\myshield.exe" serve --config "$PWD\examples\gateway.json"
```

Start a new Codex session and use `/mcp` to check the connection. Calls to `demo__read_document` with `{"document":"notes"}` should return synthetic content. The example audit file is written beside the configuration.

Only traffic routed through MyShield is mediated. Other Codex tools remain outside its coverage. Keep the configuration and audit directory under trusted local control. Review changed definitions and update pinned fingerprints only after reviewing the server and restarting the gateway.

Official setup reference [Codex MCP documentation](https://developers.openai.com/codex/mcp/).
