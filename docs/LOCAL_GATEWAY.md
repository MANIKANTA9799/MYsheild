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

## Codex interoperability probe

With Codex CLI on PATH, run the isolated probe after syncing dependencies.

```powershell
uv run --locked python scripts/check_codex.py
```

The probe creates a temporary Codex home and synthetic gateway configuration. It uses the experimental Codex app-server interface to discover tools and invoke a synthetic read without a model turn. It disables plugin and app discovery features for the probe. It leaves the user's Codex configuration unchanged.

The app-server interface can change between Codex releases. On Windows, sandbox restrictions may prevent Codex from launching the gateway. Run the probe in a trusted local terminal if needed.

## Optional executable integrity check

Add a lowercase SHA-256 digest to the trusted server configuration under
`server.executable_sha256`. The command must be an absolute file path or the
`{python}` placeholder. MyShield checks the file before starting the server and
refuses startup on a mismatch or read failure.

On Windows, obtain the digest from a reviewed executable with

~~~powershell
(Get-FileHash -Algorithm SHA256 -LiteralPath "C:\path\to\server.exe").Hash.ToLowerInvariant()
~~~

Review and update the pin when the executable changes. The check covers executable
bytes only. Interpreters, scripts, imported packages, arguments and downstream
behavior need separate controls. Files can change between checking and execution.
This feature provides no process, filesystem or network isolation.

## Session controls

Gateway configuration sets max_in_flight, max_calls_per_minute and max_calls_per_session. Defaults are 8, 120 and 1000. Admitted calls count toward the session budget even when denied. Limits are per gateway process and use a monotonic clock for the rolling minute.

An optional session_exposure object contains sensitive_documents and egress_tools arrays. Each egress tool must have a configured grant. A sensitive document dispatch marks the session as potentially exposed. Subsequent calls to an egress tool are denied until the process ends. A direct egress call for a sensitive document is also denied. Review the classifications carefully.

These checks cover logical document IDs and explicitly configured tool names. They cannot identify every sensitive result, prevent bypass routes or revoke work already dispatched.
