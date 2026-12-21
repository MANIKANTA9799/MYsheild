# Local web dashboard

Start the dashboard from the repository root.

~~~powershell
uv sync --locked
uv run --locked myshield ui --config examples/gateway.json
~~~

The command prints a private URL and opens your browser. Keep the terminal running. Press Ctrl+C to stop the server. Use --no-browser to print the URL without opening a browser and --port 0 to choose an available port.

The dashboard shows the supplied configuration, recent audit events, stored task and approval metadata, and a synthetic Security Lab. Refresh reloads local audit and database views. Restart the dashboard to load changes to the gateway configuration. It does not start the gateway or prove live mediation.

## Coverage

To inspect a Codex configuration, supply both paths explicitly.

~~~powershell
uv run --locked myshield ui --config examples/gateway.json --client-config "$HOME/.codex/config.toml" --gateway-executable "$PWD/.venv/Scripts/myshield.exe"
~~~

Coverage describes declarations in that file. Other Codex configuration layers and direct client tools remain outside this view.

## Security boundary

The server binds to 127.0.0.1. A random token authenticates API requests. The URL fragment contains the token, so keep the terminal output private. The browser removes the fragment from the address bar and keeps the token in tab session storage for refreshes. Close the tab when finished.

The server validates Host and Origin headers and sends a restrictive content security policy. It has no configuration, task or approval mutation endpoints. Continue using the trusted CLI for changes. The lab endpoint runs only built-in synthetic scenarios.

This local interface assumes a trusted OS account and browser. Processes with access to the account, browser extensions or a copied token can access the dashboard. Do not expose it through a proxy or tunnel. Audit metadata can still be sensitive.

## Frontend development

The built assets are included in the Python package. Node.js is needed only to rebuild the frontend.

~~~powershell
npm ci --prefix web
npm run build --prefix web
npm audit --prefix web --audit-level=high
~~~

Commit the generated files under src/myshield/web/static with the source and lockfile. CI rebuilds and checks them.

## Audit browsing

Data flow supports local search and decision filtering across the latest 100 correlated events. The dashboard reads at most 2 MiB and 5,000 recent audit lines. A notice indicates when the window is limited. An incomplete trailing write is skipped until a later refresh. Older records remain in the audit file.
