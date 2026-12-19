# Local validation and release gates

## Run on Windows

From the repository root with uv installed.

~~~powershell
uv sync --locked
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked pyright
uv run --locked pytest -q
uv run --locked python scripts/smoke.py
uv run --locked myshield lab
uv run --locked myshield lab inspect --repeats 100
uv build --no-sources
~~~

The smoke test starts a synthetic gateway in a temporary directory and checks an allowed call, a denied call and audit evidence. It leaves client configuration unchanged. Detector timings describe the synthetic samples on your machine.

## Review permissions

~~~powershell
uv run --locked myshield propose --config examples/gateway.json --document notes --ttl-seconds 3600
uv run --locked myshield lab compare --baseline examples/gateway.json --candidate examples/gateway.json
~~~

Proposals start the configured server. Review the tool implementation, schema, scope and expiry before copying any grant into trusted configuration. The proposal assumes the built-in read_document profile and never writes grants. Policy comparison uses fixed synthetic tools and resources and evaluates policy ceilings only. It does not exercise approvals, task state or live servers.

## Custom agents

Use the async context manager in myshield.client with a trusted configuration path. The client connects through a new gateway process. Use normal MCP list_tools and call_tool operations. See examples and setup in LOCAL_GATEWAY.md.

## Release gates

The local stdio prototype is suitable for synthetic validation. Before handling production data, validate deployment permissions, downstream behavior, OS isolation, failure recovery, and independent security review. The gateway covers routed calls only.

HTTP transport needs an approved authentication and network trust design. OS isolation needs a platform-specific enforcement choice and escape tests. Enterprise identities, centralized policy, hosting and licensing remain owner decisions. Windows and Linux CI exercise the local suite; a passing run cannot establish isolation.

Keep private configuration, keys, databases and audits outside the repository. Use a trusted local directory with restricted permissions. For rollback, stop the gateway, restore the reviewed package and configuration, then verify grants and task state before restarting. Existing in-flight operations may have unknown outcomes.

## Supply-chain checks

~~~powershell
uv audit --locked
uv run --locked python scripts/check_secrets.py
~~~

The dependency audit queries an advisory service for public package versions. The local secret scan checks selected credential shapes in tracked UTF-8 text files. It omits binary files and symlinks and cannot detect every secret. The pinned uv version in CI provides the experimental audit command.
