# Security Lab

Run the offline synthetic regression suite from the repository root.

~~~powershell
uv run --locked myshield lab
~~~

The JSON report includes each scenario, observed audit reason, dispatch count and error result. The command exits with status 1 when an expectation fails. The suite checks authorized reads, scope denial, unknown tools, invalid resources, credential blocking and definition drift.

## Boundaries

The runner calls the gateway in process with a synthetic registry, client and memory audit sink. It does not start external servers, read client configuration or modify local state. The report excludes request and response values.

This suite checks gateway behavior under the supplied fixtures. It cannot establish real downstream behavior, transport security, operating system isolation or production audit durability. The stdio integration tests cover additional protocol behavior.

## Policy comparison and inspection evaluation

~~~powershell
uv run --locked myshield lab compare --baseline examples/gateway.json --candidate examples/gateway.json
uv run --locked myshield lab inspect --repeats 100
~~~

Comparison uses fixed synthetic fixtures and policy ceilings only. Inspection evaluation reports confusion counts on a small labeled synthetic sample set and local p50 and p95 timings. These results cannot establish real-world detector accuracy.
