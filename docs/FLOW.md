# Visual data flow

Generate a local HTML view from a MyShield audit file.

~~~powershell
uv run --locked myshield flow --audit path/to/audit.jsonl --html flow-report.html
~~~

The output must be a new file. Open it locally in a browser. The report contains metadata only, including tool names, decisions, reasons and correlation IDs. Store it privately.

## Interpretation

The latest audit record per session and event determines the displayed stage. A pending dispatch or unknown outcome remains uncertain. A response that passed checks may still fail to reach the client. Blocked responses can follow downstream side effects.

The reader accepts up to 2 MiB and 5,000 lines. The view shows the latest 200 calls. Session-start records are omitted. The report uses escaped text and contains no scripts or remote resources.

The view relies on the supplied audit file. It cannot prove audit integrity, downstream behavior or complete system coverage. An interrupted call may lack a final record.

Dispatch-intent records can include a task ID, revision and inferred session exposure. The view correlates these fields with the final event for the same session and event ID. Exposure is a conservative inference based on configured document IDs.
