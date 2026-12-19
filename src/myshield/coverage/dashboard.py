"""Self-contained, read-only HTML view of a coverage inventory."""

from collections import Counter
from html import escape

from myshield.coverage.inventory import CoverageState, Route


def render_dashboard(routes: list[Route]) -> str:
    counts = Counter(route.state for route in routes)
    cards = "".join(
        f"<li><strong>{counts[state]}</strong> {escape(state.value.replace('_', ' '))}</li>"
        for state in CoverageState
    )
    rows = "".join(
        "<tr>"
        f"<th scope='row'>{escape(route.name)}</th>"
        f"<td>{escape(route.state.value)}</td><td>{escape(route.reason)}</td>"
        "</tr>"
        for route in routes
    )
    if not rows:
        rows = "<tr><td colspan='3'>No MCP servers declared in this file.</td></tr>"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>MyShield coverage</title>
<style>
body {{
  font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 60rem;
  padding: 0 1rem; color: #172033; background: #f6f8fb;
}}
h1, h2 {{ line-height: 1.2; }}
ul {{ display: flex; flex-wrap: wrap; gap: .75rem; padding: 0; list-style: none; }}
li, section {{ background: white; border: 1px solid #cbd5e1; border-radius: .5rem; padding: 1rem; }}
li strong {{ display: block; font-size: 1.5rem; }}
table {{ width: 100%; border-collapse: collapse; text-align: left; overflow-wrap: anywhere; }}
th, td {{ padding: .65rem; border-bottom: 1px solid #cbd5e1; }}
</style>
</head>
<body>
<main>
<h1>MyShield coverage</h1>
<p>Configuration inventory for one supplied file.
Runtime mediation requires separate verification.</p>
<ul aria-label="Coverage state counts">{cards}</ul>
<section>
<h2>Declared routes</h2>
<table>
<thead><tr><th scope="col">Server</th><th scope="col">State</th>
<th scope="col">Reason</th></tr></thead>
<tbody>{rows}</tbody>
</table>
</section>
<p>Review direct routes and configure a gateway where appropriate.
Other configuration layers and client tools may be outside this report.</p>
</main>
</body>
</html>
"""
