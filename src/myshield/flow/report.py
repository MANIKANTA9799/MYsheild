"""Bounded audit reading and self-contained data-flow rendering."""

import json
import re
from dataclasses import dataclass, replace
from html import escape
from pathlib import Path
from typing import cast

_TOKEN = re.compile(r"[A-Za-z0-9_.:-]{1,160}")


@dataclass(frozen=True, slots=True)
class FlowEvent:
    event_id: str
    session: str
    tool: str
    decision: str
    reason: str
    outcome: str
    task_id: str | None = None
    task_revision: int | None = None
    exposure: str | None = None


def read_events(path: Path) -> list[FlowEvent]:
    with path.open("rb") as source:
        content = source.read(2_097_153)
    if len(content) > 2_097_152:
        raise ValueError("Audit exceeds size limit")
    lines = content.decode("utf-8").splitlines()
    if len(lines) > 5000:
        raise ValueError("Audit exceeds record limit")
    return parse_events(lines)


def parse_events(lines: list[str]) -> list[FlowEvent]:
    events: dict[tuple[str, str], FlowEvent] = {}
    for line in lines:
        if not line.strip():
            continue
        raw: object = json.loads(line)
        if not isinstance(raw, dict):
            raise ValueError("Invalid audit record")
        record = cast(dict[str, object], raw)
        fields = ("event_id", "session", "tool", "decision", "reason", "outcome")
        values: list[str] = []
        for field in fields:
            value = record.get(field)
            if not isinstance(value, str) or not _TOKEN.fullmatch(value):
                raise ValueError("Invalid audit field")
            values.append(value)
        task_id = record.get("task_id")
        revision = record.get("task_revision")
        exposure = record.get("exposure")
        if task_id is not None and (not isinstance(task_id, str) or not _TOKEN.fullmatch(task_id)):
            raise ValueError("Invalid task ID")
        if revision is not None and (type(revision) is not int or revision < 1):
            raise ValueError("Invalid task revision")
        if exposure is not None and exposure not in (
            "potential_sensitive",
            "session_previously_exposed",
            "unclassified",
        ):
            raise ValueError("Invalid exposure")
        event = FlowEvent(values[0], values[1], values[2], values[3], values[4], values[5])
        event = replace(event, task_id=task_id, task_revision=revision, exposure=exposure)
        if event.tool == "gateway" and event.reason == "session_started":
            continue
        key = (event.session, event.event_id)
        # Keep the latest record for each call, in order of its last appearance.
        previous = events.pop(key, None)
        if previous is not None:
            event = replace(
                event,
                task_id=event.task_id or previous.task_id,
                task_revision=event.task_revision or previous.task_revision,
                exposure=event.exposure or previous.exposure,
            )
        events[key] = event
    return list(events.values())


def read_recent_events(path: Path) -> tuple[list[FlowEvent], bool]:
    """Read a bounded tail of a growing audit file for the dashboard."""
    limit = 2_097_152
    with path.open("rb") as source:
        source.seek(0, 2)
        size = source.tell()
        start = max(0, size - limit)
        source.seek(max(0, start - 1))
        preceding = source.read(1) if start else b"\n"
        content = source.read(size - start)
    limited = start > 0 or len(content) != size - start
    if start and preceding != b"\n":
        _, separator, content = content.partition(b"\n")
        if not separator:
            return [], True
    if content and not content.endswith(b"\n"):
        content = content.rpartition(b"\n")[0]
        limited = True
    lines = content.splitlines()
    if len(lines) > 5000:
        lines = lines[-5000:]
        limited = True
    decoded = [line.decode("utf-8") for line in lines]
    return parse_events(decoded), limited


def stages(event: FlowEvent) -> tuple[str, str]:
    if event.outcome == "not_dispatched":
        return "Not dispatched", "No downstream response"
    if event.outcome in {"completed", "upstream_error", "response_rejected"}:
        return "Response observed", (
            "Response blocked" if event.outcome == "response_rejected" else "Response passed checks"
        )
    if event.outcome in {"dispatch_pending", "unknown"}:
        return "Dispatch uncertain", "Outcome unknown"
    return "Unverified", "Outcome unverified"


def render_flow(events: list[FlowEvent]) -> str:
    cards: list[str] = []
    for event in reversed(events[-200:]):
        downstream, response = stages(event)
        context = ""
        if event.task_id:
            context += f"<p>Task {escape(event.task_id)} · Revision {event.task_revision}</p>"
        if event.exposure:
            context += f"<p>Inferred exposure at dispatch intent · {escape(event.exposure)}</p>"
        cards.append(
            "<article>"
            f"<h2>{escape(event.tool)}</h2>"
            f"<p>Decision {escape(event.decision)} · {escape(event.reason)}</p>"
            f"{context}<ol class='flow'>"
            "<li>Client request</li><li>Gateway</li>"
            f"<li>{escape(downstream)}</li><li>{escape(response)}</li></ol>"
            f"<small>Session {escape(event.session)} · Event {escape(event.event_id)}</small>"
            "</article>"
        )
    body = "".join(cards) or "<p>No audit events found.</p>"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>MyShield data flow</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 65rem; margin: 2rem auto; padding: 0 1rem;
color: #172033; background: #f6f8fb; }}
article {{ background: white; border: 1px solid #cbd5e1; border-radius: .5rem;
padding: 1rem; margin: 1rem 0; overflow-wrap: anywhere; }}
.flow {{ display: flex; flex-wrap: wrap; gap: .75rem; padding: 0; list-style: none; }}
.flow li {{ background: #e2e8f0; border-radius: .4rem; padding: .6rem; }}
small {{ color: #475569; }}
</style>
</head>
<body><main>
<h1>MyShield data flow</h1>
<p>Latest audit state per event. Showing up to 200 events. Dispatch uncertainty can persist
after a failure or an interrupted call.</p>
{body}
</main></body>
</html>
"""
