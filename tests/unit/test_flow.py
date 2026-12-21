import json
from pathlib import Path

import pytest

from myshield.flow.cli import main
from myshield.flow.report import FlowEvent, read_events, render_flow, stages


def write_events(path: Path, outcomes: list[str]) -> None:
    records = [
        {
            "event_id": "event-1",
            "session": "session-1",
            "tool": "demo__read_document",
            "decision": "allow",
            "reason": "allowed",
            "outcome": outcome,
        }
        for outcome in outcomes
    ]
    path.write_text("\n".join(json.dumps(record) for record in records), encoding="utf-8")


def test_flow_uses_latest_record_and_preserves_uncertainty(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    write_events(audit, ["dispatch_pending", "unknown"])
    events = read_events(audit)
    assert len(events) == 1
    assert stages(events[0]) == ("Dispatch uncertain", "Outcome unknown")
    write_events(audit, ["dispatch_pending", "not_dispatched"])
    assert stages(read_events(audit)[0]) == ("Not dispatched", "No downstream response")
    write_events(audit, ["dispatch_pending", "response_rejected"])
    assert stages(read_events(audit)[0]) == ("Response observed", "Response blocked")


def test_flow_escapes_metadata_and_limits_display() -> None:
    event = FlowEvent("id", "session", "<script>", "allow", "<img>", "completed")
    html = render_flow([event] * 201)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "&lt;img&gt;" in html
    assert html.count("<article>") == 200


def test_flow_cli_refuses_overwrite_and_invalid_input(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    report = tmp_path / "report.html"
    write_events(audit, ["completed"])
    args = ["--audit", str(audit), "--html", str(report)]
    main(args)
    original = report.read_text(encoding="utf-8")
    with pytest.raises(SystemExit):
        main(args)
    assert report.read_text(encoding="utf-8") == original
    audit.write_text('{"tool":"bad"}', encoding="utf-8")
    with pytest.raises(ValueError):
        read_events(audit)


def test_flow_rejects_oversized_input(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    audit.write_bytes(b"x" * 2_097_153)
    with pytest.raises(ValueError):
        read_events(audit)


def test_flow_preserves_task_and_inferred_exposure(tmp_path: Path) -> None:
    from myshield.audit import AuditSink

    audit = tmp_path / "audit.jsonl"
    sink = AuditSink(audit)
    sink.record(
        event_id="event-1",
        session="session-1",
        tool="demo__read_document",
        decision="allow",
        reason="allowed",
        outcome="dispatch_pending",
        task_id="task-1",
        task_revision=2,
        exposure="potential_sensitive",
    )
    sink.record(
        event_id="event-1",
        session="session-1",
        tool="demo__read_document",
        decision="allow",
        reason="upstream_response",
        outcome="completed",
    )
    event = read_events(audit)[0]
    assert event.task_id == "task-1"
    assert event.task_revision == 2
    assert event.exposure == "potential_sensitive"
    assert "Inferred exposure" in render_flow([event])


def test_recent_reader_handles_large_logs_and_partial_writes(tmp_path: Path) -> None:
    from myshield.flow.report import read_recent_events

    audit = tmp_path / "audit.jsonl"
    record = {
        "event_id": "event-1",
        "session": "session-1",
        "tool": "demo__read_document",
        "decision": "allow",
        "reason": "allowed",
        "outcome": "completed",
    }
    # The tail begins inside a multibyte character and must discard the partial line.
    audit.write_bytes(
        ("é" * 1_100_000 + "\n" + json.dumps(record) + "\n" + '{"partial":').encode("utf-8")
    )
    events, limited = read_recent_events(audit)
    assert limited
    assert len(events) == 1 and events[0].event_id == "event-1"
    with pytest.raises(ValueError):
        read_events(audit)


def test_recent_reader_bounds_record_count(tmp_path: Path) -> None:
    from myshield.flow.report import read_recent_events

    audit = tmp_path / "audit.jsonl"
    record = {
        "event_id": "event-1",
        "session": "session-1",
        "tool": "demo__read_document",
        "decision": "allow",
        "reason": "allowed",
        "outcome": "completed",
    }
    audit.write_text((json.dumps(record) + "\n") * 5001, encoding="utf-8")
    events, limited = read_recent_events(audit)
    assert limited and len(events) == 1
