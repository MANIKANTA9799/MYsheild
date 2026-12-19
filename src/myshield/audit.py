"""Local metadata-only audit sink."""

import json
import os
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path


@dataclass(frozen=True, slots=True)
class AuditEvent:
    event_id: str
    session: str
    tool: str
    decision: str
    reason: str
    outcome: str
    timestamp: str
    task_id: str | None = None
    task_revision: int | None = None
    exposure: str | None = None


class AuditSink:
    def __init__(self, path: Path) -> None:
        self.path = path

    def record(
        self,
        *,
        event_id: str,
        session: str,
        tool: str,
        decision: str,
        reason: str,
        outcome: str,
        task_id: str | None = None,
        task_revision: int | None = None,
        exposure: str | None = None,
    ) -> None:
        event = AuditEvent(
            event_id,
            session,
            tool,
            decision,
            reason,
            outcome,
            datetime.now(UTC).isoformat(),
            task_id,
            task_revision,
            exposure,
        )
        data = {key: value for key, value in asdict(event).items() if value is not None}
        line = json.dumps(data, separators=(",", ":")) + "\n"
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())
