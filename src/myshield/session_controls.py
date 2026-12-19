"""Per-gateway admission limits and conservative session exposure tracking."""

import time
from collections import deque
from collections.abc import Callable


class Admission:
    """Single-event-loop admission with no waiting queue."""

    def __init__(
        self,
        max_in_flight: int,
        max_per_minute: int,
        max_per_session: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_in_flight = max_in_flight
        self.max_per_minute = max_per_minute
        self.max_per_session = max_per_session
        self.clock = clock
        self.recent: deque[float] = deque()
        self.total = 0
        self.active = 0

    def enter(self) -> str | None:
        now = self.clock()
        while self.recent and self.recent[0] <= now - 60:
            self.recent.popleft()
        if self.active >= self.max_in_flight:
            return "concurrency_limit"
        if self.total >= self.max_per_session:
            return "session_budget"
        if len(self.recent) >= self.max_per_minute:
            return "rate_limit"
        self.active += 1
        self.total += 1
        self.recent.append(now)
        return None

    def leave(self) -> None:
        self.active -= 1


class SessionExposure:
    """Conservatively track possible exposure until the gateway session ends."""

    def __init__(self, sensitive_documents: set[str], egress_tools: set[str]) -> None:
        self.sensitive_documents = sensitive_documents
        self.egress_tools = egress_tools
        self.exposed = False

    def blocks(self, tool: str, document: str) -> bool:
        return tool in self.egress_tools and (self.exposed or document in self.sensitive_documents)

    def observe_dispatch(self, document: str) -> None:
        if document in self.sensitive_documents:
            self.exposed = True

    def classification(self, document: str) -> str:
        if document in self.sensitive_documents:
            return "potential_sensitive"
        if self.exposed:
            return "session_previously_exposed"
        return "unclassified"
