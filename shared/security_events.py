from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class SecurityEvent:
    time: float
    component: str          # "gateway", "door_ecu", ...
    test_id: str
    vehicle_id: str
    action: str
    outcome: str            # "accepted" | "rejected"
    reason: str             # never include tokens or secrets


class EventSink(Protocol):
    def emit(self, event: SecurityEvent) -> None: ...


class ListSink:
    """Local sink for tests; Member 6 supplies the dashboard sink."""
    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []

    def emit(self, event: SecurityEvent) -> None:
        self.events.append(event)

    def by_outcome(self, outcome: str) -> list[SecurityEvent]:
        return [e for e in self.events if e.outcome == outcome]
