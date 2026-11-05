from dataclasses import dataclass
from collections import Counter
from shared.can_frame import CanFrame
from shared.security_events import EventSink
from .node import CanNode
from .sim_clock import SimClock


@dataclass(frozen=True)
class Decision:
    allowed: bool
    target_segment: str | None
    reason: str


class RoutingPolicy:
    def __init__(self, rules: dict) -> None: ...

    @classmethod
    def load(cls, path: str) -> "RoutingPolicy": ...

    def decide(self, arb_id: int, from_segment: str) -> Decision:
        """Default deny: unknown (segment, ID) pairs are dropped."""
        ...


class CentralGateway(CanNode):
    def __init__(self, policy: RoutingPolicy, segments: dict[str, "CanSegment"],
                 sink: EventSink, clock: SimClock, vehicle_id: str) -> None: ...

    def on_frame(self, frame: CanFrame) -> None: ...

    def route(self, frame: CanFrame, from_segment: str) -> None:
        """Ask policy; forward to target segment or drop and emit event."""
        ...

    def stats(self) -> Counter:
        """Counts keyed by (from_segment, arb_id, 'forwarded' | 'dropped')."""
        ...