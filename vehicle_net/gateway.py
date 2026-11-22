import json
from dataclasses import dataclass
from collections import Counter
from typing import TYPE_CHECKING
from shared.can_frame import CanFrame
from shared.security_events import EventSink, SecurityEvent
from .node import CanNode
from .sim_clock import SimClock

if TYPE_CHECKING:
    from .segment import CanSegment


@dataclass(frozen=True)
class Decision:
    allowed: bool
    target_segment: str | None
    reason: str


class RoutingPolicy:
    def __init__(self, rules: dict[tuple[str, int], str], segments: set[str]) -> None:
        self._rules = rules
        self._segments = segments

    @classmethod
    def load(cls, path: str) -> "RoutingPolicy":
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        segments = set(data.get("segments", []))
        rules: dict[tuple[str, int], str] = {}
        for r in data.get("rules", []):
            src = r.get("from")
            dst = r.get("to")
            if src not in segments or dst not in segments:
                raise ValueError(f"Rule references undeclared segment: {src} -> {dst}")
            raw_id = r.get("arb_id")
            try:
                arb_id = int(raw_id, 16) if isinstance(raw_id, str) else int(raw_id)
            except Exception as e:
                raise ValueError(f"Invalid arb_id in policy: {raw_id}") from e
            rules[(src, arb_id)] = dst

        return cls(rules, segments)

    def decide(self, arb_id: int, from_segment: str) -> Decision:
        """Default deny: unknown (segment, ID) pairs are dropped."""
        key = (from_segment, arb_id)
        if key in self._rules:
            return Decision(allowed=True, target_segment=self._rules[key], reason="allowed")
        return Decision(allowed=False, target_segment=None, reason="no_route")


class GatewayPort(CanNode):
    def __init__(self, gateway: "CentralGateway", segment_name: str) -> None:
        super().__init__(f"gateway_port_{segment_name}")
        self._gateway = gateway
        self.segment_name = segment_name

    def on_frame(self, frame: CanFrame) -> None:
        self._gateway.route(frame, self.segment_name)


class CentralGateway:
    def __init__(self, policy: RoutingPolicy, segments: dict[str, "CanSegment"],
                 sink: EventSink, clock: SimClock, vehicle_id: str) -> None:
        self._policy = policy
        self._segments = segments
        self._sink = sink
        self._clock = clock
        self._vehicle_id = vehicle_id
        self._stats: Counter = Counter()
        self._ports: dict[str, GatewayPort] = {}

        for seg_name, seg in segments.items():
            port = GatewayPort(self, seg_name)
            port.attach(seg)
            self._ports[seg_name] = port

    def route(self, frame: CanFrame, from_segment: str) -> None:
        """Ask policy; forward to target segment or drop and emit event."""
        decision = self._policy.decide(frame.arb_id, from_segment)
        test_id = frame.trace.get("test_id", "") if isinstance(frame.trace, dict) else ""
        action_str = f"route_{hex(frame.arb_id)}"

        if decision.allowed and decision.target_segment in self._segments:
            target_port = self._ports[decision.target_segment]
            target_seg = self._segments[decision.target_segment]
            target_seg.broadcast(frame, sender=target_port)
            self._stats[(from_segment, frame.arb_id, "forwarded")] += 1
            self._sink.emit(SecurityEvent(
                time=self._clock.now(),
                component="gateway",
                test_id=test_id,
                vehicle_id=self._vehicle_id,
                action=action_str,
                outcome="accepted",
                reason=decision.reason,
            ))
        else:
            self._stats[(from_segment, frame.arb_id, "dropped")] += 1
            self._sink.emit(SecurityEvent(
                time=self._clock.now(),
                component="gateway",
                test_id=test_id,
                vehicle_id=self._vehicle_id,
                action=action_str,
                outcome="rejected",
                reason=decision.reason,
            ))

    def stats(self) -> Counter:
        """Counts keyed by (from_segment, arb_id, 'forwarded' | 'dropped')."""
        return Counter(self._stats)
