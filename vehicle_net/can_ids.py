"""Passive CAN intrusion detection system (IDS).

The gateway and the ECU *prevent* attacks; the IDS *detects* suspicious bus
activity and reports it to the shared event journal (Member 6's dashboard),
including attacks that were blocked and ones no other layer would notice.

One passive sensor listens on each segment (it never transmits). Rules:

  unexpected_id           an arbitration ID that the routing policy never allows
                          on this segment (e.g. anything on the diagnostic bus)
  rate_anomaly            more frames of one ID per second than its normal budget
                          (flooding / denial of service, brute-forcing a MAC)
  unauthenticated_cmd     an actuator command (0x2A0/0x2B0/0x2C0) without the 8-byte SecOC
                          format while CAN authentication is enabled
  unlock_while_moving     an unlock command seen while the last speed frame on
                          that segment reported the vehicle moving

Alerts for the same (rule, segment, ID) are rate-limited to one per window so a
flood does not flood the dashboard too.
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import TYPE_CHECKING

from shared.can_frame import ACTUATOR_IDS, DOOR_CMD_ID, SECURE_MSG_TP_ID, SPEED_ID, UNLOCK, CanFrame
from shared.security_events import EventSink, SecurityEvent

from .node import CanNode
from .secoc import SECURED_LEN

if TYPE_CHECKING:
    from .network import VehicleNetwork

# CAN-TP carries ~80 frames per signed message, so it gets a larger budget.
DEFAULT_RATE_LIMITS = {DOOR_CMD_ID: 10, SPEED_ID: 50, SECURE_MSG_TP_ID: 400}
DEFAULT_RATE_LIMIT = 20


class _Sensor(CanNode):
    def __init__(self, ids: "CanIDS", segment_name: str) -> None:
        super().__init__(f"ids_sensor_{segment_name}")
        self._ids = ids
        self.segment_name = segment_name

    def on_frame(self, frame: CanFrame) -> None:
        self._ids.inspect(frame, self.segment_name)

    def send(self, frame: CanFrame) -> None:  # passive: never transmits
        raise RuntimeError("IDS sensors are receive-only")


class CanIDS:
    def __init__(self, vehicle_id: str, expected_ids: dict[str, set[int]], clock,
                 sink: EventSink, *, expect_auth: bool = False, window_s: float = 1.0,
                 rate_limits: dict[int, int] | None = None,
                 default_rate_limit: int = DEFAULT_RATE_LIMIT) -> None:
        self.vehicle_id = vehicle_id
        self.expected_ids = {seg: set(ids) for seg, ids in expected_ids.items()}
        self.clock, self.sink = clock, sink
        self.expect_auth = expect_auth
        self.window_s = window_s
        self.rate_limits = dict(DEFAULT_RATE_LIMITS if rate_limits is None else rate_limits)
        self.default_rate_limit = default_rate_limit
        self.alerts: list[SecurityEvent] = []
        self.frames_seen = 0
        self._recent: dict[tuple[str, int], deque[float]] = defaultdict(deque)
        self._last_alert: dict[tuple[str, str, int], float] = {}
        self._speed: dict[str, int] = {}
        self.sensors: dict[str, _Sensor] = {}

    @classmethod
    def for_network(cls, net: "VehicleNetwork", policy_path: str, **kw) -> "CanIDS":
        from .gateway import RoutingPolicy
        expected = RoutingPolicy.load(policy_path).expected_ids()
        ids = cls(net.vehicle_id, expected, net.clock, net.sink,
                  expect_auth=net.secoc_sender is not None, **kw)
        for seg_name in expected:
            ids.attach(net.segments[seg_name], seg_name)
        return ids

    def attach(self, segment, segment_name: str) -> None:
        sensor = _Sensor(self, segment_name)
        sensor.attach(segment)
        self.sensors[segment_name] = sensor

    # --- detection -------------------------------------------------------
    def inspect(self, frame: CanFrame, segment: str) -> None:
        self.frames_seen += 1
        now = self.clock.now()
        arb = frame.arb_id

        if arb not in self.expected_ids.get(segment, set()):
            self._alert("unexpected_id", segment, frame, now)

        q = self._recent[(segment, arb)]
        q.append(now)
        while q and now - q[0] > self.window_s:
            q.popleft()
        if len(q) > self.rate_limits.get(arb, self.default_rate_limit):
            self._alert("rate_anomaly", segment, frame, now)

        if arb == SPEED_ID and frame.data:
            self._speed[segment] = frame.data[0]
        elif arb in ACTUATOR_IDS:
            if self.expect_auth and len(frame.data) != SECURED_LEN:
                self._alert("unauthenticated_cmd", segment, frame, now)
            if (arb == DOOR_CMD_ID and frame.data and frame.data[0] == UNLOCK
                    and self._speed.get(segment, 0) > 0):
                self._alert("unlock_while_moving", segment, frame, now)

    def _alert(self, rule: str, segment: str, frame: CanFrame, now: float) -> None:
        key = (rule, segment, frame.arb_id)
        last = self._last_alert.get(key)
        if last is not None and now - last < self.window_s:
            return
        self._last_alert[key] = now
        test_id = frame.trace.get("test_id", "") if isinstance(frame.trace, dict) else ""
        event = SecurityEvent(
            time=now,
            component="can_ids",
            test_id=test_id,
            vehicle_id=self.vehicle_id,
            action=f"{segment}:{hex(frame.arb_id)}",
            outcome="alert",
            reason=rule,
        )
        self.alerts.append(event)
        self.sink.emit(event)

    def alert_reasons(self) -> list[str]:
        return [a.reason for a in self.alerts]
