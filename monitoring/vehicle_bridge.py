"""Connect real Member 5 CAN/ECU simulation to Member 6 telemetry and Member 3's sink."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Callable

from shared.can_frame import (
    DOOR_STATUS_ID,
    LOCK,
    ORIGIN_CLOUD,
    ORIGIN_SMS,
    UNLOCK,
    door_command,
)
from shared.security_events import EventSink
from vehicle_net.modes import SecurityMode
from vehicle_net.network import VehicleNetwork
from vehicle_net.node import CanNode

from .telemetry_adapter import TelemetryTestAdapter
from .telemetry_validator import TelemetryPublisher


class _LiveClock:
    def __init__(self, clock: Callable[[], float]):
        self.clock = clock

    def now(self) -> float:
        return float(self.clock())


class _CanStatusReceiver(CanNode):
    """Receives the 0x2A1 door-status frame routed to the telematics segment."""
    def __init__(self, vehicle_id: str, publisher: TelemetryPublisher,
                 adapter: TelemetryTestAdapter, network: VehicleNetwork,
                 get_test_id: Callable[[], str] = lambda: ""):
        super().__init__("tcu_telemetry_receiver")
        self.vehicle_id, self.publisher, self.adapter, self.network = (
            vehicle_id, publisher, adapter, network
        )
        self._get_test_id = get_test_id

    def publish_snapshot(self, door: str | None = None, test_id: str | None = None):
        if door is None:
            door = self.network.ecu.state.value
        if test_id is None:
            test_id = self._get_test_id()
        # Member 5 supplies door state + speed. Battery is a labelled simulated value.
        speed = self.network.speed_sender.speed_kph
        return self.adapter.forward(
            self.publisher.publish(door, battery=85, speed_kph=speed),
            test_id=test_id,
        )

    def on_frame(self, frame):
        if frame.arb_id == DOOR_STATUS_ID and len(frame.data) == 1:
            if frame.data[0] in (1, 2):
                self.publish_snapshot("locked" if frame.data[0] == 1 else "unlocked")


class VehicleTelemetryBridge:
    """Sole live handoff from Member 3's TCU gateway to Member 5's VehicleNetwork.

    Translates validated TCU command dicts into Member 5 classical CAN frames
    (0x2A0; in secured mode with CAN auth the TCU adds a SecOC MAC + freshness) and calls VehicleNetwork.tcu_send.
    """
    def __init__(self, vehicle_ids, secure: bool, clock: Callable[[], float],
                 sink: EventSink, publishers: Mapping[str, TelemetryPublisher],
                 adapter: TelemetryTestAdapter,
                 can_keys: Mapping[str, bytes] | None = None, ids: bool = False):
        mode = SecurityMode.SECURED if secure else SecurityMode.VULNERABLE
        self.networks = {}
        self.receivers = {}
        self.frames: list[dict] = []
        self._active_test_id: dict[str, str] = {}
        self._skip_next_speed_broadcast: dict[str, bool] = {}
        for vid in vehicle_ids:
            network = VehicleNetwork.build(
                vid, mode, _LiveClock(clock), sink,
                can_auth_key=(can_keys or {}).get(vid), ids=ids,
            )
            receiver = _CanStatusReceiver(
                vid, publishers[vid], adapter, network,
                get_test_id=lambda v=vid: self._active_test_id.get(v, ""),
            )
            receiver.attach(network.segment("telematics"))
            self.networks[vid], self.receivers[vid] = network, receiver
            receiver.publish_snapshot()  # initial verified LOCKED status

    def set_speed(self, vehicle_id: str, kph: int, broadcast: bool = True) -> None:
        """Set vehicle speed on the body SpeedSender (and optionally broadcast 0x1F0)."""
        if vehicle_id not in self.networks:
            raise ValueError(f"Unknown simulated vehicle: {vehicle_id}")
        network = self.networks[vehicle_id]
        network.speed_sender.set_speed(kph)
        if broadcast:
            network.speed_sender.broadcast()

    def skip_next_speed_broadcast(self, vehicle_id: str) -> None:
        """Skip pre-send current-speed rebroadcast once (for explicit staleness tests)."""
        self._skip_next_speed_broadcast[vehicle_id] = True

    def active_test_id(self, vehicle_id: str) -> str:
        return self._active_test_id.get(vehicle_id, "")

    def __call__(self, frame: dict):
        vid, action = frame["vehicle_id"], frame["action"]
        if vid not in self.networks or action not in ("lock", "unlock"):
            raise ValueError("Unknown simulated vehicle or action")
        network = self.networks[vid]
        trace = dict(frame.get("trace") or {})
        test_id = str(trace.get("test_id", ""))
        origin = ORIGIN_SMS if frame.get("source") == "sms" else ORIGIN_CLOUD

        skip = bool(frame.get("skip_speed_broadcast", False)) or self._skip_next_speed_broadcast.pop(vid, False)
        if not skip:
            network.speed_sender.broadcast()

        prev = self._active_test_id.get(vid, "")
        self._active_test_id[vid] = test_id
        try:
            network.tcu_send(door_command(UNLOCK if action == "unlock" else LOCK, origin, trace=trace))
        finally:
            self._active_test_id[vid] = prev
        self.frames.append(dict(frame))

    @property
    def states(self) -> dict[str, str]:
        return {vid: net.ecu.state.value for vid, net in self.networks.items()}

    @property
    def execution_count(self) -> int:
        return sum(net.ecu.execution_count for net in self.networks.values())
