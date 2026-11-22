"""Connect real Member 5 CAN/ECU simulation to Member 6 telemetry and Member 3's sink."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Callable

from shared.can_frame import DOOR_STATUS_ID, LOCK, UNLOCK, ORIGIN_CLOUD, door_command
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
                 adapter: TelemetryTestAdapter, network: VehicleNetwork):
        super().__init__("tcu_telemetry_receiver")
        self.vehicle_id, self.publisher, self.adapter, self.network = (
            vehicle_id, publisher, adapter, network
        )

    def publish_snapshot(self, door: str | None = None):
        if door is None:
            door = self.network.ecu.state.value
        # Member 5 supplies door state + speed. Battery is a labelled simulated value.
        speed = self.network.speed_sender.speed_kph
        return self.adapter.forward(self.publisher.publish(door, battery=85, speed_kph=speed))

    def on_frame(self, frame):
        if frame.arb_id == DOOR_STATUS_ID and len(frame.data) == 1:
            if frame.data[0] in (1, 2):
                self.publish_snapshot("locked" if frame.data[0] == 1 else "unlocked")


class VehicleTelemetryBridge:
    """Drop-in callable sink for both cloud_api.gateway_stub and real TCU gateway.

    Keeps the existing cloud API's ECU-related tests working, but sends commands
    through Member 5's actual VehicleNetwork instead of a separate fake ECU.
    """
    def __init__(self, vehicle_ids, secure: bool, clock: Callable[[], float],
                 sink: EventSink, publishers: Mapping[str, TelemetryPublisher],
                 adapter: TelemetryTestAdapter):
        mode = SecurityMode.SECURED if secure else SecurityMode.VULNERABLE
        self.networks = {}
        self.receivers = {}
        self.frames: list[dict] = []
        for vid in vehicle_ids:
            network = VehicleNetwork.build(vid, mode, _LiveClock(clock), sink)
            receiver = _CanStatusReceiver(vid, publishers[vid], adapter, network)
            receiver.attach(network.segment("telematics"))
            self.networks[vid], self.receivers[vid] = network, receiver
            receiver.publish_snapshot()  # initial verified LOCKED status

    def __call__(self, frame: dict):
        vid, action = frame["vehicle_id"], frame["action"]
        if vid not in self.networks or action not in ("lock", "unlock"):
            raise ValueError("Unknown simulated vehicle or action")
        network = self.networks[vid]
        # Normal demo is parked. The independent Member 5 tests cover moving.
        network.speed_sender.broadcast()
        network.tcu_send(door_command(UNLOCK if action == "unlock" else LOCK, ORIGIN_CLOUD))
        self.frames.append(dict(frame))

    @property
    def states(self) -> dict[str, str]:
        return {vid: net.ecu.state.value for vid, net in self.networks.items()}

    @property
    def execution_count(self) -> int:
        return sum(net.ecu.execution_count for net in self.networks.values())
