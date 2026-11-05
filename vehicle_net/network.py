from shared.security_events import EventSink
from .modes import SecurityMode
from .sim_clock import SimClock


class VehicleNetwork:
    def __init__(self, vehicle_id: str, mode: SecurityMode,
                 clock: SimClock, sink: EventSink) -> None:
        self.vehicle_id = vehicle_id
        self.mode = mode
        self.segments: dict[str, "CanSegment"] = {}
        self.gateway: "CentralGateway | None" = None
        self.ecu: "DoorLockECU | None" = None
        self.speed_sender: "SpeedSender | None" = None

    @classmethod
    def build(cls, vehicle_id: str, mode: SecurityMode,
              clock: SimClock, sink: EventSink,
              policy_path: str = "vehicle_net/routing_policy.json") -> "VehicleNetwork":
        """SECURED: three segments + gateway.
        VULNERABLE: one flat segment, every node attached to it."""
        ...

    def segment(self, name: str) -> "CanSegment":
        """In vulnerable mode, every name maps to the single flat segment,
        so callers can use the same code in both modes."""
        ...

    def tcu_send(self, frame: "CanFrame") -> None:
        """Entry point Member 3's TCU calls: sends onto the telematics segment."""
        ...