from shared.can_frame import CanFrame
from shared.security_events import EventSink
from .modes import SecurityMode
from .sim_clock import SimClock
from .segment import CanSegment
from .door_ecu import DoorLockECU
from .speed_sender import SpeedSender
from .gateway import CentralGateway, RoutingPolicy


class VehicleNetwork:
    def __init__(self, vehicle_id: str, mode: SecurityMode,
                 clock: SimClock, sink: EventSink) -> None:
        self.vehicle_id = vehicle_id
        self.mode = mode
        self.clock = clock
        self.sink = sink
        self.segments: dict[str, CanSegment] = {}
        self.gateway: CentralGateway | None = None
        self.ecu: DoorLockECU | None = None
        self.speed_sender: SpeedSender | None = None

    @classmethod
    def build(cls, vehicle_id: str, mode: SecurityMode,
              clock: SimClock, sink: EventSink,
              policy_path: str = "vehicle_net/routing_policy.json") -> "VehicleNetwork":
        """SECURED: three segments + gateway.
        VULNERABLE: one flat segment, every node attached to it."""
        net = cls(vehicle_id, mode, clock, sink)
        if mode == SecurityMode.VULNERABLE:
            flat_seg = CanSegment("flat")
            net.speed_sender = SpeedSender(clock)
            net.speed_sender.attach(flat_seg)
            net.ecu = DoorLockECU(vehicle_id, mode, clock, sink)
            net.ecu.attach(flat_seg)
            net.segments = {
                "flat": flat_seg,
                "telematics": flat_seg,
                "diagnostic": flat_seg,
                "body": flat_seg,
            }
            net.gateway = None
            return net
        else:
            net.segments = {
                "telematics": CanSegment("telematics"),
                "diagnostic": CanSegment("diagnostic"),
                "body": CanSegment("body"),
            }
            policy = RoutingPolicy.load(policy_path)
            net.gateway = CentralGateway(policy, net.segments, sink, clock, vehicle_id)

            net.speed_sender = SpeedSender(clock)
            net.speed_sender.attach(net.segments["body"])

            net.ecu = DoorLockECU(vehicle_id, mode, clock, sink)
            net.ecu.attach(net.segments["body"])
            return net

    def segment(self, name: str) -> CanSegment:
        """In vulnerable mode, every name maps to the single flat segment,
        so callers can use the same code in both modes."""
        if self.mode == SecurityMode.VULNERABLE:
            return self.segments["flat"]
        return self.segments[name]

    def tcu_send(self, frame: CanFrame) -> None:
        """Entry point Member 3's TCU calls: sends onto the telematics segment."""
        telematics_seg = self.segment("telematics")
        stamped_frame = frame.with_sender("tcu")
        telematics_seg.broadcast(stamped_frame, sender=None)
