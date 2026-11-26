from pathlib import Path

from shared.can_frame import CanFrame
from shared.security_events import EventSink
from .modes import SecurityMode
from .sim_clock import SimClock
from .segment import CanSegment
from .door_ecu import DoorLockECU
from .speed_sender import SpeedSender
from .gateway import CentralGateway, RoutingPolicy
from .secoc import SecOCReceiver, SecOCSender
from shared.can_frame import DOOR_CMD_ID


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
        self.secoc_sender: SecOCSender | None = None
        self.ids = None

    @classmethod
    def build(cls, vehicle_id: str, mode: SecurityMode,
              clock: SimClock, sink: EventSink,
              policy_path: str = "vehicle_net/routing_policy.json",
              can_auth_key: bytes | None = None,
              ids: bool = False) -> "VehicleNetwork":
        """SECURED: three segments + gateway.
        VULNERABLE: one flat segment, every node attached to it.

        can_auth_key (secured only): the TCU signs door commands and the door
        ECU rejects any 0x2A0 frame without a valid MAC and fresh counter.
        ids (secured only): attach a passive CAN intrusion detector to every segment."""
        net = cls(vehicle_id, mode, clock, sink)
        # Relative policy paths used to work only when started from the repo root.
        pp = Path(policy_path)
        if not pp.is_absolute() and not pp.exists():
            policy_path = str(Path(__file__).resolve().parent.parent / pp)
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

            if can_auth_key is not None:
                net.secoc_sender = SecOCSender(can_auth_key)
                net.ecu.secoc = SecOCReceiver(can_auth_key)
            if ids:
                from .can_ids import CanIDS
                net.ids = CanIDS.for_network(net, policy_path)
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
        if self.secoc_sender is not None and frame.arb_id == DOOR_CMD_ID:
            frame = self.secoc_sender.protect(frame)
        stamped_frame = frame.with_sender("tcu")
        telematics_seg.broadcast(stamped_frame, sender=None)
