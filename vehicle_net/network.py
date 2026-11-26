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
        # Research extensions (install_extensions)
        self.secoc_senders: dict[int, SecOCSender] = {}
        self.can_auth = False
        self.body_ecu = None
        self.powertrain = None
        self.lighting = None
        self.vault = None
        self.vsm = None
        self.sentinel = None
        self.provenance = None
        self.periodic: list = []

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
                net.secoc_senders = {DOOR_CMD_ID: net.secoc_sender}
                net.ecu.secoc = SecOCReceiver(can_auth_key)
                net.can_auth = True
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

    def install_extensions(self, *, can_master_key: bytes | None = None, zero_trust: bool = False,
                           tamper_guard: bool = False, provenance=None,
                           vault_options: dict | None = None) -> "VehicleNetwork":
        """Add the extended vehicle (body/engine/lighting ECUs) and, in secured mode,
        the research defences. Call right after build().

        can_master_key  SecOC on every actuator command (door key = master key,
                        body/engine keys derived per ECU)
        zero_trust      Idea 1: only the in-vehicle VSM holds the SecOC keys and it acts
                        only on phone-signed messages; build() should use
                        routing_policy_zt.json so the TCU cannot address actuators
        tamper_guard    Idea 3: heartbeat-silence detection + active bus guard on 'body'
        provenance      Idea 2: a ProvenanceMonitor; a tap is attached to the actuator bus
        """
        from .actuators import BodyControlECU, LightingECU, PowertrainECU, derive_ecu_key
        from shared.can_frame import BODY_CMD_ID, ENGINE_CMD_ID, LIGHTING_HEARTBEAT_ID

        body = self.segment("body")
        self.body_ecu = BodyControlECU(self.vehicle_id, self.mode, self.clock, self.sink)
        self.body_ecu.attach(body)
        self.powertrain = PowertrainECU(self.vehicle_id, self.mode, self.clock, self.sink)
        self.powertrain.attach(body)
        self.lighting = LightingECU(self.clock)
        self.lighting.attach(body)
        self.periodic = [self.lighting, self.powertrain]
        secured = self.mode == SecurityMode.SECURED

        senders: dict[int, SecOCSender] = {}
        if secured and can_master_key is not None:
            keys = {DOOR_CMD_ID: can_master_key,
                    BODY_CMD_ID: derive_ecu_key(can_master_key, "body_ecu"),
                    ENGINE_CMD_ID: derive_ecu_key(can_master_key, "powertrain_ecu")}
            self.ecu.secoc = SecOCReceiver(keys[DOOR_CMD_ID])
            self.body_ecu.secoc = SecOCReceiver(keys[BODY_CMD_ID])
            self.powertrain.secoc = SecOCReceiver(keys[ENGINE_CMD_ID])
            senders = {arb: SecOCSender(k) for arb, k in keys.items()}
            self.can_auth = True
            if zero_trust:  # the TCU gets no keys at all
                self.secoc_senders, self.secoc_sender = {}, None
            else:
                self.secoc_senders, self.secoc_sender = senders, senders[DOOR_CMD_ID]
        if self.ids is not None:
            self.ids.expect_auth = self.can_auth

        if secured and provenance is not None:
            self.provenance = provenance
            provenance.attach(body, self.vehicle_id, "body")
        if secured and tamper_guard:
            from vehicle_trust.tamper import TamperSentinel
            self.sentinel = TamperSentinel(self.vehicle_id, self.clock, self.sink)
            self.sentinel.trust("vsm")
            self.sentinel.watch(body, "body", LIGHTING_HEARTBEAT_ID, self.lighting.period_s, "lighting_ecu")
        if secured and zero_trust:
            from vehicle_trust.vault import OwnershipVault
            from vehicle_trust.vsm import VehicleSecurityModule
            self.vault = OwnershipVault(self.vehicle_id, self.clock, **(vault_options or {}))
            self.vsm = VehicleSecurityModule(self.vehicle_id, self.clock, self.sink, self.vault,
                                             senders, provenance=self.provenance, sentinel=self.sentinel)
            self.vsm.attach(body)
        self.tick()
        return self

    def tick(self) -> None:
        """Run time-driven behaviour up to clock.now(): heartbeats, remote-start
        timeout, silence detection, provenance timeouts."""
        now = self.clock.now()
        for node in self.periodic:
            node.tick(now)
        if self.sentinel is not None:
            self.sentinel.tick()
        if self.provenance is not None:
            self.provenance.sweep()

    def advance(self, seconds: float, step: float = 0.05) -> None:
        """Simulation only (SimClock): move time forward in small steps, ticking each step."""
        remaining = seconds
        while remaining > 1e-9:
            dt = min(step, remaining)
            self.clock.advance(dt)
            remaining -= dt
            self.tick()

    def tcu_send(self, frame: CanFrame, before_send=None) -> None:
        """Entry point Member 3's TCU calls: sends onto the telematics segment.
        before_send(frame) sees the exact bytes that go on the wire (provenance)."""
        telematics_seg = self.segment("telematics")
        sender = self.secoc_senders.get(frame.arb_id)
        if sender is not None and len(frame.data) == 3:
            frame = sender.protect(frame)
        if before_send is not None:
            before_send(frame)
        stamped_frame = frame.with_sender("tcu")
        telematics_seg.broadcast(stamped_frame, sender=None)
