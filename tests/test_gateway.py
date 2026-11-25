import pytest
from shared.can_frame import CanFrame, DOOR_CMD_ID, DOOR_STATUS_ID, speed_frame, door_command, UNLOCK, ORIGIN_CLOUD
from shared.security_events import ListSink
from vehicle_net.sim_clock import SimClock
from vehicle_net.segment import CanSegment
from vehicle_net.node import CanNode
from vehicle_net.gateway import CentralGateway, RoutingPolicy
from attacks.rogue_node import RogueNode
from vehicle_net.door_ecu import DoorState


class _InjectNode(CanNode):
    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.received: list[CanFrame] = []

    def on_frame(self, frame: CanFrame) -> None:
        self.received.append(frame)


@pytest.fixture
def gateway_setup():
    clock = SimClock()
    sink = ListSink()
    policy = RoutingPolicy.load("vehicle_net/routing_policy.json")
    segments = {
        "telematics": CanSegment("telematics"),
        "diagnostic": CanSegment("diagnostic"),
        "body": CanSegment("body"),
    }
    gw = CentralGateway(policy, segments, sink, clock, "veh01")
    inject_tele = _InjectNode("inj_tele")
    inject_tele.attach(segments["telematics"])
    inject_diag = _InjectNode("inj_diag")
    inject_diag.attach(segments["diagnostic"])
    inject_body = _InjectNode("inj_body")
    inject_body.attach(segments["body"])
    return {
        "gw": gw,
        "segments": segments,
        "sink": sink,
        "tele": inject_tele,
        "diag": inject_diag,
        "body": inject_body,
    }


def test_gateway_forwards_door_cmd_telematics_to_body(gateway_setup):
    # G1: 0x2A0 from telematics forwarded to body
    tele = gateway_setup["tele"]
    body = gateway_setup["body"]
    diag = gateway_setup["diag"]

    frame = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([0x02, 0x00, 0x01]))
    tele.send(frame)

    assert len(body.received) == 1
    assert body.received[0].arb_id == DOOR_CMD_ID
    assert len(diag.received) == 0


def test_gateway_drops_door_cmd_from_diagnostic(gateway_setup):
    # G2: 0x2A0 from diagnostic dropped
    diag = gateway_setup["diag"]
    body = gateway_setup["body"]
    tele = gateway_setup["tele"]

    frame = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([0x02, 0x00, 0x01]))
    diag.send(frame)

    assert len(body.received) == 0
    assert len(tele.received) == 0


def test_gateway_drops_door_cmd_from_body(gateway_setup):
    # G3: 0x2A0 from body dropped (wrong direction)
    body = gateway_setup["body"]
    tele = gateway_setup["tele"]
    diag = gateway_setup["diag"]

    frame = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([0x02, 0x00, 0x01]))
    body.send(frame)

    assert len(tele.received) == 0
    assert len(diag.received) == 0


def test_gateway_forwards_door_status_body_to_telematics(gateway_setup):
    # G4: 0x2A1 from body forwarded to telematics
    body = gateway_setup["body"]
    tele = gateway_setup["tele"]
    diag = gateway_setup["diag"]

    frame = CanFrame(arb_id=DOOR_STATUS_ID, data=bytes([0x01]))
    body.send(frame)

    assert len(tele.received) == 1
    assert tele.received[0].arb_id == DOOR_STATUS_ID
    assert len(diag.received) == 0


def test_gateway_drops_door_status_from_diagnostic(gateway_setup):
    # G5: 0x2A1 from diagnostic dropped
    diag = gateway_setup["diag"]
    tele = gateway_setup["tele"]
    body = gateway_setup["body"]

    frame = CanFrame(arb_id=DOOR_STATUS_ID, data=bytes([0x01]))
    diag.send(frame)

    assert len(tele.received) == 0
    assert len(body.received) == 0


def test_gateway_drops_unknown_id(gateway_setup):
    # G6: Unknown ID from any segment dropped
    tele = gateway_setup["tele"]
    body = gateway_setup["body"]

    frame = CanFrame(arb_id=0x999, data=bytes([0x01]))
    tele.send(frame)

    assert len(body.received) == 0


def test_gateway_stats_counts(gateway_setup):
    tele = gateway_setup["tele"]
    diag = gateway_setup["diag"]
    gw = gateway_setup["gw"]

    f1 = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([0x02, 0x00, 0x01]))
    tele.send(f1)
    diag.send(f1)

    stats = gw.stats()
    assert stats[("telematics", DOOR_CMD_ID, "forwarded")] == 1
    assert stats[("diagnostic", DOOR_CMD_ID, "dropped")] == 1


def test_gateway_emits_events(gateway_setup):
    tele = gateway_setup["tele"]
    diag = gateway_setup["diag"]
    sink = gateway_setup["sink"]

    f1 = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([0x02, 0x00, 0x01]))
    tele.send(f1)
    diag.send(f1)

    accepted = [e for e in sink.events if e.component == "gateway" and e.outcome == "accepted"]
    rejected = [e for e in sink.events if e.component == "gateway" and e.outcome == "rejected"]

    assert len(accepted) == 1
    assert accepted[0].reason == "allowed"
    assert len(rejected) == 1
    assert rejected[0].reason == "no_route"


def test_no_recursion(gateway_setup):
    tele = gateway_setup["tele"]
    body_seg = gateway_setup["segments"]["body"]

    f1 = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([0x02, 0x00, 0x01]))
    tele.send(f1)

    # Frame is forwarded to body once, not reflected back or looped
    body_history = body_seg.history()
    assert len(body_history) == 1


def test_gateway_ignores_trace_metadata(gateway_setup):
    tele = gateway_setup["tele"]
    body = gateway_setup["body"]
    gw = gateway_setup["gw"]

    f_clean = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([0x02, 0x00, 0x01]))
    f_trace = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([0x02, 0x00, 0x01]), trace={"cmd_id": "999"})

    tele.send(f_clean)
    tele.send(f_trace)

    assert len(body.received) == 2
    assert gw.stats()[("telematics", DOOR_CMD_ID, "forwarded")] == 2


def test_50_speed_ticks_secured_zero_rejected_gateway_events(secured_net, clock, sink):
    for _ in range(50):
        clock.advance(0.101)
        secured_net.speed_sender.tick()

    gw_rejected = [e for e in sink.events if e.component == "gateway" and e.outcome == "rejected"]
    assert len(gw_rejected) == 0
    assert secured_net.gateway.stats()[("body", 0x1F0, "local")] == 50


def test_rogue_unlock_diagnostic_produces_one_rejected_event_and_drop_1(secured_net, sink):
    rogue = RogueNode("rogue")
    rogue.attach(secured_net.segment("diagnostic"))
    rogue.inject_unlock()

    gw_rejected = [e for e in sink.events if e.component == "gateway" and e.outcome == "rejected"]
    assert len(gw_rejected) == 1
    assert gw_rejected[0].action == "route_0x2a0"
    assert gw_rejected[0].reason == "no_route"
    assert secured_net.gateway.stats()[("diagnostic", DOOR_CMD_ID, "dropped")] == 1


def test_rogue_speed_frame_from_diagnostic_dropped(secured_net, sink):
    rogue = RogueNode("rogue")
    rogue.attach(secured_net.segment("diagnostic"))
    frame = speed_frame(0)
    rogue.send(frame)

    gw_rejected = [e for e in sink.events if e.component == "gateway" and e.outcome == "rejected" and e.action == "route_0x1f0"]
    assert len(gw_rejected) == 1
    assert gw_rejected[0].reason == "no_route"
    assert secured_net.gateway.stats()[("diagnostic", 0x1F0, "dropped")] == 1


def test_replayed_valid_unlock_from_diagnostic_dropped(secured_net, sink):
    rogue = RogueNode("rogue")
    rogue.attach(secured_net.segment("diagnostic"))

    valid_cmd = door_command(UNLOCK, ORIGIN_CLOUD)
    rogue.replay(valid_cmd)

    gw_rejected = [e for e in sink.events if e.component == "gateway" and e.outcome == "rejected" and e.action == "route_0x2a0"]
    assert len(gw_rejected) == 1
    assert gw_rejected[0].reason == "no_route"
    assert secured_net.gateway.stats()[("diagnostic", DOOR_CMD_ID, "dropped")] == 1

    assert secured_net.ecu.state == DoorState.LOCKED
    assert secured_net.ecu.execution_count == 0


