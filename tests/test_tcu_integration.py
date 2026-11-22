import pytest
from shared.can_frame import door_command, UNLOCK, ORIGIN_CLOUD
from shared.security_events import ListSink
from vehicle_net.sim_clock import SimClock
from vehicle_net.modes import SecurityMode
from vehicle_net.network import VehicleNetwork
from vehicle_net.door_ecu import DoorState


def test_vulnerable_tcu_unlock_parked():
    clock = SimClock()
    sink = ListSink()
    net = VehicleNetwork.build("V001", SecurityMode.VULNERABLE, clock, sink)

    assert net.speed_sender is not None
    assert net.ecu is not None

    net.speed_sender.set_speed(0)
    net.speed_sender.broadcast()

    net.tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))

    assert net.ecu.state == DoorState.UNLOCKED
    assert net.ecu.execution_count == 1


from attacks.rogue_node import RogueNode
from shared.can_frame import DOOR_CMD_ID

def test_secured_tcu_unlock_parked():
    clock = SimClock()
    sink = ListSink()
    net = VehicleNetwork.build("V001", SecurityMode.SECURED, clock, sink)

    assert net.speed_sender is not None
    assert net.ecu is not None
    assert net.gateway is not None

    net.speed_sender.set_speed(0)
    net.speed_sender.broadcast()

    net.tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))

    assert net.ecu.state == DoorState.UNLOCKED
    assert net.ecu.execution_count == 1


def test_secured_tcu_unlock_moving():
    clock = SimClock()
    sink = ListSink()
    net = VehicleNetwork.build("V001", SecurityMode.SECURED, clock, sink)

    net.speed_sender.set_speed(60)
    net.speed_sender.broadcast()

    net.tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))

    assert net.ecu.state == DoorState.LOCKED
    assert net.ecu.execution_count == 0


def test_secured_rogue_inject_blocked():
    clock = SimClock()
    sink = ListSink()
    net = VehicleNetwork.build("V001", SecurityMode.SECURED, clock, sink)

    rogue = RogueNode("rogue")
    rogue.attach(net.segment("diagnostic"))

    net.speed_sender.set_speed(0)
    net.speed_sender.broadcast()

    rogue.inject_unlock()

    assert net.ecu.state == DoorState.LOCKED
    assert net.ecu.execution_count == 0

    body_history = net.segment("body").history()
    door_cmds_on_body = [f for f in body_history if f.arb_id == DOOR_CMD_ID]
    assert len(door_cmds_on_body) == 0
