# tests/test_injection.py
import pytest
from testing.scenarios import ALL_SCENARIOS, run
from vehicle_net.modes import SecurityMode
from vehicle_net.network import VehicleNetwork
from vehicle_net.sim_clock import SimClock
from shared.security_events import ListSink
from vehicle_net.door_ecu import DoorState
from attacks.rogue_node import RogueNode
from shared.can_frame import door_command, UNLOCK, ORIGIN_CLOUD, DOOR_CMD_ID
from testing.stubs import FakeTcu


@pytest.mark.parametrize("scenario", ALL_SCENARIOS, ids=lambda s: s.name)
@pytest.mark.parametrize("mode", list(SecurityMode))
def test_scenario(scenario, mode):
    result = run(scenario, mode)
    state, count, expected_label = scenario.expected[mode]
    assert result.door_state == state          # check ECU state,
    assert result.execution_count == count     # not log text


def test_rogue_inject_on_flat_bus():
    clock = SimClock()
    sink = ListSink()
    net = VehicleNetwork.build("veh01", SecurityMode.VULNERABLE, clock, sink)
    rogue = RogueNode("rogue")
    rogue.attach(net.segment("flat"))

    net.speed_sender.set_speed(0)
    net.speed_sender.broadcast()

    rogue.inject_unlock()

    assert net.ecu.state == DoorState.UNLOCKED
    assert net.ecu.execution_count == 1


def test_rogue_inject_moving_flat_bus():
    clock = SimClock()
    sink = ListSink()
    net = VehicleNetwork.build("veh01", SecurityMode.VULNERABLE, clock, sink)
    rogue = RogueNode("rogue")
    rogue.attach(net.segment("flat"))

    net.speed_sender.set_speed(60)
    net.speed_sender.broadcast()

    rogue.inject_unlock()

    assert net.ecu.state == DoorState.UNLOCKED
    assert net.ecu.execution_count == 1


def test_member3_integration_one_command_one_execution():
    clock = SimClock()
    sink = ListSink()
    net = VehicleNetwork.build("veh01", SecurityMode.SECURED, clock, sink)
    fake_tcu = FakeTcu()
    fake_tcu.attach(net.segment("telematics"))

    net.speed_sender.set_speed(0)
    net.speed_sender.broadcast()

    fake_tcu.send_unlock()

    assert net.ecu.state == DoorState.UNLOCKED
    assert net.ecu.execution_count == 1

    body_history = net.segment("body").history()
    door_cmds = [f for f in body_history if f.arb_id == DOOR_CMD_ID]
    assert len(door_cmds) == 1


def test_legitimate_use_after_all_defences():
    # Run all 4 scenarios in secured mode
    for sc in ALL_SCENARIOS:
        run(sc, SecurityMode.SECURED)

    # Now verify a new legitimate TCU unlock in a fresh secured network still works
    clock = SimClock()
    sink = ListSink()
    net = VehicleNetwork.build("veh01", SecurityMode.SECURED, clock, sink)
    net.speed_sender.set_speed(0)
    net.speed_sender.broadcast()

    net.tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))

    assert net.ecu.state == DoorState.UNLOCKED
    assert net.ecu.execution_count == 1


def test_rogue_replay_captured_frame():
    clock = SimClock()
    sink = ListSink()
    net = VehicleNetwork.build("veh01", SecurityMode.VULNERABLE, clock, sink)
    rogue = RogueNode("rogue")
    rogue.attach(net.segment("flat"))

    cmd = door_command(UNLOCK, ORIGIN_CLOUD)
    net.segment("flat").broadcast(cmd, sender=None)

    # Rogue captures both the unlock command (0x2A0) and the ECU door status broadcast (0x2A1)
    captured_cmds = [f for f in rogue.captured if f.arb_id == DOOR_CMD_ID]
    assert len(captured_cmds) == 1

    rogue.replay(captured_cmds[0])
    assert net.ecu.state == DoorState.UNLOCKED
    assert net.ecu.execution_count == 2


def test_two_vehicles_veh01_and_veh02_isolated():
    tcu_parked = next(s for s in ALL_SCENARIOS if s.name == "tcu_parked")
    res = run(tcu_parked, SecurityMode.SECURED)
    assert res.events
    assert all(e.vehicle_id == "veh01" for e in res.events)

    clock = SimClock()
    sink1 = ListSink()
    sink2 = ListSink()
    net1 = VehicleNetwork.build("veh01", SecurityMode.SECURED, clock, sink1)
    net2 = VehicleNetwork.build("veh02", SecurityMode.SECURED, clock, sink2)

    net1.speed_sender.set_speed(0)
    net1.speed_sender.broadcast()
    net2.speed_sender.set_speed(0)
    net2.speed_sender.broadcast()

    net1.tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))

    assert net1.ecu.state == DoorState.UNLOCKED
    assert net1.ecu.execution_count == 1
    assert all(e.vehicle_id == "veh01" for e in sink1.events)

    assert net2.ecu.state == DoorState.LOCKED
    assert net2.ecu.execution_count == 0
    assert sink2.events == []

