# tests/test_injection.py
import pytest
from testing.scenarios import ALL_SCENARIOS, run
from vehicle_net.modes import SecurityMode
from vehicle_net.network import VehicleNetwork
from vehicle_net.sim_clock import SimClock
from shared.security_events import ListSink
from vehicle_net.door_ecu import DoorState
from attacks.rogue_node import RogueNode

@pytest.mark.parametrize("scenario", ALL_SCENARIOS, ids=lambda s: s.name)
@pytest.mark.parametrize("mode", list(SecurityMode))
def test_scenario(scenario, mode):
    result = run(scenario, mode)
    state, count = scenario.expected[mode]
    assert result.door_state == state          # check ECU state,
    assert result.execution_count == count     # not log text


def test_rogue_inject_on_flat_bus():
    clock = SimClock()
    sink = ListSink()
    net = VehicleNetwork.build("V001", SecurityMode.VULNERABLE, clock, sink)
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
    net = VehicleNetwork.build("V001", SecurityMode.VULNERABLE, clock, sink)
    rogue = RogueNode("rogue")
    rogue.attach(net.segment("flat"))

    net.speed_sender.set_speed(60)
    net.speed_sender.broadcast()

    rogue.inject_unlock()

    assert net.ecu.state == DoorState.UNLOCKED
    assert net.ecu.execution_count == 1
