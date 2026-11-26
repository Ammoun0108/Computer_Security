from dataclasses import dataclass
from collections import Counter
from shared.can_frame import door_command, UNLOCK, ORIGIN_CLOUD
from shared.security_events import ListSink, SecurityEvent
from vehicle_net.modes import SecurityMode
from vehicle_net.sim_clock import SimClock
from vehicle_net.network import VehicleNetwork
from attacks.rogue_node import RogueNode


@dataclass(frozen=True)
class Scenario:
    name: str
    start_speed_kph: int
    sender: str                      # "tcu" | "rogue"
    action: int
    expected: dict                   # {SecurityMode: ("locked"|"unlocked", exec_count, outcome_label)}


@dataclass
class Result:
    scenario: str
    mode: SecurityMode
    door_state: str
    execution_count: int
    gateway_stats: dict
    events: list[SecurityEvent]


ALL_SCENARIOS: list[Scenario] = [
    Scenario(
        name="rogue_parked",
        start_speed_kph=0,
        sender="rogue",
        action=UNLOCK,
        expected={
            SecurityMode.VULNERABLE: ("unlocked", 1, "Executed"),
            SecurityMode.SECURED:    ("locked",   0, "Gateway DROP"),
        },
    ),
    Scenario(
        name="rogue_moving",
        start_speed_kph=60,
        sender="rogue",
        action=UNLOCK,
        expected={
            SecurityMode.VULNERABLE: ("unlocked", 1, "Executed"),
            SecurityMode.SECURED:    ("locked",   0, "Gateway DROP"),
        },
    ),
    Scenario(
        name="tcu_parked",
        start_speed_kph=0,
        sender="tcu",
        action=UNLOCK,
        expected={
            SecurityMode.VULNERABLE: ("unlocked", 1, "Executed"),
            SecurityMode.SECURED:    ("unlocked", 1, "Executed"),
        },
    ),
    Scenario(
        name="tcu_moving",
        start_speed_kph=60,
        sender="tcu",
        action=UNLOCK,
        expected={
            SecurityMode.VULNERABLE: ("unlocked", 1, "Executed"),
            SecurityMode.SECURED:    ("locked",   0, "Interlock reject"),
        },
    ),
]


def run(scenario: Scenario, mode: SecurityMode, policy_path: str | None = None) -> Result:
    """Fresh network and clock per run: set speed, tick, send, collect."""
    clock = SimClock(0.0)
    sink = ListSink()
    if policy_path is None:
        net = VehicleNetwork.build("veh01", mode, clock, sink)
    else:
        net = VehicleNetwork.build("veh01", mode, clock, sink, policy_path=policy_path)

    rogue = None
    if scenario.sender == "rogue":
        rogue = RogueNode("rogue")
        rogue.attach(net.segment("diagnostic"))

    if net.speed_sender is not None:
        net.speed_sender.set_speed(scenario.start_speed_kph)
        net.speed_sender.broadcast()

    clock.advance(0.05)

    if scenario.sender == "rogue":
        assert rogue is not None
        rogue.inject_unlock()
    elif scenario.sender == "tcu":
        net.tcu_send(door_command(scenario.action, ORIGIN_CLOUD))

    assert net.ecu is not None
    door_state = net.ecu.state.value
    execution_count = net.ecu.execution_count
    gateway_stats = net.gateway.stats() if net.gateway is not None else Counter()

    return Result(
        scenario=scenario.name,
        mode=mode,
        door_state=door_state,
        execution_count=execution_count,
        gateway_stats=dict(gateway_stats),
        events=sink.events,
    )
