from dataclasses import dataclass
from vehicle_net.modes import SecurityMode


@dataclass(frozen=True)
class Scenario:
    name: str
    start_speed_kph: int
    sender: str                      # "tcu" | "rogue"
    action: int
    expected: dict                   # {SecurityMode: ("locked"|"unlocked", exec_count)}


@dataclass
class Result:
    scenario: str
    mode: SecurityMode
    door_state: str
    execution_count: int
    gateway_stats: dict
    events: list


ALL_SCENARIOS: list[Scenario] = [
    # rogue_parked, rogue_moving, tcu_parked, tcu_moving
]

def run(scenario: Scenario, mode: SecurityMode) -> Result:
    """Fresh network and clock per run: set speed, tick, send, collect."""
    ...