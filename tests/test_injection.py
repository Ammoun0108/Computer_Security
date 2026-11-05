# tests/test_injection.py
import pytest
from testing.scenarios import ALL_SCENARIOS, run
from vehicle_net.modes import SecurityMode

@pytest.mark.parametrize("scenario", ALL_SCENARIOS, ids=lambda s: s.name)
@pytest.mark.parametrize("mode", list(SecurityMode))
def test_scenario(scenario, mode):
    result = run(scenario, mode)
    state, count = scenario.expected[mode]
    assert result.door_state == state          # check ECU state,
    assert result.execution_count == count     # not log text