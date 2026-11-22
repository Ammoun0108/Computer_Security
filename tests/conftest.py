import pytest
from vehicle_net.sim_clock import SimClock
from shared.security_events import ListSink

@pytest.fixture
def clock():
    return SimClock(start=0.0)

@pytest.fixture
def sink():
    return ListSink()
