import pytest
from vehicle_net.sim_clock import SimClock
from shared.security_events import ListSink
from vehicle_net.modes import SecurityMode
from vehicle_net.network import VehicleNetwork


@pytest.fixture
def clock():
    return SimClock(start=0.0)


@pytest.fixture
def sink():
    return ListSink()


@pytest.fixture
def vulnerable_net(clock, sink):
    return VehicleNetwork.build("veh01", SecurityMode.VULNERABLE, clock, sink)


@pytest.fixture
def secured_net(clock, sink):
    return VehicleNetwork.build("veh01", SecurityMode.SECURED, clock, sink)


def parked(net: VehicleNetwork) -> None:
    if net.speed_sender is not None:
        net.speed_sender.set_speed(0)
        net.speed_sender.broadcast()


def moving(net: VehicleNetwork, kph: int = 60) -> None:
    if net.speed_sender is not None:
        net.speed_sender.set_speed(kph)
        net.speed_sender.broadcast()
