import pytest
from shared.can_frame import SPEED_ID
from vehicle_net.sim_clock import SimClock
from vehicle_net.segment import CanSegment
from vehicle_net.speed_sender import SpeedSender


def test_initial_speed_zero():
    clock = SimClock()
    sender = SpeedSender(clock)
    assert sender.speed_kph == 0


def test_set_speed():
    clock = SimClock()
    sender = SpeedSender(clock)
    sender.set_speed(60)
    assert sender.speed_kph == 60


def test_broadcast_sends_speed_frame():
    clock = SimClock()
    seg = CanSegment("body")
    sender = SpeedSender(clock)
    sender.attach(seg)
    sender.broadcast()

    history = seg.history()
    assert len(history) == 1
    assert history[0].arb_id == SPEED_ID
    assert history[0].data == bytes([0x00])


def test_tick_broadcasts_first_time():
    clock = SimClock()
    seg = CanSegment("body")
    sender = SpeedSender(clock)
    sender.attach(seg)
    sender.tick()

    assert len(seg.history()) == 1


def test_tick_does_not_broadcast_before_period():
    clock = SimClock()
    seg = CanSegment("body")
    sender = SpeedSender(clock, period_s=0.1)
    sender.attach(seg)
    sender.tick()
    assert len(seg.history()) == 1

    clock.advance(0.05)
    sender.tick()
    assert len(seg.history()) == 1


def test_tick_broadcasts_after_period():
    clock = SimClock()
    seg = CanSegment("body")
    sender = SpeedSender(clock, period_s=0.1)
    sender.attach(seg)
    sender.tick()
    assert len(seg.history()) == 1

    clock.advance(0.1)
    sender.tick()
    assert len(seg.history()) == 2
