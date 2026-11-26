"""CAN message authentication (SecOC-style) and the CAN intrusion detection system."""
from __future__ import annotations

import pytest

from attacks.rogue_node import RogueNode
from shared.can_frame import (DOOR_CMD_ID, LOCK, ORIGIN_CLOUD, UNLOCK, CanFrame,
                              door_command)
from shared.security_events import ListSink
from vehicle_net.modes import SecurityMode
from vehicle_net.network import VehicleNetwork
from vehicle_net.secoc import SECURED_LEN, SecOCReceiver, SecOCSender
from vehicle_net.sim_clock import SimClock

from .conftest import moving, parked

KEY = b"K" * 32


def _net(mode=SecurityMode.SECURED, key=KEY, ids=True):
    clock, sink = SimClock(0.0), ListSink()
    net = VehicleNetwork.build("veh01", mode, clock, sink, can_auth_key=key, ids=ids)
    return net, clock, sink


def _reasons(sink, component):
    return [e.reason for e in sink.events if e.component == component]


# --- SecOC primitives -------------------------------------------------------

def test_protect_verify_roundtrip_and_layout():
    tx, rx = SecOCSender(KEY), SecOCReceiver(KEY)
    f = tx.protect(door_command(UNLOCK, ORIGIN_CLOUD))
    assert len(f.data) == SECURED_LEN == 8
    plain, reason = rx.verify(f)
    assert reason == "accepted" and plain.data == bytes([UNLOCK, 0, ORIGIN_CLOUD])


def test_replay_and_tamper_and_wrong_key_rejected():
    tx, rx = SecOCSender(KEY), SecOCReceiver(KEY)
    f = tx.protect(door_command(UNLOCK, ORIGIN_CLOUD))
    assert rx.verify(f)[1] == "accepted"
    assert rx.verify(f)[1] == "can_auth_replay"
    g = tx.protect(door_command(LOCK, ORIGIN_CLOUD))
    tampered = CanFrame(g.arb_id, bytes([UNLOCK]) + g.data[1:])
    assert rx.verify(tampered)[1] == "can_auth_bad_mac"
    other = SecOCSender(b"X" * 32)
    other.counter = tx.counter  # even with a plausible counter, wrong key fails
    assert rx.verify(other.protect(door_command(UNLOCK, ORIGIN_CLOUD)))[1] == "can_auth_bad_mac"
    assert rx.verify(door_command(UNLOCK, ORIGIN_CLOUD))[1] == "can_auth_missing"


def test_freshness_counter_wraps_past_255():
    tx, rx = SecOCSender(KEY), SecOCReceiver(KEY)
    for _ in range(600):  # low byte wraps twice
        assert rx.verify(tx.protect(door_command(LOCK, ORIGIN_CLOUD)))[1] == "accepted"
    assert rx.last_counter == 600


def test_lost_frames_within_window_are_tolerated():
    tx, rx = SecOCSender(KEY), SecOCReceiver(KEY, window=64)
    for _ in range(40):
        tx.protect(door_command(LOCK, ORIGIN_CLOUD))  # never delivered
    assert rx.verify(tx.protect(door_command(LOCK, ORIGIN_CLOUD)))[1] == "accepted"


def test_bad_key_rejected():
    with pytest.raises(ValueError):
        SecOCSender(b"short")


# --- SecOC in the vehicle network -------------------------------------------

def test_legitimate_tcu_command_still_works():
    net, clock, sink = _net()
    parked(net)
    clock.advance(0.05)
    net.tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))
    assert net.ecu.state.value == "unlocked" and net.ecu.execution_count == 1
    assert net.ids.alerts == []


@pytest.mark.parametrize("segment", ["body", "telematics"])
def test_compromised_node_on_allowed_segment_blocked_by_secoc(segment):
    """The gateway cannot stop these: body is the ECU's own bus, telematics->body
    is an allowed route. Only CAN authentication rejects the forged frame."""
    net, clock, sink = _net()
    parked(net)
    rogue = RogueNode("compromised")
    rogue.attach(net.segment(segment))
    rogue.inject_unlock()
    assert net.ecu.state.value == "locked" and net.ecu.execution_count == 0
    assert "can_auth_missing" in _reasons(sink, "door_ecu")
    assert "unauthenticated_cmd" in net.ids.alert_reasons()


def test_same_segment_injection_succeeds_without_can_auth():
    net, clock, sink = _net(key=None, ids=False)
    parked(net)
    rogue = RogueNode("compromised")
    rogue.attach(net.segment("body"))
    rogue.inject_unlock()
    assert net.ecu.state.value == "unlocked"  # this is the gap CAN auth closes


def test_sniffed_authenticated_frame_replay_rejected():
    net, clock, sink = _net()
    parked(net)
    sniffer = RogueNode("sniffer")
    sniffer.attach(net.segment("body"))
    net.tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))
    net.tcu_send(door_command(LOCK, ORIGIN_CLOUD))
    captured_unlock = next(f for f in sniffer.captured
                           if f.arb_id == DOOR_CMD_ID and f.data[0] == UNLOCK)
    sniffer.replay(captured_unlock)
    assert net.ecu.state.value == "locked" and net.ecu.execution_count == 2
    assert "can_auth_replay" in _reasons(sink, "door_ecu")


def test_vulnerable_mode_ignores_can_auth_key():
    net, clock, sink = _net(mode=SecurityMode.VULNERABLE)
    assert net.secoc_sender is None and net.ecu.secoc is None and net.ids is None


# --- CAN IDS ----------------------------------------------------------------

def test_ids_flags_traffic_on_diagnostic_bus():
    net, clock, sink = _net()
    rogue = RogueNode("rogue")
    rogue.attach(net.segment("diagnostic"))
    rogue.inject_unlock()
    assert "unexpected_id" in net.ids.alert_reasons()
    assert any(e.component == "can_ids" and e.outcome == "alert" for e in sink.events)


def test_ids_flags_flood_and_dedupes_alerts():
    net, clock, sink = _net()
    rogue = RogueNode("rogue")
    rogue.attach(net.segment("body"))
    for _ in range(200):
        rogue.send(CanFrame(0x1F0, bytes([0])))
    reasons = net.ids.alert_reasons()
    assert reasons.count("rate_anomaly") == 1  # one alert per window, not 150


def test_ids_flags_unlock_while_moving_even_from_tcu():
    net, clock, sink = _net()
    moving(net)
    clock.advance(0.05)
    net.tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))
    assert net.ecu.state.value == "locked"  # interlock still blocks it
    assert "unlock_while_moving" in net.ids.alert_reasons()


def test_ids_sensor_is_receive_only():
    net, *_ = _net()
    with pytest.raises(RuntimeError):
        net.ids.sensors["body"].send(CanFrame(0x123, b"\x00"))
