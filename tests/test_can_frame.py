import pytest
from shared.can_frame import (
    CanFrame,
    door_command,
    door_status,
    speed_frame,
    parse_door_command,
    parse_speed,
    DOOR_CMD_ID,
    DOOR_STATUS_ID,
    SPEED_ID,
    LOCK,
    UNLOCK,
    ORIGIN_CLOUD,
    ORIGIN_SMS,
)
from shared.security_events import SecurityEvent, ListSink

def test_door_command_lock():
    frame = door_command(LOCK, ORIGIN_CLOUD)
    assert frame.arb_id == DOOR_CMD_ID
    assert frame.data == bytes([0x01, 0x00, 0x01])
    assert frame.dlc == 3

def test_door_command_unlock():
    frame = door_command(UNLOCK, ORIGIN_SMS)
    assert frame.arb_id == DOOR_CMD_ID
    assert frame.data == bytes([0x02, 0x00, 0x02])
    assert frame.dlc == 3

def test_door_command_invalid_action():
    with pytest.raises(ValueError):
        door_command(0xFF, ORIGIN_CLOUD)

def test_door_command_invalid_origin():
    with pytest.raises(ValueError):
        door_command(LOCK, 0xFF)

def test_door_status_locked():
    frame = door_status(True)
    assert frame.arb_id == DOOR_STATUS_ID
    assert frame.data == bytes([0x01])
    assert frame.dlc == 1

def test_door_status_unlocked():
    frame = door_status(False)
    assert frame.arb_id == DOOR_STATUS_ID
    assert frame.data == bytes([0x02])
    assert frame.dlc == 1

def test_speed_frame_zero():
    frame = speed_frame(0)
    assert frame.arb_id == SPEED_ID
    assert frame.data == bytes([0x00])
    assert frame.dlc == 1

def test_speed_frame_60():
    frame = speed_frame(60)
    assert frame.arb_id == SPEED_ID
    assert frame.data == bytes([0x3C])
    assert frame.dlc == 1

def test_speed_frame_negative_raises():
    with pytest.raises(ValueError):
        speed_frame(-1)

def test_speed_frame_too_large_raises():
    with pytest.raises(ValueError):
        speed_frame(256)

def test_data_max_8_bytes():
    with pytest.raises(ValueError):
        CanFrame(arb_id=0x100, data=bytes(9))

def test_data_8_bytes_ok():
    frame = CanFrame(arb_id=0x100, data=bytes(8))
    assert frame.dlc == 8

def test_parse_door_command_valid():
    frame = door_command(UNLOCK, ORIGIN_CLOUD)
    action, target, origin = parse_door_command(frame)
    assert action == UNLOCK
    assert target == 0x00
    assert origin == ORIGIN_CLOUD

def test_parse_door_command_wrong_id():
    frame = CanFrame(arb_id=SPEED_ID, data=bytes([0x01, 0x00, 0x01]))
    with pytest.raises(ValueError):
        parse_door_command(frame)

def test_parse_door_command_wrong_length():
    frame = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([0x01, 0x00]))
    with pytest.raises(ValueError):
        parse_door_command(frame)

def test_parse_door_command_unknown_action():
    frame = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([0xFF, 0x00, 0x01]))
    with pytest.raises(ValueError):
        parse_door_command(frame)

def test_parse_speed_valid():
    frame = speed_frame(55)
    kph = parse_speed(frame)
    assert kph == 55

def test_parse_speed_wrong_id():
    frame = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([55]))
    with pytest.raises(ValueError):
        parse_speed(frame)

def test_parse_speed_wrong_length():
    frame = CanFrame(arb_id=SPEED_ID, data=bytes([]))
    with pytest.raises(ValueError):
        parse_speed(frame)

def test_with_sender():
    frame = CanFrame(arb_id=0x100, data=bytes([1, 2, 3]))
    assert frame.sender == ""
    sent_frame = frame.with_sender("tcu")
    assert sent_frame.sender == "tcu"
    assert frame.sender == ""

def test_trace_not_compared():
    f1 = CanFrame(arb_id=0x100, data=bytes([1]), trace={"cmd": "1"})
    f2 = CanFrame(arb_id=0x100, data=bytes([1]), trace={"cmd": "2"})
    assert f1 == f2

def test_list_sink_emit():
    sink = ListSink()
    assert len(sink.events) == 0
    evt = SecurityEvent(
        time=1.0,
        component="gateway",
        test_id="test1",
        vehicle_id="veh01",
        action="route",
        outcome="accepted",
        reason="allowed",
    )
    sink.emit(evt)
    assert len(sink.events) == 1
    assert sink.events[0] == evt

def test_list_sink_by_outcome():
    sink = ListSink()
    e1 = SecurityEvent(time=1.0, component="c1", test_id="t1", vehicle_id="v1", action="a1", outcome="accepted", reason="ok")
    e2 = SecurityEvent(time=2.0, component="c2", test_id="t2", vehicle_id="v1", action="a2", outcome="rejected", reason="no")
    sink.emit(e1)
    sink.emit(e2)
    assert sink.by_outcome("accepted") == [e1]
    assert sink.by_outcome("rejected") == [e2]


from vehicle_net.sim_clock import SimClock

def test_clock_starts_at_zero():
    clock = SimClock()
    assert clock.now() == 0.0

def test_clock_advance():
    clock = SimClock()
    clock.advance(1.5)
    assert clock.now() == 1.5
    clock.advance(0.5)
    assert clock.now() == 2.0

def test_clock_negative_advance_raises():
    clock = SimClock()
    with pytest.raises(ValueError):
        clock.advance(-1)
