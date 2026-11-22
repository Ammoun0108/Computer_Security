import pytest
from shared.can_frame import (
    CanFrame,
    door_command,
    speed_frame,
    DOOR_CMD_ID,
    DOOR_STATUS_ID,
    SPEED_ID,
    LOCK,
    UNLOCK,
    ORIGIN_CLOUD,
    ORIGIN_SMS,
)
from shared.security_events import ListSink
from vehicle_net.sim_clock import SimClock
from vehicle_net.segment import CanSegment
from vehicle_net.modes import SecurityMode
from vehicle_net.door_ecu import DoorState, DoorLockECU


def test_initial_state_locked():
    clock = SimClock()
    sink = ListSink()
    ecu = DoorLockECU("V001", SecurityMode.VULNERABLE, clock, sink)
    assert ecu.state == DoorState.LOCKED
    assert ecu.execution_count == 0


def test_unlock_vulnerable():
    clock = SimClock()
    sink = ListSink()
    seg = CanSegment("body")
    ecu = DoorLockECU("V001", SecurityMode.VULNERABLE, clock, sink)
    ecu.attach(seg)

    cmd = door_command(UNLOCK, ORIGIN_CLOUD)
    ecu.on_frame(cmd)

    assert ecu.state == DoorState.UNLOCKED
    assert ecu.execution_count == 1
    assert len(sink.by_outcome("accepted")) == 1


def test_lock_after_unlock_vulnerable():
    clock = SimClock()
    sink = ListSink()
    seg = CanSegment("body")
    ecu = DoorLockECU("V001", SecurityMode.VULNERABLE, clock, sink)
    ecu.attach(seg)

    ecu.on_frame(door_command(UNLOCK, ORIGIN_CLOUD))
    ecu.on_frame(door_command(LOCK, ORIGIN_CLOUD))

    assert ecu.state == DoorState.LOCKED
    assert ecu.execution_count == 2


def test_repeated_unlock_increments_count():
    clock = SimClock()
    sink = ListSink()
    seg = CanSegment("body")
    ecu = DoorLockECU("V001", SecurityMode.VULNERABLE, clock, sink)
    ecu.attach(seg)

    ecu.on_frame(door_command(UNLOCK, ORIGIN_CLOUD))
    ecu.on_frame(door_command(UNLOCK, ORIGIN_CLOUD))

    assert ecu.state == DoorState.UNLOCKED
    assert ecu.execution_count == 2


def test_malformed_frame_rejected():
    clock = SimClock()
    sink = ListSink()
    seg = CanSegment("body")
    ecu = DoorLockECU("V001", SecurityMode.VULNERABLE, clock, sink)
    ecu.attach(seg)

    # 2 bytes instead of 3
    bad_frame = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([0x01, 0x00]))
    ecu.on_frame(bad_frame)

    assert ecu.state == DoorState.LOCKED
    assert ecu.execution_count == 0
    rejected = sink.by_outcome("rejected")
    assert len(rejected) == 1
    assert rejected[0].reason == "malformed_frame"


def test_unknown_action_rejected():
    clock = SimClock()
    sink = ListSink()
    seg = CanSegment("body")
    ecu = DoorLockECU("V001", SecurityMode.VULNERABLE, clock, sink)
    ecu.attach(seg)

    bad_frame = CanFrame(arb_id=DOOR_CMD_ID, data=bytes([0xFF, 0x00, 0x01]))
    ecu.on_frame(bad_frame)

    assert ecu.state == DoorState.LOCKED
    assert ecu.execution_count == 0
    rejected = sink.by_outcome("rejected")
    assert len(rejected) == 1
    assert rejected[0].reason == "malformed_frame"


def test_speed_update():
    clock = SimClock()
    sink = ListSink()
    seg = CanSegment("body")
    ecu = DoorLockECU("V001", SecurityMode.VULNERABLE, clock, sink)
    ecu.attach(seg)

    ecu.on_frame(speed_frame(60))
    assert ecu._speed_kph == 60


def test_ecu_sends_status_after_command():
    clock = SimClock()
    sink = ListSink()
    seg = CanSegment("body")
    ecu = DoorLockECU("V001", SecurityMode.VULNERABLE, clock, sink)
    ecu.attach(seg)

    ecu.on_frame(door_command(UNLOCK, ORIGIN_CLOUD))

    history = seg.history()
    status_frames = [f for f in history if f.arb_id == DOOR_STATUS_ID]
    assert len(status_frames) == 1
    assert status_frames[0].data == bytes([0x02])  # 0x02 = unlocked


def test_audit_log_has_entry():
    clock = SimClock()
    sink = ListSink()
    seg = CanSegment("body")
    ecu = DoorLockECU("V001", SecurityMode.VULNERABLE, clock, sink)
    ecu.attach(seg)

    ecu.on_frame(door_command(UNLOCK, ORIGIN_CLOUD))
    audit = ecu.audit_log()
    assert len(audit) == 1
    assert audit[0]["action"] == UNLOCK
    assert audit[0]["state"] == DoorState.UNLOCKED.value


def test_origin_not_used_for_decision():
    clock = SimClock()
    sink = ListSink()
    seg = CanSegment("body")
    ecu = DoorLockECU("V001", SecurityMode.VULNERABLE, clock, sink)
    ecu.attach(seg)

    ecu.on_frame(door_command(UNLOCK, ORIGIN_CLOUD))
    assert ecu.state == DoorState.UNLOCKED
    ecu.on_frame(door_command(LOCK, ORIGIN_SMS))
    assert ecu.state == DoorState.LOCKED
    assert ecu.execution_count == 2


def test_trace_ignored():
    clock = SimClock()
    sink = ListSink()
    seg = CanSegment("body")
    ecu = DoorLockECU("V001", SecurityMode.VULNERABLE, clock, sink)
    ecu.attach(seg)

    cmd_with_trace = door_command(UNLOCK, ORIGIN_CLOUD, trace={"test_id": "T1"})
    ecu.on_frame(cmd_with_trace)
    assert ecu.state == DoorState.UNLOCKED
    assert ecu.execution_count == 1
