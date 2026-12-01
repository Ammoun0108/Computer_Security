"""Additional simulated ECUs: body control, powertrain (remote start) and lighting.

All actuator ECUs share the same safety/security pipeline as Member 5's door ECU:

  1. (secured, CAN auth on) verify the SecOC MAC + freshness on the command frame
  2. (secured) apply the safety interlock for that action
  3. act, count the execution, emit an event, send a status frame

Interlocks (secured mode):
  trunk_open    vehicle parked (fresh speed reading of 0)
  trunk_close   always allowed (closing is the safe direction)
  engine_start  parked AND doors locked AND engine off; remote run time is capped
                (auto shut-off after max_remote_run_s), as production remote-start does
  engine_stop   parked only: cutting the engine while driving removes power steering
                and brake assist, so a remote stop is refused while the car is moving
  everything else (horn/lights, climate) is always allowed
"""
from __future__ import annotations

import hashlib
import hmac

from shared.can_frame import (
    BODY_CMD_ID,
    BODY_STATUS_ID,
    DOOR_STATUS_ID,
    ENGINE_CMD_ID,
    ENGINE_STATUS_ID,
    LIGHTING_HEARTBEAT_ID,
    SPEED_ID,
    CanFrame,
    action_of,
    parse_speed,
)
from shared.security_events import EventSink, SecurityEvent

from .modes import SecurityMode
from .node import CanNode


def derive_ecu_key(master: bytes, ecu_name: str) -> bytes:
    """Independent SecOC key per ECU from one vehicle master key (lab key hierarchy)."""
    return hmac.new(master, b"SECOC-ECU-KEY\n" + ecu_name.encode(), hashlib.sha256).digest()


class ActuatorECU(CanNode):
    COMMAND_ID: int = -1
    STATUS_ID: int = -1
    SPEED_MAX_AGE_S = 1.0

    def __init__(self, name: str, vehicle_id: str, mode: SecurityMode, clock, sink: EventSink) -> None:
        super().__init__(name)
        self.vehicle_id, self.mode, self.clock, self.sink = vehicle_id, mode, clock, sink
        self.secoc = None
        self.execution_count = 0
        self._speed_kph: int | None = None
        self._speed_time: float | None = None
        self.doors_locked = True

    # --- inputs ------------------------------------------------------------
    def on_frame(self, frame: CanFrame) -> None:
        if frame.arb_id == SPEED_ID:
            try:
                self._speed_kph, self._speed_time = parse_speed(frame), self.clock.now()
            except ValueError:
                pass
        elif frame.arb_id == DOOR_STATUS_ID and len(frame.data) == 1:
            self.doors_locked = frame.data[0] == 0x01
        elif frame.arb_id == self.COMMAND_ID:
            self.handle_command(frame)

    def parked(self) -> tuple[bool, str]:
        if self._speed_kph is None:
            return False, "speed_unknown"
        if self.clock.now() - self._speed_time > self.SPEED_MAX_AGE_S:
            return False, "speed_stale"
        if self._speed_kph > 0:
            return False, "speed_nonzero"
        return True, "accepted"

    def _event(self, action: str, outcome: str, reason: str, frame: CanFrame) -> None:
        test_id = frame.trace.get("test_id", "") if isinstance(frame.trace, dict) else ""
        self.sink.emit(SecurityEvent(time=self.clock.now(), component=self.name, test_id=test_id,
                                     vehicle_id=self.vehicle_id, action=action,
                                     outcome=outcome, reason=reason))

    def handle_command(self, frame: CanFrame) -> None:
        secured = self.mode == SecurityMode.SECURED
        if self.secoc is not None and secured:
            verified, reason = self.secoc.verify(frame)
            if verified is None:
                self._event("command", "rejected", reason, frame)
                return
            frame = verified
        action = action_of(frame)
        if action is None or len(frame.data) != 3:
            self._event("command", "rejected", "malformed_frame", frame)
            return
        if secured:
            ok, reason = self.interlock(action)
            if not ok:
                self._event(action, "rejected", reason, frame)
                return
        self.apply(action)
        self.execution_count += 1
        self._event(action, "accepted", "accepted", frame)
        if self.segment is not None:
            self.send(self.status_frame())

    # --- per-ECU behaviour ---------------------------------------------------
    def interlock(self, action: str) -> tuple[bool, str]:
        return True, "accepted"

    def apply(self, action: str) -> None:
        raise NotImplementedError

    def status_frame(self) -> CanFrame:
        raise NotImplementedError

    def tick(self, now: float) -> None:
        pass


class BodyControlECU(ActuatorECU):
    COMMAND_ID, STATUS_ID = BODY_CMD_ID, BODY_STATUS_ID

    def __init__(self, vehicle_id, mode, clock, sink) -> None:
        super().__init__("body_ecu", vehicle_id, mode, clock, sink)
        self.trunk_open = False
        self.climate_on = False
        self.horn_lights_count = 0

    def interlock(self, action):
        if action == "trunk_open":
            return self.parked()
        return True, "accepted"

    def apply(self, action):
        if action == "trunk_open":
            self.trunk_open = True
        elif action == "trunk_close":
            self.trunk_open = False
        elif action == "horn_lights":
            self.horn_lights_count += 1
        elif action == "climate_on":
            self.climate_on = True
        elif action == "climate_off":
            self.climate_on = False

    def status_frame(self):
        return CanFrame(BODY_STATUS_ID, bytes([int(self.trunk_open), int(self.climate_on),
                                              self.horn_lights_count & 0xFF]))


class PowertrainECU(ActuatorECU):
    COMMAND_ID, STATUS_ID = ENGINE_CMD_ID, ENGINE_STATUS_ID

    def __init__(self, vehicle_id, mode, clock, sink, max_remote_run_s: float = 600.0) -> None:
        super().__init__("powertrain_ecu", vehicle_id, mode, clock, sink)
        self.running = False
        self.started_at: float | None = None
        self.max_remote_run_s = max_remote_run_s

    def interlock(self, action):
        if action == "engine_stop":
            return self.parked()
        if action == "engine_start":
            if self.running:
                return False, "already_running"
            ok, reason = self.parked()
            if not ok:
                return ok, reason
            if not self.doors_locked:
                return False, "doors_unlocked"
        return True, "accepted"

    def apply(self, action):
        if action == "engine_start":
            self.running, self.started_at = True, self.clock.now()
        elif action == "engine_stop":
            self.running, self.started_at = False, None

    def status_frame(self):
        return CanFrame(ENGINE_STATUS_ID, bytes([int(self.running)]))

    def tick(self, now: float) -> None:
        if (self.running and self.started_at is not None and now - self.started_at >= self.max_remote_run_s
                and (self._speed_kph or 0) == 0):
            self.running, self.started_at = False, None
            self.sink.emit(SecurityEvent(time=now, component=self.name, test_id="",
                                         vehicle_id=self.vehicle_id, action="engine_stop",
                                         outcome="accepted", reason="remote_run_timeout"))
            if self.segment is not None:
                self.send(self.status_frame())


class LightingECU(CanNode):
    """Headlight/lighting module. Sends a periodic heartbeat (0x3A0), which is what
    lets the tamper sentinel notice when it is unplugged."""

    def __init__(self, clock, period_s: float = 0.1) -> None:
        super().__init__("lighting_ecu")
        self.clock, self.period_s = clock, period_s
        self.counter = 0
        self._last: float | None = None

    def heartbeat(self) -> None:
        self.counter = (self.counter + 1) & 0xFF
        self.send(CanFrame(LIGHTING_HEARTBEAT_ID, bytes([self.counter])))
        self._last = self.clock.now()

    def tick(self, now: float) -> None:
        if self.segment is None:  # unplugged: silent
            return
        if self._last is None or now - self._last >= self.period_s:
            self.heartbeat()

    def on_frame(self, frame: CanFrame) -> None:
        pass
