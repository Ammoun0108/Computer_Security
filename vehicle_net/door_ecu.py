from enum import Enum
from shared.can_frame import (
    CanFrame,
    door_status,
    parse_door_command,
    parse_speed,
    DOOR_CMD_ID,
    SPEED_ID,
    LOCK,
    UNLOCK,
)
from shared.security_events import EventSink, SecurityEvent
from .modes import SecurityMode
from .node import CanNode
from .sim_clock import SimClock


class DoorState(Enum):
    LOCKED = "locked"
    UNLOCKED = "unlocked"


class DoorLockECU(CanNode):
    SPEED_MAX_AGE_S = 1.0

    def __init__(self, vehicle_id: str, mode: SecurityMode,
                 clock: SimClock, sink: EventSink) -> None:
        super().__init__("door_ecu")
        self.state = DoorState.LOCKED
        self.execution_count = 0
        self._speed_kph: int | None = None
        self._speed_time: float | None = None
        self._audit: list[dict] = []
        self._vehicle_id = vehicle_id
        self._mode = mode
        self._clock = clock
        self._sink = sink
        # Set by VehicleNetwork.build in secured mode when CAN auth is enabled.
        self.secoc = None

    def on_frame(self, frame: CanFrame) -> None:
        """Dispatch on arb_id: speed -> _update_speed, door cmd -> handle_command."""
        if frame.arb_id == SPEED_ID:
            self._update_speed(frame)
        elif frame.arb_id == DOOR_CMD_ID:
            self.handle_command(frame)

    def _update_speed(self, frame: CanFrame) -> None:
        try:
            self._speed_kph = parse_speed(frame)
            self._speed_time = self._clock.now()
        except ValueError:
            pass

    def interlock_allows(self, action: int) -> tuple[bool, str]:
        """Secured mode only. Unlock needs speed == 0 and a fresh reading;
        unknown or stale speed counts as moving (fail safe)."""
        if self._mode == SecurityMode.VULNERABLE:
            return True, "interlock_disabled"
        if action == LOCK:
            return True, "lock_always_allowed"
        if self._speed_kph is None:
            return False, "speed_unknown"
        if self._clock.now() - self._speed_time > self.SPEED_MAX_AGE_S:
            return False, "speed_stale"
        if self._speed_kph > 0:
            return False, "speed_nonzero"
        return True, "accepted"

    def handle_command(self, frame: CanFrame) -> None:
        """Parse, check interlock (if secured), change state,
        increment execution_count, send status frame, emit event."""
        test_id = frame.trace.get("test_id", "") if isinstance(frame.trace, dict) else ""
        if self.secoc is not None and self._mode == SecurityMode.SECURED:
            verified, auth_reason = self.secoc.verify(frame)
            if verified is None:
                self._sink.emit(SecurityEvent(
                    time=self._clock.now(),
                    component="door_ecu",
                    test_id=test_id,
                    vehicle_id=self._vehicle_id,
                    action="door_command",
                    outcome="rejected",
                    reason=auth_reason,
                ))
                return
            frame = verified
        try:
            action, target, origin = parse_door_command(frame)
        except ValueError:
            self._sink.emit(SecurityEvent(
                time=self._clock.now(),
                component="door_ecu",
                test_id=test_id,
                vehicle_id=self._vehicle_id,
                action="door_command",
                outcome="rejected",
                reason="malformed_frame",
            ))
            return

        allowed, reason = self.interlock_allows(action)
        action_name = "door_unlock" if action == UNLOCK else "door_lock"
        if not allowed:
            self._sink.emit(SecurityEvent(
                time=self._clock.now(),
                component="door_ecu",
                test_id=test_id,
                vehicle_id=self._vehicle_id,
                action=action_name,
                outcome="rejected",
                reason=reason,
            ))
            return

        self.state = DoorState.UNLOCKED if action == UNLOCK else DoorState.LOCKED
        self.execution_count += 1

        self._sink.emit(SecurityEvent(
            time=self._clock.now(),
            component="door_ecu",
            test_id=test_id,
            vehicle_id=self._vehicle_id,
            action=action_name,
            outcome="accepted",
            reason="accepted",
        ))

        self._audit.append({
            "time": self._clock.now(),
            "action": action,
            "target": target,
            "origin": origin,
            "state": self.state.value,
            "count": self.execution_count,
        })

        if self.segment is not None:
            self.send(door_status(self.state == DoorState.LOCKED))

    def audit_log(self) -> list[dict]:
        return list(self._audit)
