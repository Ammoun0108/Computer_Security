from enum import Enum
from shared.can_frame import CanFrame
from shared.security_events import EventSink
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

    def on_frame(self, frame: CanFrame) -> None:
        """Dispatch on arb_id: speed -> _update_speed, door cmd -> handle_command."""
        ...

    def _update_speed(self, frame: CanFrame) -> None: ...

    def interlock_allows(self, action: int) -> tuple[bool, str]:
        """Secured mode only. Unlock needs speed == 0 and a fresh reading;
        unknown or stale speed counts as moving (fail safe)."""
        ...

    def handle_command(self, frame: CanFrame) -> None:
        """Parse, check interlock (if secured), change state,
        increment execution_count, send status frame, emit event."""
        ...

    def audit_log(self) -> list[dict]: ...