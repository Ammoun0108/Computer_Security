from shared.can_frame import CanFrame
from .node import CanNode
from .sim_clock import SimClock


class SpeedSender(CanNode):
    def __init__(self, clock: SimClock, period_s: float = 0.1) -> None:
        super().__init__("speed_sender")
        self.speed_kph = 0
        self._last_sent: float | None = None

    def set_speed(self, kph: int) -> None: ...
    def broadcast(self) -> None: ...

    def tick(self) -> None:
        """Resend if period_s has passed on the clock."""
        ...

    def on_frame(self, frame: CanFrame) -> None:
        """Ignores everything."""
        ...