from shared.can_frame import CanFrame, speed_frame
from .node import CanNode
from .sim_clock import SimClock


class SpeedSender(CanNode):
    def __init__(self, clock: SimClock, period_s: float = 0.1) -> None:
        super().__init__("speed_sender")
        self.speed_kph = 0
        self._last_sent: float | None = None
        self._clock = clock
        self._period_s = period_s

    def set_speed(self, kph: int) -> None:
        self.speed_kph = kph

    def broadcast(self) -> None:
        frame = speed_frame(self.speed_kph)
        self.send(frame)
        self._last_sent = self._clock.now()

    def tick(self) -> None:
        """Resend if period_s has passed on the clock."""
        if self._last_sent is None or (self._clock.now() - self._last_sent >= self._period_s):
            self.broadcast()

    def on_frame(self, frame: CanFrame) -> None:
        """Ignores everything."""
        pass
