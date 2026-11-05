from shared.can_frame import CanFrame
from vehicle_net.node import CanNode


class RecordingBus:
    """Stand-in for VehicleNetwork so Member 3 can test the TCU alone."""
    def __init__(self) -> None:
        self.sent: list[CanFrame] = []

    def tcu_send(self, frame: CanFrame) -> None: ...


class FakeTcu(CanNode):
    """Stand-in for Member 3's TCU so Member 5 can test alone."""
    def __init__(self) -> None:
        super().__init__("tcu")

    def send_lock(self) -> None: ...
    def send_unlock(self) -> None: ...
    def on_frame(self, frame: CanFrame) -> None: ...