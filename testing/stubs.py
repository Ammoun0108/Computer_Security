from shared.can_frame import CanFrame, door_command, LOCK, UNLOCK, ORIGIN_CLOUD
from vehicle_net.node import CanNode


class RecordingBus:
    """Stand-in for VehicleNetwork so Member 3 can test the TCU alone."""
    def __init__(self) -> None:
        self.sent: list[CanFrame] = []

    def tcu_send(self, frame: CanFrame) -> None:
        self.sent.append(frame)


class FakeTcu(CanNode):
    """Stand-in for Member 3's TCU so Member 5 can test alone."""
    def __init__(self) -> None:
        super().__init__("tcu")
        self.received: list[CanFrame] = []

    def send_lock(self) -> None:
        self.send(door_command(LOCK, ORIGIN_CLOUD))

    def send_unlock(self) -> None:
        self.send(door_command(UNLOCK, ORIGIN_CLOUD))

    def on_frame(self, frame: CanFrame) -> None:
        self.received.append(frame)
