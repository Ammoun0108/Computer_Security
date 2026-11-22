from shared.can_frame import CanFrame, door_command, LOCK, UNLOCK, ORIGIN_CLOUD
from vehicle_net.node import CanNode


class RecordingBus:
    """Stand-in for VehicleNetwork so Member 3 can test the TCU alone without Member 5.

    Usage by Member 3:
        bus = RecordingBus()
        # Pass `bus` anywhere VehicleNetwork is expected by TCU
        # TCU validates HMAC, timestamp, command ID, then calls:
        bus.tcu_send(frame)
        # Member 3 tests assert on `bus.sent`:
        assert len(bus.sent) == 1
    """
    def __init__(self) -> None:
        self.sent: list[CanFrame] = []

    def tcu_send(self, frame: CanFrame) -> None:
        """Capture frame sent by TCU."""
        self.sent.append(frame)


class FakeTcu(CanNode):
    """Stand-in for Member 3's TCU so Member 5 can test without Member 3's live gateway.

    Usage by Member 5:
        fake_tcu = FakeTcu()
        fake_tcu.attach(net.segment("telematics"))
        fake_tcu.send_unlock()
        # Verify frame passes gateway and unlocks ECU
    """
    def __init__(self) -> None:
        super().__init__("tcu")
        self.received: list[CanFrame] = []

    def send_lock(self) -> None:
        self.send(door_command(LOCK, ORIGIN_CLOUD))

    def send_unlock(self) -> None:
        self.send(door_command(UNLOCK, ORIGIN_CLOUD))

    def on_frame(self, frame: CanFrame) -> None:
        self.received.append(frame)
