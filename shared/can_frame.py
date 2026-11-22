from dataclasses import dataclass, field, replace

DOOR_CMD_ID, DOOR_STATUS_ID, SPEED_ID = 0x2A0, 0x2A1, 0x1F0
LOCK, UNLOCK = 0x01, 0x02
ORIGIN_CLOUD, ORIGIN_SMS = 0x01, 0x02


@dataclass(frozen=True)
class CanFrame:
    arb_id: int
    data: bytes                                   # max 8 bytes
    sender: str = ""                              # set by CanNode.send
    trace: dict = field(default_factory=dict, compare=False)  # logging only

    def __post_init__(self):
        """Reject data longer than 8 bytes."""
        if len(self.data) > 8:
            raise ValueError(f"CAN frame data length exceeds 8 bytes: {len(self.data)}")

    @property
    def dlc(self) -> int:
        return len(self.data)

    def with_sender(self, name: str) -> "CanFrame":
        return replace(self, sender=name)


def door_command(action: int, origin: int, trace: dict | None = None) -> CanFrame:
    if action not in (LOCK, UNLOCK):
        raise ValueError(f"Invalid door action: {action}")
    if origin not in (ORIGIN_CLOUD, ORIGIN_SMS):
        raise ValueError(f"Invalid origin: {origin}")
    return CanFrame(
        arb_id=DOOR_CMD_ID,
        data=bytes([action, 0x00, origin]),
        trace=trace or {},
    )


def door_status(locked: bool) -> CanFrame:
    return CanFrame(
        arb_id=DOOR_STATUS_ID,
        data=bytes([0x01 if locked else 0x02]),
    )


def speed_frame(kph: int) -> CanFrame:
    if not (0 <= kph <= 255):
        raise ValueError(f"Speed out of range (0-255): {kph}")
    return CanFrame(
        arb_id=SPEED_ID,
        data=bytes([kph]),
    )


def parse_door_command(frame: CanFrame) -> tuple[int, int, int]:
    """Return (action, target, origin). Raise ValueError on wrong ID,
    wrong length, or unknown action code."""
    if frame.arb_id != DOOR_CMD_ID:
        raise ValueError(f"Expected arb_id {hex(DOOR_CMD_ID)}, got {hex(frame.arb_id)}")
    if len(frame.data) != 3:
        raise ValueError(f"Expected 3 bytes for door command, got {len(frame.data)}")
    action = frame.data[0]
    if action not in (LOCK, UNLOCK):
        raise ValueError(f"Unknown door action code: {action}")
    target = frame.data[1]
    origin = frame.data[2]
    return (action, target, origin)


def parse_speed(frame: CanFrame) -> int:
    if frame.arb_id != SPEED_ID:
        raise ValueError(f"Expected arb_id {hex(SPEED_ID)}, got {hex(frame.arb_id)}")
    if len(frame.data) < 1:
        raise ValueError("Speed frame data is empty")
    return int(frame.data[0])
