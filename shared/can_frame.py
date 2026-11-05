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
        ...

    def with_sender(self, name: str) -> "CanFrame": ...


def door_command(action: int, origin: int, trace: dict | None = None) -> CanFrame: ...
def door_status(locked: bool) -> CanFrame: ...
def speed_frame(kph: int) -> CanFrame: ...

def parse_door_command(frame: CanFrame) -> tuple[int, int, int]:
    """Return (action, target, origin). Raise ValueError on wrong ID,
    wrong length, or unknown action code."""
    ...

def parse_speed(frame: CanFrame) -> int: ...