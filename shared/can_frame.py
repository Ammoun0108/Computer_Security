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


# ---------------------------------------------------------------------------
# Extended vehicle features (body, engine, lighting) and secure-message transport.
# Payloads reuse the 3-byte door-command layout [code, target, origin] so the
# same SecOC protection (3 bytes + 1 freshness + 4 MAC = 8) applies to all.
# ---------------------------------------------------------------------------
BODY_CMD_ID, BODY_STATUS_ID = 0x2B0, 0x2B1
ENGINE_CMD_ID, ENGINE_STATUS_ID = 0x2C0, 0x2C1
LIGHTING_HEARTBEAT_ID = 0x3A0
SECURE_MSG_TP_ID, VSM_RESPONSE_ID = 0x6A0, 0x6A1

TRUNK_OPEN, HORN_LIGHTS, CLIMATE_ON, CLIMATE_OFF, TRUNK_CLOSE = 0x10, 0x11, 0x12, 0x13, 0x14
ENGINE_START, ENGINE_STOP = 0x20, 0x21
ORIGIN_VSM, ORIGIN_LOCAL = 0x03, 0x04

# action name -> (CAN ID, action code). The single source of truth for which
# remote actions exist and which ECU performs them.
ACTIONS: dict[str, tuple[int, int]] = {
    "lock": (DOOR_CMD_ID, LOCK),
    "unlock": (DOOR_CMD_ID, UNLOCK),
    "trunk_open": (BODY_CMD_ID, TRUNK_OPEN),
    "trunk_close": (BODY_CMD_ID, TRUNK_CLOSE),
    "horn_lights": (BODY_CMD_ID, HORN_LIGHTS),
    "climate_on": (BODY_CMD_ID, CLIMATE_ON),
    "climate_off": (BODY_CMD_ID, CLIMATE_OFF),
    "engine_start": (ENGINE_CMD_ID, ENGINE_START),
    "engine_stop": (ENGINE_CMD_ID, ENGINE_STOP),
}
ACTUATOR_IDS = frozenset({DOOR_CMD_ID, BODY_CMD_ID, ENGINE_CMD_ID})
# Actions a thief wants; guarded most strictly (tamper guard, IDS).
SAFETY_CRITICAL_ACTIONS = frozenset({"unlock", "trunk_open", "engine_start"})
_ORIGINS = (ORIGIN_CLOUD, ORIGIN_SMS, ORIGIN_VSM, ORIGIN_LOCAL)


def action_frame(action: str, origin: int = ORIGIN_CLOUD, trace: dict | None = None) -> CanFrame:
    if action not in ACTIONS:
        raise ValueError(f"Unknown action: {action}")
    if origin not in _ORIGINS:
        raise ValueError(f"Invalid origin: {origin}")
    arb_id, code = ACTIONS[action]
    return CanFrame(arb_id=arb_id, data=bytes([code, 0x00, origin]), trace=trace or {})


def action_of(frame: CanFrame) -> str | None:
    """Map an actuator frame back to its action name (None if not an actuator frame)."""
    if frame.arb_id not in ACTUATOR_IDS or not frame.data:
        return None
    for name, (arb_id, code) in ACTIONS.items():
        if arb_id == frame.arb_id and code == frame.data[0]:
            return name
    return None
