"""SecOC-style authentication for the door-command CAN frame (0x2A0).

Why: the central gateway only controls *which segment* a frame may come from.
A compromised node that already sits on an allowed segment (the telematics bus,
or the body bus next to the door ECU) can still send a forged 0x2A0 unlock,
and the gateway forwards it. With message authentication the door ECU only
acts on frames that carry a valid MAC from the TCU's key.

Frame layout (classical CAN, 8 data bytes):

    byte 0..2  door command payload   [action, target, origin]
    byte 3     freshness value        low 8 bits of the sender's message counter
    byte 4..7  truncated MAC          first 4 bytes of HMAC-SHA256

The MAC covers the CAN ID, the payload and the *full* 64-bit counter, so a
captured frame cannot be replayed: the receiver only accepts counters greater
than the last one it accepted (within an acceptance window), the same idea as
AUTOSAR SecOC's truncated freshness value.

Limitations (lab): a 32-bit MAC can be guessed with probability 2^-32 per try,
the key is shared by the TCU and ECU (symmetric), and speed frames (0x1F0) are
not authenticated.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import replace

from shared.can_frame import CanFrame

PAYLOAD_LEN = 3
FRESHNESS_LEN = 1
MAC_LEN = 4
SECURED_LEN = PAYLOAD_LEN + FRESHNESS_LEN + MAC_LEN  # 8 bytes: a full classical CAN frame
ACCEPTANCE_WINDOW = 64
_DOMAIN = b"SECOC-DOOR-V1"


def _mac(key: bytes, arb_id: int, payload: bytes, counter: int) -> bytes:
    msg = _DOMAIN + arb_id.to_bytes(2, "big") + payload + counter.to_bytes(8, "big")
    return hmac.new(key, msg, hashlib.sha256).digest()[:MAC_LEN]


def _check_key(key: bytes) -> None:
    if type(key) is not bytes or len(key) < 16:
        raise ValueError("SecOC key must be at least 16 bytes")


class SecOCSender:
    """Held by the TCU side: adds freshness + MAC to outgoing door commands."""

    def __init__(self, key: bytes) -> None:
        _check_key(key)
        self._key = key
        self.counter = 0

    def protect(self, frame: CanFrame) -> CanFrame:
        if len(frame.data) != PAYLOAD_LEN:
            raise ValueError("SecOC protects 3-byte door command payloads only")
        self.counter += 1
        tag = _mac(self._key, frame.arb_id, frame.data, self.counter)
        return replace(frame, data=frame.data + bytes([self.counter & 0xFF]) + tag)


class SecOCReceiver:
    """Held by the door ECU: verifies and strips freshness + MAC."""

    def __init__(self, key: bytes, window: int = ACCEPTANCE_WINDOW) -> None:
        _check_key(key)
        if not 1 <= window < 256:
            raise ValueError("acceptance window must be 1..255")
        self._key = key
        self.window = window
        self.last_counter = 0

    def _reconstruct(self, fv: int) -> int:
        """Smallest full counter > last_counter whose low byte equals fv."""
        candidate = (self.last_counter & ~0xFF) | fv
        if candidate <= self.last_counter:
            candidate += 0x100
        return candidate

    def verify(self, frame: CanFrame) -> tuple[CanFrame | None, str]:
        """Return (plain 3-byte frame, 'accepted') or (None, rejection reason)."""
        if len(frame.data) != SECURED_LEN:
            return None, "can_auth_missing"
        payload = frame.data[:PAYLOAD_LEN]
        fv = frame.data[PAYLOAD_LEN]
        tag = frame.data[PAYLOAD_LEN + FRESHNESS_LEN:]
        counter = self._reconstruct(fv)
        if counter - self.last_counter > self.window:
            # Old freshness value (a replay) or a jump far ahead of the sender.
            return None, "can_auth_replay"
        if not hmac.compare_digest(_mac(self._key, frame.arb_id, payload, counter), tag):
            return None, "can_auth_bad_mac"
        self.last_counter = counter
        return replace(frame, data=payload), "accepted"
