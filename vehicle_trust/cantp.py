"""Minimal ISO-TP-style segmentation so a signed message (~500 bytes) can cross
a classical CAN bus in 8-byte frames.

  single frame        [0x0L, data...]              L = length (<= 7)
  first frame         [0x1H, LL, 6 data bytes]     HLL = total length (12 bits)
  consecutive frame   [0x2N, 7 data bytes]         N = sequence number mod 16

Simplifications (lab): no flow-control frames, one transfer at a time per receiver.
"""
from __future__ import annotations

from typing import Callable

from shared.can_frame import CanFrame

MAX_LEN = 0xFFF


def segment(payload: bytes, arb_id: int, trace: dict | None = None) -> list[CanFrame]:
    if not 0 < len(payload) <= MAX_LEN:
        raise ValueError("CAN-TP payload must be 1..4095 bytes")
    t = trace or {}
    if len(payload) <= 7:
        return [CanFrame(arb_id, bytes([len(payload)]) + payload, trace=t)]
    frames = [CanFrame(arb_id, bytes([0x10 | (len(payload) >> 8), len(payload) & 0xFF]) + payload[:6], trace=t)]
    seq, pos = 1, 6
    while pos < len(payload):
        frames.append(CanFrame(arb_id, bytes([0x20 | (seq & 0x0F)]) + payload[pos:pos + 7], trace=t))
        seq, pos = seq + 1, pos + 7
    return frames


class Reassembler:
    def __init__(self, on_message: Callable[[bytes, dict], None]) -> None:
        self.on_message = on_message
        self._buf: bytearray | None = None
        self._expected = 0
        self._seq = 0
        self.errors = 0

    def feed(self, frame: CanFrame) -> None:
        if not frame.data:
            return
        kind = frame.data[0] >> 4
        if kind == 0x0:
            n = frame.data[0] & 0x0F
            if 1 <= n <= 7 and len(frame.data) >= n + 1:
                self.on_message(bytes(frame.data[1:1 + n]), frame.trace)
            else:
                self.errors += 1
        elif kind == 0x1:
            self._expected = ((frame.data[0] & 0x0F) << 8) | frame.data[1]
            self._buf, self._seq = bytearray(frame.data[2:]), 1
        elif kind == 0x2 and self._buf is not None:
            if (frame.data[0] & 0x0F) != (self._seq & 0x0F):
                self._buf, self.errors = None, self.errors + 1  # lost/injected frame: abort transfer
                return
            self._buf += frame.data[1:]
            self._seq += 1
            if len(self._buf) >= self._expected:
                data, self._buf = bytes(self._buf[: self._expected]), None
                self.on_message(data, frame.trace)
        else:
            self.errors += 1
