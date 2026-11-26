"""Vehicle Security Module (VSM): the in-vehicle trust anchor for remote commands.

Runs on the body bus (in a real car: inside the central gateway's HSM). It:
  1. reassembles signed messages that the TCU delivers over CAN-TP (0x6A0),
  2. asks the OwnershipVault whether the signer may do this,
  3. checks tamper lockdown (Idea 3),
  4. issues the actuator command itself, protected with SecOC keys that only the
     VSM holds (the TCU no longer has them), and
  5. registers the exact frame it is about to send with the provenance monitor (Idea 2).

So a compromised cloud, admin/dealer portal or TCU can deliver messages but cannot
create a valid one: only a phone key the *vehicle* trusts can.
"""
from __future__ import annotations

import json

from shared.can_frame import ACTIONS, ORIGIN_VSM, SAFETY_CRITICAL_ACTIONS, SECURE_MSG_TP_ID, CanFrame, action_frame
from shared.security_events import SecurityEvent
from vehicle_net.node import CanNode

from .cantp import Reassembler
from .crypto import MAX_MESSAGE_BYTES
from .vault import OwnershipVault, Result


class VehicleSecurityModule(CanNode):
    def __init__(self, vehicle_id: str, clock, sink, vault: OwnershipVault,
                 secoc_senders: dict, provenance=None, sentinel=None) -> None:
        super().__init__("vsm")
        self.vehicle_id, self.clock, self.sink, self.vault = vehicle_id, clock, sink, vault
        self.secoc_senders = secoc_senders
        self.provenance, self.sentinel = provenance, sentinel
        self.results: list[Result] = []
        self._rx = Reassembler(self._on_message)

    @property
    def last_result(self) -> Result | None:
        return self.results[-1] if self.results else None

    def on_frame(self, frame: CanFrame) -> None:
        if frame.arb_id == SECURE_MSG_TP_ID:
            self._rx.feed(frame)

    def _emit(self, res: Result, test_id: str) -> None:
        self.results.append(res)
        self.sink.emit(SecurityEvent(time=self.clock.now(), component="vsm", test_id=test_id,
                                     vehicle_id=self.vehicle_id,
                                     action=res.action or res.msg_type or "secure_message",
                                     outcome="accepted" if res.ok else "rejected", reason=res.reason))

    def _on_message(self, raw: bytes, trace: dict) -> None:
        trace = trace if isinstance(trace, dict) else {}
        test_id = str(trace.get("test_id", ""))
        if len(raw) > MAX_MESSAGE_BYTES:
            return self._emit(Result(False, "message_too_large"), test_id)
        try:
            msg = json.loads(raw.decode("utf-8"))
        except (UnicodeError, ValueError):
            return self._emit(Result(False, "invalid_message"), test_id)
        res = self.vault.submit(msg)
        if res.ok and res.msg_type == "clear_lockdown" and self.sentinel is not None:
            self.sentinel.clear(by=res.signer)
        if res.ok and res.msg_type == "intent":
            res = self._actuate(res, trace)
        self._emit(res, test_id)

    def _actuate(self, res: Result, trace: dict) -> Result:
        action = res.action
        if (self.sentinel is not None and self.sentinel.lockdown and action in SAFETY_CRITICAL_ACTIONS
                and res.data.get("role") != "owner"):
            return Result(False, "tamper_lockdown", "intent", res.signer, action)
        frame = action_frame(action, ORIGIN_VSM, trace=dict(trace, device_key_id=res.signer))
        sender = self.secoc_senders.get(ACTIONS[action][0])
        if sender is not None:
            frame = sender.protect(frame)
        if self.provenance is not None:
            self.provenance.expect_actuation(frame, self.vehicle_id, action,
                                             cmd_id=str(trace.get("command_id", "")), source="vsm")
        self.send(frame)
        return Result(True, "actuated", "intent", res.signer, action, res.data)


def deliver(net, msg: dict, trace: dict | None = None):
    """TCU side of the zero-trust path: carry an opaque signed message to the VSM
    over CAN-TP. The TCU cannot read meaning into it or alter it undetected.
    Returns (VSM result or None, number of CAN frames used)."""
    from .cantp import segment as cantp_segment
    raw = json.dumps(msg, separators=(",", ":")).encode("utf-8")
    frames = cantp_segment(raw, SECURE_MSG_TP_ID, trace=trace or {})
    before = len(net.vsm.results) if net.vsm is not None else 0
    for f in frames:
        net.tcu_send(f)
    if net.vsm is None or len(net.vsm.results) == before:
        return None, len(frames)
    return net.vsm.last_result, len(frames)
