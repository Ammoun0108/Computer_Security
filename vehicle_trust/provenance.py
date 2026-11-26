"""Cross-layer command provenance monitor (Idea 2).

Each layer of the testbed already checks its own input, but no layer checks that
what finally happens on the CAN bus was actually requested upstream. This
monitor links the stages of every remote command:

  cloud    intent recorded by the API (user, action, was it owner-signed?)
  tcu      TCU accepted command_id
  emit     the component about to transmit the actuator frame (TCU bridge or VSM)
           registers a fingerprint of the exact frame bytes
  can      a passive tap on the actuator bus sees the frame
  ecu      the target ECU accepted/refused it

and raises alerts when the chain is broken:

  orphan_actuation      actuator frame on the bus that nobody registered:
                        CAN injection (headlight attack), compromised TCU firmware
                        that bypasses its own software path, replay of a captured frame
  unbacked_actuation    frame registered for a command the cloud never received from a
                        logged-in user (insider/compromised backend, forged TCU input)
  unsigned_intent       (zero-trust only) cloud accepted a command with no owner signature
  suppressed_actuation  command was authorised and sent but never reached the bus
                        (dropped/blocked in between: DoS or tampered gateway)

Matching uses only what is really on the wire (CAN ID + data bytes), never the
simulation's sender/trace metadata, so it would work on a real bus. In a vehicle
the tap and frame registry run on the gateway; the cloud-side records are
correlated in the backend (a SOC).
"""
from __future__ import annotations

import hashlib
from collections import OrderedDict

from shared.can_frame import ACTUATOR_IDS, CanFrame, action_of
from shared.security_events import SecurityEvent
from vehicle_net.node import CanNode


def frame_fingerprint(frame: CanFrame) -> str:
    return hashlib.sha256(frame.arb_id.to_bytes(2, "big") + bytes(frame.data)).hexdigest()[:16]


class _Tap(CanNode):
    def __init__(self, monitor: "ProvenanceMonitor", vehicle_id: str, segment_name: str) -> None:
        super().__init__(f"provenance_tap_{segment_name}")
        self.monitor, self.vehicle_id, self.segment_name = monitor, vehicle_id, segment_name

    def on_frame(self, frame: CanFrame) -> None:
        self.monitor.observe_frame(self.vehicle_id, frame)

    def send(self, frame):  # receive-only
        raise RuntimeError("provenance tap is receive-only")


class ProvenanceMonitor:
    def __init__(self, sink, clock, *, zero_trust: bool = False, timeout_s: float = 2.0,
                 max_records: int = 500) -> None:
        self.sink, self.clock, self.zero_trust, self.timeout_s = sink, clock, zero_trust, timeout_s
        self.max_records = max_records
        self.intents: OrderedDict[str, dict] = OrderedDict()
        self.expected: dict[str, dict] = {}
        self.alerts: list[SecurityEvent] = []
        self.unmatched = 0

    def _now(self) -> float:
        return self.clock() if callable(self.clock) else self.clock.now()

    def attach(self, segment, vehicle_id: str, segment_name: str = "body") -> None:
        tap = _Tap(self, vehicle_id, segment_name)
        tap.attach(segment)

    def _alert(self, reason: str, vehicle_id: str, action: str, test_id: str = "") -> None:
        ev = SecurityEvent(time=self._now(), component="provenance", test_id=test_id,
                           vehicle_id=vehicle_id, action=action or "actuation",
                           outcome="alert", reason=reason)
        self.alerts.append(ev)
        self.sink.emit(ev)

    def _trim(self) -> None:
        while len(self.intents) > self.max_records:
            self.intents.popitem(last=False)

    # --- stage records -------------------------------------------------------------
    def record_intent(self, cmd_id: str, vehicle_id: str, action: str, user: str,
                      signed: bool, device_key_id: str = "", test_id: str = "") -> None:
        self.intents[cmd_id] = dict(cmd_id=cmd_id, vehicle_id=vehicle_id, action=action, user=user,
                                    signed=signed, device_key_id=device_key_id, t=self._now(),
                                    stages=[("cloud", "accepted", "owner-signed" if signed else "session")])
        self._trim()
        if self.zero_trust and not signed:
            self._alert("unsigned_intent", vehicle_id, action, test_id)

    def record_stage(self, cmd_id: str, stage: str, outcome: str, detail: str = "",
                     position: int | None = None) -> None:
        rec = self.intents.get(cmd_id)
        if rec is not None:
            item = (stage, outcome, detail)
            if position is None:
                rec["stages"].append(item)
            else:
                rec["stages"].insert(position, item)

    def expect_actuation(self, frame: CanFrame, vehicle_id: str, action: str, cmd_id: str,
                         source: str) -> None:
        fp = frame_fingerprint(frame)
        test_id = frame.trace.get("test_id", "") if isinstance(frame.trace, dict) else ""
        self.expected[fp] = dict(cmd_id=cmd_id, vehicle_id=vehicle_id, action=action,
                                 source=source, t=self._now(), seen=False)
        if cmd_id not in self.intents:
            self._alert("unbacked_actuation", vehicle_id, action, test_id)
        self.record_stage(cmd_id, source, "emitted", fp)

    def observe_frame(self, vehicle_id: str, frame: CanFrame) -> None:
        if frame.arb_id not in ACTUATOR_IDS:
            return
        fp = frame_fingerprint(frame)
        exp = self.expected.get(fp)
        test_id = frame.trace.get("test_id", "") if isinstance(frame.trace, dict) else ""
        if exp is None or exp["seen"]:
            self.unmatched += 1
            action = action_of(frame) or hex(frame.arb_id)
            self._alert("orphan_actuation", vehicle_id, action, test_id)
            return
        exp["seen"] = True
        self.record_stage(exp["cmd_id"], "can", "observed", fp)

    def record_ecu(self, cmd_id: str, outcome: str, reason: str) -> None:
        self.record_stage(cmd_id, "ecu", outcome, reason)

    def sweep(self) -> None:
        now = self._now()
        for fp, exp in list(self.expected.items()):
            if now - exp["t"] > self.timeout_s:
                if not exp["seen"]:
                    self._alert("suppressed_actuation", exp["vehicle_id"], exp["action"])
                    self.record_stage(exp["cmd_id"], "can", "missing", fp)
                del self.expected[fp]

    def chain(self, cmd_id: str) -> list[dict]:
        rec = self.intents.get(cmd_id)
        if rec is None:
            return []
        return [dict(stage=s, outcome=o, detail=d) for s, o, d in rec["stages"]]

    def recent(self, vehicle_id: str | None = None, limit: int = 20) -> list[dict]:
        items = [r for r in reversed(self.intents.values())
                 if vehicle_id is None or r["vehicle_id"] == vehicle_id]
        return [dict(cmd_id=r["cmd_id"], vehicle_id=r["vehicle_id"], action=r["action"],
                     user=r["user"], signed=r["signed"], time=r["t"],
                     chain=[dict(stage=s, outcome=o, detail=d) for s, o, d in r["stages"]])
                for r in items[:limit]]
