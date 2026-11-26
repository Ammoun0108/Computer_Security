"""Physical-tamper precursor detection with an active bus guard (Idea 3).

Real-world pattern (Toyota RAV4 "headlight" CAN injection thefts, 2022-2023):
thieves pull the bumper, unplug the headlight module and wire a CAN injector
into its harness. In the stolen car the telematics log showed the lighting ECU
dropping off the bus *before* the injected "smart key valid / unlock" messages.

Most defences treat these as separate facts. The sentinel uses the order:

  1. every heartbeat ECU (here: lighting, 0x3A0 every 100 ms) is watched; if it is
     silent for `silence_factor` periods, that bus is ARMED and an `ecu_silent`
     alert is raised (a precursor, like the DTCs in the RAV4 case)
  2. while a bus is armed, the gateway acts as a bus guardian: any
     safety-critical actuator frame (unlock, trunk open, engine start) on that bus
     that the gateway/VSM did not transmit itself is destroyed in flight -- the
     simulation of a CAN error-frame counter-attack -- and the vehicle enters
     LOCKDOWN (`physical_tamper_suspected`)
  3. lockdown persists after the heartbeat returns, until an owner clears it with a
     signed message (or, without zero-trust, the cloud admin). During lockdown the
     VSM only accepts safety-critical commands from owner keys.

Because it needs no cryptography on the ECUs, this works as a retrofit for the
large legacy fleet that has no SecOC.

Trade-off (measured in the evaluation): while armed, legitimate local frames from
other ECUs on that bus (e.g. a smart-key ECU) are also blocked -- the owner uses
the phone app or mechanical key until the module is repaired.
"""
from __future__ import annotations

from shared.can_frame import SAFETY_CRITICAL_ACTIONS, CanFrame, action_of
from shared.security_events import SecurityEvent
from vehicle_net.node import CanNode


class _HeartbeatTap(CanNode):
    def __init__(self, sentinel: "TamperSentinel", segment_name: str) -> None:
        super().__init__(f"tamper_tap_{segment_name}")
        self.sentinel, self.segment_name = sentinel, segment_name

    def on_frame(self, frame: CanFrame) -> None:
        self.sentinel.observe(frame, self.segment_name)

    def send(self, frame):  # receive-only
        raise RuntimeError("tamper tap is receive-only")


class TamperSentinel:
    def __init__(self, vehicle_id: str, clock, sink, *, silence_factor: float = 3.0,
                 guard: bool = True) -> None:
        self.vehicle_id, self.clock, self.sink = vehicle_id, clock, sink
        self.silence_factor, self.guard_enabled = silence_factor, guard
        self.heartbeats: dict[tuple[str, int], dict] = {}
        self.armed: set[str] = set()
        self.lockdown = False
        self.lockdown_reason = ""
        self.trusted_senders: set[str] = set()
        self.blocked: list[CanFrame] = []
        self.alerts: list[SecurityEvent] = []

    # --- wiring ------------------------------------------------------------------
    def watch(self, segment, segment_name: str, arb_id: int, period_s: float, ecu_name: str) -> None:
        self.heartbeats[(segment_name, arb_id)] = dict(period=period_s, last=None, silent=False,
                                                       ecu=ecu_name)
        if not any(isinstance(n, _HeartbeatTap) for n in segment.nodes()):
            _HeartbeatTap(self, segment_name).attach(segment)
        if self.guard_enabled:
            segment.add_guard(_Guard(self, segment_name))

    def trust(self, *sender_names: str) -> None:
        """Names of transmitters that are the gateway/VSM itself (it knows what it sent)."""
        self.trusted_senders.update(sender_names)

    # --- detection -----------------------------------------------------------------
    def _alert(self, reason: str, action: str, test_id: str = "") -> None:
        ev = SecurityEvent(time=self.clock.now(), component="tamper_sentinel", test_id=test_id,
                           vehicle_id=self.vehicle_id, action=action, outcome="alert", reason=reason)
        self.alerts.append(ev)
        self.sink.emit(ev)

    def observe(self, frame: CanFrame, segment_name: str) -> None:
        hb = self.heartbeats.get((segment_name, frame.arb_id))
        if hb is None:
            return
        hb["last"] = self.clock.now()
        if hb["silent"]:
            hb["silent"] = False
            self._alert("ecu_heartbeat_restored", f"{segment_name}:{hb['ecu']}")
            if not any(h["silent"] for (seg, _), h in self.heartbeats.items() if seg == segment_name):
                self.armed.discard(segment_name)

    def tick(self) -> None:
        now = self.clock.now()
        for (seg, _arb), hb in self.heartbeats.items():
            if hb["last"] is None or hb["silent"]:
                continue
            if now - hb["last"] > self.silence_factor * hb["period"]:
                hb["silent"] = True
                self.armed.add(seg)
                self._alert("ecu_silent", f"{seg}:{hb['ecu']}")

    # --- guard ---------------------------------------------------------------------
    def should_veto(self, frame: CanFrame, sender, segment_name: str) -> bool:
        if segment_name not in self.armed and not self.lockdown:
            return False
        action = action_of(frame)
        if action not in SAFETY_CRITICAL_ACTIONS:
            return False
        name = getattr(sender, "name", None)
        if name in self.trusted_senders or (name or "").startswith("gateway_port_"):
            return False
        return True

    def on_veto(self, frame: CanFrame) -> None:
        self.blocked.append(frame)
        test_id = frame.trace.get("test_id", "") if isinstance(frame.trace, dict) else ""
        action = action_of(frame) or hex(frame.arb_id)
        self._alert("tamper_guard_blocked", action, test_id)
        if not self.lockdown:
            self.lockdown, self.lockdown_reason = True, "injection_after_ecu_silence"
            self._alert("physical_tamper_suspected", action, test_id)

    def clear(self, by: str = "") -> None:
        self.lockdown, self.lockdown_reason = False, ""
        self._alert("lockdown_cleared", by or "owner")

    def status(self) -> dict:
        return dict(armed=sorted(self.armed), lockdown=self.lockdown, reason=self.lockdown_reason,
                    silent=[hb["ecu"] for hb in self.heartbeats.values() if hb["silent"]],
                    blocked_frames=len(self.blocked))


class _Guard:
    def __init__(self, sentinel: TamperSentinel, segment_name: str) -> None:
        self.sentinel, self.segment_name = sentinel, segment_name

    def veto(self, frame, sender, segment) -> bool:
        if self.sentinel.should_veto(frame, sender, self.segment_name):
            self.sentinel.on_veto(frame)
            return True
        return False
