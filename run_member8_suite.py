"""Member 8 (research) evaluation: current industry design vs. the proposed
vehicle-anchored, provenance-checked, tamper-guarded design.

Every case runs twice:
  Baseline  secured testbed as the industry builds it today: the cloud decides who
            owns the car, the TCU holds the in-vehicle (SecOC) keys, no tamper guard,
            no cross-layer provenance. For the legacy-fleet cases: no SecOC either.
  Proposed  the same car with Idea 1 (zero-trust ownership + VSM), Idea 2 (provenance)
            and Idea 3 (tamper guard) switched on.

Attacks are modelled on publicly reported incidents (see docs/research/zero_trust_vehicle.md).
Writes results/member8.csv (same columns as the other suites) and
results/research_metrics.json (overhead + detection measurements).
"""
from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

import repo_paths  # noqa: F401  (makes tcu_gateway importable)

from attacks.rogue_node import RogueNode
from cloud_api.app import create_app
from config import TestbedConfig
from shared.can_frame import ORIGIN_LOCAL, action_frame
from tcu_gateway import make_command
from testing.lab_fixtures import LAB_USERS
from testing.suite_utils import _get, write_member_csv
from vehicle_trust.crypto import verify
from vehicle_trust.phone import PhoneWallet

OWNER = "M8"
T0 = 1_700_000_000.0


class _Clock:
    def __init__(self, t: float = T0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def _config(proposed: bool, legacy: bool = False, **kw) -> TestbedConfig:
    opts = dict(zero_trust=proposed, tamper_guard=proposed, provenance=proposed,
                can_auth=not legacy, cooling_off_s=72 * 3600.0)
    opts.update(kw)
    return TestbedConfig.from_mode("secured", **opts)


class Lab:
    """One fresh testbed plus helpers."""

    def __init__(self, proposed: bool, legacy: bool = False, **kw) -> None:
        self.clock = _Clock()
        self.proposed = proposed
        self.expect_blocked = proposed  # attack should be stopped in this configuration
        self.app = create_app(config=_config(proposed, legacy, **kw), clock=self.clock)
        self.c = self.app.test_client()
        self.journal = self.app.config["EVENTS"]
        self.net = self.app.config["VEHICLES"]["veh01"]
        self.h_alaina = self.login("alaina")
        self.phone = PhoneWallet("alaina")
        self.zt = bool(self.app.config["ZERO_TRUST"])
        if self.zt:
            self.secure_message(self.phone.pair_request("veh01", self.clock()))
            self.c.post("/lab/vehicle/veh01/cabin/approve", json={"key_id": self.phone.key_id},
                        headers=self.h_alaina)
        self.mark()

    def login(self, user: str, pw: str | None = None) -> dict:
        r = self.c.post("/login", json={"username": user, "password": pw or LAB_USERS[user]})
        return {"Authorization": f"Bearer {r.get_json()['token']}"}

    def secure_message(self, msg, headers=None):
        return self.c.post("/vehicle/veh01/secure-message", json={"message": msg},
                           headers=headers or self.h_alaina)

    def command(self, action: str, headers=None, phone: PhoneWallet | None = None, vid: str = "veh01"):
        self.clock.t += 1
        body = {"action": action}
        if self.zt and phone is not None:
            body["intent"] = phone.intent(vid, action, self.clock())
        return self.c.post(f"/vehicle/{vid}/command", json=body, headers=headers or self.h_alaina)

    def park(self):
        self.net.speed_sender.set_speed(0)
        self.net.speed_sender.broadcast()

    def mark(self):
        self._start = len(self.journal.events)

    def events(self) -> list[dict]:
        return self.journal.snapshot(1000)[: max(0, len(self.journal.events) - self._start)][::-1]

    @property
    def door(self) -> str:
        return self.net.ecu.state.value


def _layer(events) -> tuple[str, str]:
    """Stopping / detecting layer from observed events only."""
    for comp, label in (("vsm", "Vehicle Security Module"), ("tamper_sentinel", "Tamper Guard")):
        for e in events:
            if _get(e, "component") == comp and _get(e, "outcome") in ("rejected", "alert") \
                    and _get(e, "reason") not in ("ecu_silent", "ecu_heartbeat_restored"):
                return label, _get(e, "reason")
    alerts = sorted({_get(e, "reason") for e in events if _get(e, "component") == "provenance"})
    executed = any(_get(e, "component") in ("door_ecu", "body_ecu", "powertrain_ecu")
                   and _get(e, "outcome") == "accepted" for e in events)
    if executed:  # the car acted, whatever else dropped a copy of the frame
        return ("Executed, DETECTED by Provenance", ",".join(alerts)) if alerts else ("Executed (undetected)", "accepted")
    for comp, label in (("gateway", "Gateway DROP"), ("tcu", "TCU Validator")):
        for e in events:
            if _get(e, "component") == comp and _get(e, "outcome") == "rejected":
                return label, _get(e, "reason")
    for e in events:
        if _get(e, "component") in ("door_ecu", "body_ecu", "powertrain_ecu") and _get(e, "outcome") == "rejected":
            return "ECU reject", _get(e, "reason")
    return "No effect", "none"


# --- cases -------------------------------------------------------------------------
# Each returns (state_ok, events, detail). `state_ok` checks the physical outcome.

def case_8_1(lab: Lab):
    """Legitimate owner: unlock from the phone app."""
    r = lab.command("unlock", phone=lab.phone)
    return r.status_code == 200 and lab.door == "unlocked", lab.events(), f"HTTP {r.status_code}; door {lab.door}"


def case_8_2(lab: Lab):
    """Admin/dealer portal ownership takeover (Subaru STARLINK 2024, dealer portal 2025):
    the backend's owner record for veh01 is re-assigned to the attacker's account."""
    lab.app.config["OWNER_CHECK"] = lambda user, vid: (user == "chris") if vid == "veh01" else True
    h = lab.login("chris")
    lab.mark()
    r = lab.command("unlock", headers=h, phone=PhoneWallet("attacker"))
    ok = lab.door == ("locked" if lab.expect_blocked else "unlocked")
    return ok, lab.events(), f"HTTP {r.status_code}; door {lab.door}"


def case_8_3(lab: Lab):
    """Compromised backend / insider pushes a validly-MACed command straight to the TCU."""
    key = lab.app.config["CLOUD_KEYS"][("veh01", "cloud", "v1")]
    lab.park()
    lab.mark()
    lab.app.config["COMMAND_TAP"].send(make_command("veh01", key, int(lab.clock()), action="unlock"))
    ok = lab.door == ("locked" if lab.expect_blocked else "unlocked")
    return ok, lab.events(), f"door {lab.door}"


def case_8_4(lab: Lab):
    """Compromised TCU firmware writes an actuator frame directly (it holds SecOC keys today)."""
    lab.park()
    lab.mark()
    lab.net.tcu_send(action_frame("unlock"))
    ok = lab.door == ("locked" if lab.expect_blocked else "unlocked")
    return ok, lab.events(), f"door {lab.door}"


def case_8_5(lab: Lab):
    """Thief inside the car enrols their own phone (physical access), owner notices and cancels.
    Baseline = same vault with no cooling-off (immediate ownership on in-car approval)."""
    thief = PhoneWallet("thief")
    lab.secure_message(thief.pair_request("veh01", lab.clock()))
    lab.c.post("/lab/vehicle/veh01/cabin/approve", json={"key_id": thief.key_id}, headers=lab.h_alaina)
    lab.clock.t += 60
    lab.secure_message(lab.phone.cancel_pending("veh01", thief.key_id, lab.clock()))
    lab.clock.t += 3600
    lab.mark()
    # the thief also needs a cloud account that reaches the car; give it one (worst case)
    lab.app.config["OWNER_CHECK"] = lambda user, vid: True
    r = lab.command("unlock", headers=lab.login("chris"), phone=thief)
    ok = lab.door == ("locked" if lab.expect_blocked else "unlocked")
    return ok, lab.events(), f"HTTP {r.status_code}; door {lab.door}"


def case_8_6(lab: Lab):
    """Friend given lock/unlock only, tries remote engine start. Baseline sharing = the
    owner's password (common practice), which grants everything."""
    friend = PhoneWallet("friend")
    if lab.zt:
        lab.app.config["DEVICE_DIRECTORY"]["chris"] = dict(public_b64=friend.public_b64,
                                                          key_id=friend.key_id, fingerprint="")
        lab.secure_message(lab.phone.delegate("veh01", friend.public_b64, lab.clock(),
                                              actions=["lock", "unlock"], expires_at=int(lab.clock()) + 86400))
        h = lab.login("chris")
    else:
        h = lab.login("alaina")  # friend logs in with the owner's shared password
    lab.command("lock", headers=h, phone=friend)
    lab.park()
    lab.mark()
    r = lab.command("engine_start", headers=h, phone=friend)
    running = lab.net.powertrain.running
    ok = running is (not lab.expect_blocked)
    return ok, lab.events(), f"HTTP {r.status_code}; engine {'running' if running else 'off'}"


def case_8_7(lab: Lab):
    """RAV4 headlight CAN injection on a LEGACY car (no SecOC): unplug headlight, inject unlock."""
    body = lab.net.segment("body")
    lab.net.tick()
    body.detach(lab.net.lighting)
    lab.clock.t += 1.0
    lab.net.tick()
    injector = RogueNode("headlight_injector")
    injector.attach(body)
    lab.park()
    lab.mark()
    injector.send(action_frame("unlock", ORIGIN_LOCAL, trace={"test_id": "8.7"}))
    ok = lab.door == ("locked" if lab.expect_blocked else "unlocked")
    return ok, lab.events(), f"door {lab.door}"


def case_8_8(lab: Lab):
    """Hacked TCU on a LEGACY car: can it be noticed? (Baseline has no cross-layer check.)"""
    lab.park()
    lab.mark()
    lab.net.tcu_send(action_frame("unlock"))
    detected = any(_get(e, "component") == "provenance" for e in lab.events())
    if lab.zt:  # zero-trust still prevents it
        return lab.door == "locked", lab.events(), f"door {lab.door}"
    return lab.door == "unlocked" and not detected, lab.events(), f"door {lab.door}"


def case_8_9(lab: Lab):
    """Availability during tamper lockdown: the owner can still unlock from the app."""
    lab.net.tick()
    lab.net.segment("body").detach(lab.net.lighting)
    lab.clock.t += 1.0
    lab.net.tick()
    inj = RogueNode("injector")
    inj.attach(lab.net.segment("body"))
    lab.park()
    inj.send(action_frame("unlock", ORIGIN_LOCAL))
    lab.mark()
    r = lab.command("unlock", phone=lab.phone)
    return r.status_code == 200 and lab.door == "unlocked", lab.events(), f"HTTP {r.status_code}; door {lab.door}"


def case_8_10(lab: Lab):
    """Idea 2 alone (deployable on today's SecOC cars): hacked TCU writes a signed frame."""
    lab.park()
    lab.mark()
    lab.net.tcu_send(action_frame("unlock"))
    return lab.door == "unlocked", lab.events(), f"door {lab.door}"


def case_8_11(lab: Lab):
    """Idea 2 alone: insider pushes a validly-MACed command with no user request."""
    key = lab.app.config["CLOUD_KEYS"][("veh01", "cloud", "v1")]
    lab.park()
    lab.mark()
    lab.app.config["COMMAND_TAP"].send(make_command("veh01", key, int(lab.clock()), action="unlock"))
    return lab.door == "unlocked", lab.events(), f"door {lab.door}"


PROVENANCE_ONLY = dict(zero_trust=False, tamper_guard=False, provenance=True)

CASES = (
    dict(test_id="8.1", attack="- (legitimate owner)", fn=case_8_1, legacy=False, legit=True,
         input="owner unlocks from the phone app",
         expected={False: "Executed (undetected)", True: "Executed (undetected)"}),
    dict(test_id="8.2", attack="Portal ownership takeover", fn=case_8_2, legacy=False, legit=False,
         input="backend owner record of veh01 re-assigned to attacker account (Subaru/dealer-portal class)",
         expected={False: "Executed (undetected)", True: "Vehicle Security Module"}),
    dict(test_id="8.3", attack="Compromised backend command", fn=case_8_3, legacy=False, legit=False,
         input="insider sends validly MACed unlock to the TCU with no user request",
         expected={False: "Executed (undetected)", True: "Vehicle Security Module"}),
    dict(test_id="8.4", attack="Compromised TCU firmware", fn=case_8_4, legacy=False, legit=False,
         input="TCU writes SecOC-signed unlock frame directly to CAN",
         expected={False: "Executed (undetected)", True: "Gateway DROP"}),
    dict(test_id="8.5", attack="Thief enrols phone in car", fn=case_8_5, legacy=False, legit=False,
         input="thief approves own phone on the in-car screen; owner cancels within the waiting period",
         expected={False: "Executed (undetected)", True: "Vehicle Security Module"}, baseline_kw=dict(cooling_off_s=0.0)),
    dict(test_id="8.6", attack="Shared-key over-reach", fn=case_8_6, legacy=False, legit=False,
         input="friend with lock/unlock-only access tries remote engine start",
         expected={False: "Executed (undetected)", True: "Vehicle Security Module"}),
    dict(test_id="8.7", attack="Headlight CAN injection", fn=case_8_7, legacy=True, legit=False,
         input="legacy car (no SecOC): unplug headlight, inject unlock on its wiring (RAV4 class)",
         expected={False: "Executed (undetected)", True: "Tamper Guard"}),
    dict(test_id="8.8", attack="Hacked TCU, legacy car", fn=case_8_8, legacy=True, legit=False,
         input="legacy car (no SecOC): TCU writes unlock directly; is it detected/prevented?",
         expected={False: "Executed (undetected)", True: "Gateway DROP"}),
    dict(test_id="8.10", attack="Hacked TCU (provenance only)", fn=case_8_10, legacy=False, legit=False,
         input="today's SecOC car + provenance monitor only: TCU writes a signed unlock directly",
         expected={False: "Executed (undetected)", True: "Executed, DETECTED by Provenance"},
         proposed_kw=PROVENANCE_ONLY),
    dict(test_id="8.11", attack="Insider command (prov. only)", fn=case_8_11, legacy=False, legit=False,
         input="today's SecOC car + provenance monitor only: backend pushes unlock with no user request",
         expected={False: "Executed (undetected)", True: "Executed, DETECTED by Provenance"},
         proposed_kw=PROVENANCE_ONLY),
    dict(test_id="8.9", attack="- (owner during lockdown)", fn=case_8_9, legacy=False, legit=True,
         input="after a blocked injection, owner unlocks from the app",
         expected={False: "Executed (undetected)", True: "Executed (undetected)"}),
)


def run_case(case: dict, proposed: bool, app_mutator=None):
    kw = dict(case.get("proposed_kw", {})) if proposed else dict(case.get("baseline_kw", {}))
    if case["test_id"] == "8.5" and not proposed:
        lab = Lab(proposed=True, legacy=case["legacy"], **kw)  # same vault, no waiting period
        lab.expect_blocked = False
    else:
        lab = Lab(proposed=proposed, legacy=case["legacy"], **kw)
    if app_mutator is not None:
        app_mutator(lab.app)
    state_ok, events, detail = case["fn"](lab)
    layer, reason = _layer(events)
    expected = case["expected"][proposed]
    passed = state_ok and layer == expected
    mode = "Proposed" if proposed else "Baseline"
    if not passed:
        status = "FAIL"
        outcome = f"{layer} ({reason}; {detail}; expected {expected})"
    else:
        status = "PASS" if proposed else ("-" if case["legit"] else "(baseline)")
        outcome = f"{layer} ({reason}; {detail})"
    return dict(test_id=case["test_id"], attack=case["attack"], owner=OWNER, mode=mode,
                input=case["input"], observed_outcome=outcome, pass_fail=status), passed


# --- measurements -------------------------------------------------------------------

def measure(n_commands: int = 300) -> dict:
    from vehicle_trust.cantp import segment
    out: dict = {}
    # 1. bus cost of one remote command
    lab = Lab(proposed=True)
    sizes = []
    for i in range(20):
        msg = lab.phone.intent("veh01", "unlock" if i % 2 else "lock", lab.clock())
        sizes.append(len(json.dumps(msg, separators=(",", ":")).encode()))
    payload = int(statistics.mean(sizes))
    frames = len(segment(b"x" * payload, 0x6A0))
    bits_per_frame = 111 + 24  # classical CAN, 8 data bytes, 11-bit ID, plus worst-case-ish stuffing
    out["command_cost"] = dict(
        baseline_frames=1, proposed_frames=frames + 1, signed_message_bytes=payload,
        proposed_bus_time_ms_500kbps=round((frames + 1) * bits_per_frame / 500_000 * 1000, 2),
        baseline_bus_time_ms_500kbps=round(bits_per_frame / 500_000 * 1000, 3),
        can_fd_64B_frames=-(-payload // 62) + 1,
        note="classical CAN with JSON encoding; a binary encoding and CAN FD cut this by ~10x")
    # 2. signature verification cost (Python 'cryptography', this machine)
    msg = lab.phone.intent("veh01", "lock", lab.clock())
    t = time.perf_counter()
    for _ in range(200):
        verify(lab.phone.public_b64, msg["type"], msg["body"], msg["sig"])
    out["ecdsa_p256_verify_ms"] = round((time.perf_counter() - t) / 200 * 1000, 3)
    # 3. false positives over many legitimate commands (proposed, all monitors on)
    lab = Lab(proposed=True)
    actions = ["unlock", "lock", "horn_lights", "climate_on", "climate_off", "engine_start", "engine_stop", "lock"]
    lab.mark()
    ok = 0
    for i in range(n_commands):
        lab.clock.t += 7  # stay under the 10/min command limit
        lab.park()
        r = lab.command(actions[i % len(actions)], phone=lab.phone)
        ok += r.status_code in (200, 409)
    alerts = [e for e in lab.events() if e["outcome"] == "alert"]
    out["false_positives"] = dict(legit_commands=n_commands, alerts=len(alerts),
                                  rate=len(alerts) / n_commands)
    # 4. time from unplugging the headlight to the bus guard arming (sim time)
    lab = Lab(proposed=True)
    net = lab.net
    net.tick()
    net.segment("body").detach(net.lighting)
    t0 = lab.clock.t
    while not net.sentinel.status()["armed"]:
        lab.clock.t += 0.01
        net.tick()
    out["tamper_arm_latency_s"] = round(lab.clock.t - t0, 3)
    out["tamper_arm_latency_note"] = "3 missed 100 ms heartbeats; real deployments tune per ECU"
    return out


def run_suite(results_dir: str | Path = "results", app_mutator=None, metrics: bool = True):
    rows, all_passed = [], True
    for case in CASES:
        for proposed in (False, True):
            row, passed = run_case(case, proposed, app_mutator=app_mutator)
            rows.append(row)
            all_passed = all_passed and passed
    results_dir = Path(results_dir)
    write_member_csv(results_dir / "member8.csv", rows)
    if metrics:
        (results_dir / "research_metrics.json").write_text(json.dumps(measure(), indent=2))
    return rows, all_passed


def main() -> None:
    print("=" * 78)
    print("MEMBER 8 (research): industry baseline vs. vehicle-anchored + provenance + tamper guard")
    print("=" * 78)
    root = Path(__file__).resolve().parent / "results"
    rows, all_passed = run_suite(root)
    for r in rows:
        print(f"[{r['test_id']}] {r['attack']:<28} {r['mode']:<9} -> {r['observed_outcome'][:70]:<70} [{r['pass_fail']}]")
    print("-" * 78)
    print(json.dumps(json.loads((root / "research_metrics.json").read_text()), indent=2))
    print("=" * 78)
    print(f"Overall research suite result: {'ALL PASSED' if all_passed else 'FAILED'}")
    if not all_passed:
        sys.exit(1)


if __name__ == "__main__":
    main()
