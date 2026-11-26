"""Member 7 (hardening extensions) suite: login brute force, credential leak,
in-vehicle CAN authentication (SecOC), CAN IDS detection, and key rotation.

Writes results/member7.csv in the same format as the Member 1..6 suites so
run_all.py includes it in the consolidated before/after table.
"""
from __future__ import annotations

import sys
from pathlib import Path

import repo_paths  # noqa: F401  (makes tcu_gateway importable)

from attacks.rogue_node import RogueNode
from cloud_api.app import create_app
from config import TestbedConfig
from shared.can_frame import DOOR_CMD_ID, UNLOCK, CanFrame
from tcu_gateway import make_command
from testing.lab_fixtures import LAB_USERS
from testing.suite_utils import _get, evaluate_layer_row, write_member_csv

OWNER = "M7"


class _Clock:
    def __init__(self, t: float = 1_700_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


CASES = (
    {"test_id": "7.1", "attack": "- (legitimate)", "is_legitimate": True,
     "input": "alaina logs in and unlocks veh01 (hashed password, SecOC frame, IDS on)",
     "expected": {False: "N/A (Allowed)", True: "N/A (Allowed)"}},
    {"test_id": "7.2", "attack": "Password brute force", "is_legitimate": False,
     "input": "29 wrong passwords for alaina, then the right one",
     "expected": {False: "N/A (Allowed)", True: "Login Guard"}},
    {"test_id": "7.3", "attack": "Credential store leak", "is_legitimate": False,
     "input": "attacker logs in with the value read from the leaked user store",
     "expected": {False: "N/A (Allowed)", True: "Password Hashing"}},
    {"test_id": "7.4", "attack": "Compromised body-bus ECU", "is_legitimate": False,
     "input": "node on the door ECU's own segment injects 0x2A0 unlock (parked)",
     "expected": {False: "N/A (Allowed)", True: "SecOC reject"}},
    {"test_id": "7.5", "attack": "Compromised telematics node", "is_legitimate": False,
     "input": "node on telematics segment injects 0x2A0 unlock; gateway route allows it",
     "expected": {False: "N/A (Allowed)", True: "SecOC reject"}},
    {"test_id": "7.6", "attack": "CAN frame replay", "is_legitimate": False,
     "input": "sniff a legit unlock frame, wait for lock, replay it on the body bus",
     "expected": {False: "N/A (Allowed)", True: "SecOC reject"}},
    {"test_id": "7.7", "attack": "Diagnostic bus flood", "is_legitimate": False,
     "input": "rogue on diagnostic segment sends 100 x 0x7DF frames",
     "expected": {False: "Not detected", True: "CAN IDS (detected)"}},
    {"test_id": "7.8", "attack": "Stolen command key", "is_legitimate": False,
     "input": "forge unlock with leaked v1 cloud key after rotation + grace period",
     "expected": {False: "N/A (Allowed)", True: "TCU Validator"}},
)


def _layer(events, http_status: int | None = None) -> tuple[str, str]:
    """Stopping/detecting layer from observed events only (most specific first)."""
    for e in events:
        if _get(e, "component") == "door_ecu" and _get(e, "outcome") == "rejected" \
                and str(_get(e, "reason")).startswith("can_auth"):
            return "SecOC reject", _get(e, "reason")
    for e in events:
        if _get(e, "component") == "tcu" and _get(e, "outcome") == "rejected":
            return "TCU Validator", _get(e, "reason")
    cloud = [e for e in events if _get(e, "component") == "cloud_api"]
    if cloud and _get(cloud[-1], "outcome") == "rejected":  # judge the final login attempt
        reason = _get(cloud[-1], "reason")
        if reason in ("account_locked", "client_throttled"):
            return "Login Guard", reason
        if reason == "bad_credentials":
            return "Password Hashing", reason
    alerts = [e for e in events if _get(e, "component") == "can_ids"]
    if alerts:
        return "CAN IDS (detected)", ",".join(sorted({_get(a, "reason") for a in alerts}))
    for e in events:
        if _get(e, "component") == "door_ecu" and _get(e, "outcome") == "accepted":
            return "N/A (Allowed)", "accepted"
    if http_status is not None and 200 <= http_status < 300:
        return "N/A (Allowed)", f"http_{http_status}"
    return "Not detected", "none"


def _chrono(journal) -> list[dict]:
    """All journal events, oldest first (snapshot() is newest-first)."""
    return journal.snapshot(1000)[::-1]


def _login(c, user="alaina", pw=None):
    r = c.post("/login", json={"username": user, "password": LAB_USERS[user] if pw is None else pw})
    tok = (r.get_json() or {}).get("token")
    return r, ({"Authorization": f"Bearer {tok}"} if tok else {})


def _park(app, vid="veh01"):
    app.config["ECU"].set_speed(vid, 0, broadcast=True)


def run_case(case: dict, secure: bool, app_mutator=None):
    tid = case["test_id"]
    clock = _Clock()
    cfg = TestbedConfig.from_mode("secured" if secure else "vulnerable", key_grace_s=30)
    app = create_app(config=cfg, clock=clock)
    if app_mutator is not None:
        app_mutator(app)
    c = app.test_client()
    journal = app.config["EVENTS"]
    net = app.config["VEHICLES"]["veh01"]
    start = len(_chrono(journal))
    status = None
    _, admin = _login(c)

    if tid == "7.1":
        start = len(_chrono(journal))
        r = c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=admin)
        status = r.status_code
        state_ok = status == 200 and net.ecu.state.value == "unlocked"
    elif tid == "7.2":
        start = len(_chrono(journal))
        for i in range(29):
            c.post("/login", json={"username": "alaina", "password": f"guess{i}"})
        r, _ = _login(c)
        status = r.status_code
        state_ok = (status == 429) if secure else (status == 200)
    elif tid == "7.3":
        leaked = app.config["CREDENTIALS"].records["alaina"]
        start = len(_chrono(journal))
        r, _ = _login(c, pw=leaked)
        status = r.status_code
        state_ok = (status == 401) if secure else (status == 200)
    elif tid in ("7.4", "7.5"):
        _park(app)
        rogue = RogueNode("compromised")
        rogue.attach(net.segment("body" if tid == "7.4" else "telematics"))
        start = len(_chrono(journal))
        rogue.inject_unlock()
        state_ok = net.ecu.state.value == ("locked" if secure else "unlocked")
    elif tid == "7.6":
        sniffer = RogueNode("sniffer")
        sniffer.attach(net.segment("body"))
        c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=admin)
        c.post("/vehicle/veh01/command", json={"action": "lock"}, headers=admin)
        captured = next(f for f in sniffer.captured if f.arb_id == DOOR_CMD_ID and f.data[0] == UNLOCK)
        _park(app)
        start = len(_chrono(journal))
        sniffer.replay(captured)
        state_ok = net.ecu.state.value == ("locked" if secure else "unlocked")
    elif tid == "7.7":
        rogue = RogueNode("rogue")
        rogue.attach(net.segment("diagnostic"))
        start = len(_chrono(journal))
        for _ in range(100):
            rogue.send(CanFrame(0x7DF, bytes([0x02, 0x01, 0x00])))
        state_ok = net.ecu.state.value == "locked"
    elif tid == "7.8":
        stolen = app.config["CLOUD_KEYS"][("veh01", "cloud", "v1")]
        c.post("/admin/rotate-keys", json={"vehicle_id": "veh01"}, headers=admin)
        clock.t += 31
        _park(app)
        start = len(_chrono(journal))
        r = app.config["COMMAND_TAP"].send(make_command("veh01", stolen, int(clock()), action="unlock"))
        state_ok = net.ecu.state.value == ("locked" if secure else "unlocked") and r.accepted != secure
    else:
        raise ValueError(tid)

    events = _chrono(journal)[start:]
    layer, reason = _layer(events, status)
    detail = f"{reason}; Door: {net.ecu.state.value.upper()}; exec count: {net.ecu.execution_count}"
    if status is not None:
        detail = f"{reason}; HTTP {status}; Door: {net.ecu.state.value.upper()}"
    return evaluate_layer_row(
        test_id=tid, attack=case["attack"], owner=OWNER,
        mode="Secured" if secure else "Vulnerable", input_desc=case["input"],
        expected_layer=case["expected"][secure], observed_layer=layer,
        evidence_detail=detail, state_ok=state_ok, is_legitimate=case["is_legitimate"],
    )


def run_suite(results_dir: str | Path = "results", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    rows: list[dict[str, str]] = []
    all_passed = True
    for case in CASES:
        for secure in (False, True):
            row, passed = run_case(case, secure=secure, app_mutator=app_mutator)
            rows.append(row)
            all_passed = all_passed and passed
    write_member_csv(Path(results_dir) / "member7.csv", rows)
    return rows, all_passed


def main() -> None:
    print("=" * 70)
    print("MEMBER 7: Hardening Extensions (login, SecOC, CAN IDS, key rotation)")
    print("=" * 70)
    rows, all_passed = run_suite(Path(__file__).resolve().parent / "results")
    for r in rows:
        print(f"[{r['test_id']}] {r['attack']:<28} {r['mode']:<10} -> {r['observed_outcome']:<52} [{r['pass_fail']}]")
    print("=" * 70)
    print("Results written to results/member7.csv")
    print(f"Overall suite result: {'ALL PASSED' if all_passed else 'FAILED'}")
    print("=" * 70)
    if not all_passed:
        sys.exit(1)


if __name__ == "__main__":
    main()
