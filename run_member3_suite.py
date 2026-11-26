"""Member 3 suite runner: TCU command authentication, freshness, ingress, and replay store."""
from __future__ import annotations

import repo_paths  # noqa: F401  (makes tcu_gateway importable)

import sys
import tempfile
from pathlib import Path

from cloud_api.app import create_app
from tcu_gateway import make_command
from testing.clock_utils import epoch_sim_clock
from testing.lab_fixtures import LAB_USERS
from testing.suite_utils import derive_stopping_layer, evaluate_layer_row, write_member_csv

CASES = (
    {
        "test_id": "3.1",
        "attack": "- (legitimate)",
        "is_legitimate": True,
        "input": "alaina signed cloud unlock veh01 via CommandTap -> Gateway -> ECU",
        "expected": {
            False: (True, "unlocked", 1, "N/A (Allowed)"),
            True: (True, "unlocked", 1, "N/A (Allowed)"),
        },
    },
    {
        "test_id": "3.2",
        "attack": "Cloud command replay",
        "is_legitimate": False,
        "input": "Capture C1 at CommandTap -> replay identical C1 to Gateway.handle",
        "expected": {
            False: (True, "unlocked", 2, "N/A (Allowed)"),
            True: (False, "unlocked", 1, "TCU Replay Store"),
        },
    },
    {
        "test_id": "3.3",
        "attack": "Forged HMAC command",
        "is_legitimate": False,
        "input": "Signed cloud unlock veh01 using attacker key b'X'*32",
        "expected": {
            False: (True, "unlocked", 1, "N/A (Allowed)"),
            True: (False, "locked", 0, "TCU Validator"),
        },
    },
    {
        "test_id": "3.4",
        "attack": "Expired timestamp",
        "is_legitimate": False,
        "input": "Signed cloud unlock veh01 with timestamp 35s old (> max_age=30s)",
        "expected": {
            False: (True, "unlocked", 1, "N/A (Allowed)"),
            True: (False, "locked", 0, "TCU Validator"),
        },
    },
    {
        "test_id": "3.5",
        "attack": "Ingress source mismatch",
        "is_legitimate": False,
        "input": "Valid SMS-signed command delivered over cloud ingress",
        "expected": {
            False: (True, "unlocked", 1, "N/A (Allowed)"),
            True: (False, "locked", 0, "TCU Validator"),
        },
    },
)


def run_case(case: dict, *, secure: bool, app_mutator=None) -> tuple[dict[str, str], bool]:
    """Run one Member 3 case backed by real M5 ECU execution count."""
    test_id = case["test_id"]
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, int_clock = epoch_sim_clock()
        app = create_app(
            secure=secure,
            clock=sim_clock.now,
            db=str(Path(tmp) / f"{test_id}_{secure}.sqlite"),
        )
        if secure and app_mutator is not None:
            app_mutator(app)

        client = app.test_client()
        gw = app.config["GATEWAY"]
        tap = app.config["COMMAND_TAP"]
        r_login = client.post(
            "/login",
            json={"username": "alaina", "password": LAB_USERS["alaina"]},
            headers={"X-Test-Id": f"{test_id}-login"},
        )
        assert r_login.status_code == 200
        tok = r_login.get_json()["token"]

        if test_id == "3.1":
            r = client.post(
                "/vehicle/veh01/command",
                json={"action": "unlock"},
                headers={"Authorization": f"Bearer {tok}", "X-Test-Id": test_id},
            )
            accepted = bool(r.get_json()["accepted"])
        elif test_id == "3.2":
            r1 = client.post(
                "/vehicle/veh01/command",
                json={"action": "unlock"},
                headers={"Authorization": f"Bearer {tok}", "X-Test-Id": f"{test_id}-setup"},
            )
            assert r1.status_code == 200
            c1 = tap.last_captured["veh01"]
            res = tap.replay(c1, test_id=test_id)
            accepted = res.accepted
        elif test_id == "3.3":
            forged = make_command("veh01", b"X" * 32, int_clock(), action="unlock", source="cloud")
            res = gw.handle(forged, ingress="cloud", test_id=test_id)
            accepted = res.accepted
        elif test_id == "3.4":
            stale = make_command(
                "veh01",
                app.config["CLOUD_KEYS"][("veh01", "cloud", "v1")],
                int_clock() - 35,
                action="unlock",
                source="cloud",
            )
            res = gw.handle(stale, ingress="cloud", test_id=test_id)
            accepted = res.accepted
        else:  # 3.5
            sms_signed = make_command(
                "veh01",
                app.config["SMS_KEYS"][("veh01", "sms", "v1")],
                int_clock(),
                action="unlock",
                source="sms",
            )
            res = gw.handle(sms_signed, ingress="cloud", test_id=test_id)
            accepted = res.accepted

        net = app.config["VEHICLES"]["veh01"]
        door = net.ecu.state.value
        count = net.ecu.execution_count
        ev = [e for e in app.config["EVENTS"].snapshot() if e["test_id"] == test_id]
        obs_layer, reason = derive_stopping_layer(ev)

        exp_acc, exp_door, exp_count, exp_layer = case["expected"][secure]
        state_ok = (accepted == exp_acc) and (door == exp_door) and (count == exp_count)
        detail = f"{reason}; Door: {door.upper()}; exec count: {count}"

        return evaluate_layer_row(
            test_id=test_id,
            attack=case["attack"],
            owner="M3",
            mode="Secured" if secure else "Vulnerable",
            input_desc=case["input"],
            expected_layer=exp_layer,
            observed_layer=obs_layer,
            evidence_detail=detail,
            state_ok=state_ok,
            is_legitimate=case["is_legitimate"],
        )


def run_suite(results_dir: str | Path = "results", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    """Execute all Member 3 cases in Vulnerable and Secured modes and write results/member3.csv."""
    rows: list[dict[str, str]] = []
    all_passed = True
    for case in CASES:
        for secure in (False, True):
            row, passed = run_case(case, secure=secure, app_mutator=app_mutator)
            rows.append(row)
            if not passed:
                all_passed = False
    write_member_csv(Path(results_dir) / "member3.csv", rows)
    return rows, all_passed


def main() -> None:
    print("=" * 70)
    print("MEMBER 3: TCU Command Gateway Authentication & Replay Store Suite")
    print("=" * 70)
    rows, all_passed = run_suite()
    for r in rows:
        print(f"[{r['test_id']}] {r['attack']:<24} {r['mode']:<10} -> {r['observed_outcome']:<48} [{r['pass_fail']}]")
    print("=" * 70)
    print("Results written to results/member3.csv")
    print(f"Overall suite result: {'ALL PASSED' if all_passed else 'FAILED'}")
    print("=" * 70)
    if not all_passed:
        sys.exit(1)


if __name__ == "__main__":
    main()
