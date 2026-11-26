"""Member 4 suite runner: SMS command spoofing, key authentication, and replay protection."""
from __future__ import annotations

import repo_paths  # noqa: F401  (makes tcu_gateway importable)

import sys
import tempfile
from pathlib import Path

from cloud_api.app import create_app
from tcu_gateway.sms import make_sms_text
from testing.clock_utils import epoch_sim_clock
from testing.lab_fixtures import LAB_TRUSTED_SMS
from testing.suite_utils import derive_stopping_layer, evaluate_layer_row, write_member_csv

CASES = (
    {
        "test_id": "4.1",
        "attack": "- (legitimate)",
        "is_legitimate": True,
        "input": "Signed SMS JSON (veh01, source=sms) via POST /sms/send",
        "expected": {
            False: (True, "unlocked", 1, "N/A (Allowed)"),
            True: (True, "unlocked", 1, "N/A (Allowed)"),
        },
    },
    {
        "test_id": "4.2",
        "attack": "SMS spoof (unstructured)",
        "is_legitimate": False,
        "input": "Spoofed owner number +15550001111 sending 'UNLOCK veh01'",
        "expected": {
            False: (True, "unlocked", 1, "N/A (Allowed)"),
            True: (False, "locked", 0, "SMS Parser"),
        },
    },
    {
        "test_id": "4.3",
        "attack": "SMS spoof (bad HMAC key)",
        "is_legitimate": False,
        "input": "Signed JSON SMS w/ attacker key b'X'*32 via SMS -> TCU",
        "expected": {
            False: (True, "unlocked", 1, "N/A (Allowed)"),
            True: (False, "locked", 0, "TCU Validator"),
        },
    },
    {
        "test_id": "4.4",
        "attack": "SMS replay",
        "is_legitimate": False,
        "input": "Resend captured legitimate SMS via SMSEmulator.resend",
        "expected": {
            False: (True, "unlocked", 2, "N/A (Allowed)"),
            True: (False, "unlocked", 1, "TCU Replay Store"),
        },
    },
)


def run_case(case: dict, *, secure: bool, app_mutator=None) -> tuple[dict[str, str], bool]:
    """Run one Member 4 SMS case in fresh isolated state and evaluate expected layer."""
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
        sms_key = app.config["SMS_KEYS"][("veh01", "sms", "v1")]
        owner_num = LAB_TRUSTED_SMS["veh01"]

        if test_id == "4.1":
            payload_text = make_sms_text("veh01", sms_key, int_clock(), action="unlock") if secure else "UNLOCK veh01"
            r = client.post(
                "/sms/send",
                json={"sender": "+19995550000" if secure else owner_num, "text": payload_text},
                headers={"X-Test-Id": test_id},
            )
            accepted = bool(r.get_json()["accepted"])
        elif test_id == "4.2":
            r = client.post(
                "/sms/send",
                json={"sender": owner_num, "text": "UNLOCK veh01"},
                headers={"X-Test-Id": test_id},
            )
            accepted = bool(r.get_json()["accepted"])
        elif test_id == "4.3":
            forged = make_sms_text("veh01", b"X" * 32, int_clock(), action="unlock")
            if secure:
                r = client.post(
                    "/sms/send",
                    json={"sender": owner_num, "text": forged},
                    headers={"X-Test-Id": test_id},
                )
                accepted = bool(r.get_json()["accepted"])
            else:
                res = app.config["GATEWAY"].handle_wire(forged.encode("utf-8"), ingress="sms", test_id=test_id)
                accepted = res.accepted
        else:  # 4.4
            emu = app.config["SMS_EMULATOR"]
            first_text = make_sms_text("veh01", sms_key, int_clock(), action="unlock") if secure else "UNLOCK veh01"
            first = emu.send(owner_num, first_text, test_id=f"{test_id}-setup")
            assert first.accepted is True
            second = emu.resend(0, test_id=test_id)
            accepted = second.accepted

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
            owner="M4",
            mode="Secured" if secure else "Vulnerable",
            input_desc=case["input"],
            expected_layer=exp_layer,
            observed_layer=obs_layer,
            evidence_detail=detail,
            state_ok=state_ok,
            is_legitimate=case["is_legitimate"],
        )


def run_suite(results_dir: str | Path = "results", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    """Execute all Member 4 cases in Vulnerable and Secured modes and write results/member4.csv."""
    rows: list[dict[str, str]] = []
    all_passed = True
    for case in CASES:
        for secure in (False, True):
            row, passed = run_case(case, secure=secure, app_mutator=app_mutator)
            rows.append(row)
            if not passed:
                all_passed = False
    write_member_csv(Path(results_dir) / "member4.csv", rows)
    return rows, all_passed


def main() -> None:
    print("=" * 70)
    print("MEMBER 4: SMS Command Entry Path & Spoofing Resistance Suite")
    print("=" * 70)
    rows, all_passed = run_suite()
    for r in rows:
        print(f"[{r['test_id']}] {r['attack']:<26} {r['mode']:<10} -> {r['observed_outcome']:<48} [{r['pass_fail']}]")
    print("=" * 70)
    print("Results written to results/member4.csv")
    print(f"Overall suite result: {'ALL PASSED' if all_passed else 'FAILED'}")
    print("=" * 70)
    if not all_passed:
        sys.exit(1)


if __name__ == "__main__":
    main()
