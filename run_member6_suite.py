"""Member 6 suite runner: telemetry authenticity, freshness, and replay protection."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from cloud_api.app import create_app
from testing.clock_utils import epoch_sim_clock
from testing.lab_fixtures import LAB_USERS
from testing.suite_utils import derive_stopping_layer, evaluate_layer_row, write_member_csv

CASES = (
    {
        "test_id": "6.1",
        "attack": "- (legitimate)",
        "is_legitimate": True,
        "input": "Cloud unlock veh01 -> CAN 0x2A1 -> signed telemetry seq=2",
        "expected": {
            False: (True, "unlocked", "unlocked", "N/A (Allowed)"),
            True: (True, "unlocked", "unlocked", "N/A (Allowed)"),
        },
    },
    {
        "test_id": "6.2",
        "attack": "Telemetry payload tamper",
        "is_legitimate": False,
        "input": "adapter.alter_next(door='unlocked') on locked veh01 telemetry",
        "expected": {
            False: (True, "unlocked", "locked", "N/A (Allowed)"),
            True: (False, "locked", "locked", "Telemetry Validator"),
        },
    },
    {
        "test_id": "6.3",
        "attack": "Telemetry replay (stale seq)",
        "is_legitimate": False,
        "input": "Replay old valid seq=2 ('unlocked') when seq=3 is 'locked'",
        "expected": {
            False: (True, "unlocked", "locked", "N/A (Allowed)"),
            True: (False, "locked", "locked", "Telemetry Validator"),
        },
    },
    {
        "test_id": "6.4",
        "attack": "Expired telemetry",
        "is_legitimate": False,
        "input": "Valid signed telemetry delayed +125s (> max_age=120s)",
        "expected": {
            False: (True, "unlocked", "locked", "N/A (Allowed)"),
            True: (False, "locked", "locked", "Telemetry Validator"),
        },
    },
)


def run_case(
    case: dict,
    *,
    secure: bool,
    app_mutator=None,
) -> tuple[dict[str, str], bool, list[dict]]:
    """Run one Member 6 case in fresh isolated state and return (row, passed, case_events)."""
    test_id = case["test_id"]
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, _ = epoch_sim_clock()
        app = create_app(
            secure=secure,
            clock=sim_clock.now,
            db=str(Path(tmp) / f"{test_id}_{secure}.sqlite"),
        )
        if secure and app_mutator is not None:
            app_mutator(app)

        client = app.test_client()
        validator = app.config["TELEMETRY"]
        adapter = app.config["TELEMETRY_ADAPTER"]
        pub = app.config["TELEMETRY_PUBLISHERS"]["veh01"]
        receiver = app.config["ECU"].receivers["veh01"]
        net = app.config["VEHICLES"]["veh01"]

        if test_id == "6.1":
            r_login = client.post(
                "/login",
                json={"username": "alaina", "password": LAB_USERS["alaina"]},
                headers={"X-Test-Id": f"{test_id}-login"},
            )
            assert r_login.status_code == 200
            tok = r_login.get_json()["token"]
            r = client.post(
                "/vehicle/veh01/command",
                json={"action": "unlock"},
                headers={"Authorization": f"Bearer {tok}", "X-Test-Id": test_id},
            )
            accepted = bool(r.get_json()["accepted"])
        elif test_id == "6.2":
            adapter.alter_next(door="unlocked")
            res = receiver.publish_snapshot(door="locked", test_id=test_id)
            accepted = res.accepted
        elif test_id == "6.3":
            old_unlocked = pub.publish("unlocked", battery=85, speed_kph=0)
            assert adapter.forward(old_unlocked, test_id=f"{test_id}-setup1").accepted is True
            rec_locked = pub.publish("locked", battery=85, speed_kph=0)
            assert adapter.forward(rec_locked, test_id=f"{test_id}-setup2").accepted is True
            adapter.replay_next(old_unlocked)
            res = receiver.publish_snapshot(door="locked", test_id=test_id)
            accepted = res.accepted
        else:  # 6.4
            stale_rec = pub.publish("unlocked", battery=85, speed_kph=0)
            sim_clock.advance(125.0)
            res = adapter.forward(stale_rec, test_id=test_id)
            accepted = res.accepted

        cloud_door = validator.last_verified("veh01")["door"]
        ecu_door = net.ecu.state.value
        all_events = [e for e in app.config["EVENTS"].snapshot() if e["test_id"] == test_id]
        obs_layer, reason = derive_stopping_layer(all_events)

        exp_acc, exp_cloud, exp_ecu, exp_layer = case["expected"][secure]
        state_ok = (accepted == exp_acc) and (cloud_door == exp_cloud) and (ecu_door == exp_ecu)
        detail = f"{reason}; cloud={cloud_door}; ecu={ecu_door}"

        row, passed = evaluate_layer_row(
            test_id=test_id,
            attack=case["attack"],
            owner="M6",
            mode="Secured" if secure else "Vulnerable",
            input_desc=case["input"],
            expected_layer=exp_layer,
            observed_layer=obs_layer,
            evidence_detail=detail,
            state_ok=state_ok,
            is_legitimate=case["is_legitimate"],
        )
        return row, passed, all_events


def run_suite(results_dir: str | Path = "results", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    """Execute all Member 6 cases in Vulnerable and Secured modes and write CSV + JSONL evidence."""
    rows: list[dict[str, str]] = []
    collected_events: list[dict] = []
    all_passed = True
    for case in CASES:
        for secure in (False, True):
            row, passed, ev = run_case(case, secure=secure, app_mutator=app_mutator)
            rows.append(row)
            collected_events.extend(ev)
            if not passed:
                all_passed = False

    out_dir = Path(results_dir)
    write_member_csv(out_dir / "member6.csv", rows)
    with (out_dir / "member6_events.jsonl").open("w", encoding="utf-8") as f:
        for ev in collected_events:
            f.write(json.dumps(ev, sort_keys=True) + "\n")
    return rows, all_passed


def main() -> None:
    print("=" * 70)
    print("MEMBER 6: Signed Telemetry Validator & Freshness Suite")
    print("=" * 70)
    rows, all_passed = run_suite()
    for r in rows:
        print(f"[{r['test_id']}] {r['attack']:<28} {r['mode']:<10} -> {r['observed_outcome']:<48} [{r['pass_fail']}]")
    print("=" * 70)
    print("Results written to results/member6.csv and results/member6_events.jsonl")
    print(f"Overall suite result: {'ALL PASSED' if all_passed else 'FAILED'}")
    print("=" * 70)
    if not all_passed:
        sys.exit(1)


if __name__ == "__main__":
    main()
