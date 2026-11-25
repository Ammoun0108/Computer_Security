"""Member 1 suite runner: Driver App authentication, token expiry, and logout revocation."""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from cloud_api.app import create_app
from testing.clock_utils import epoch_sim_clock
from testing.lab_fixtures import LAB_USERS
from testing.suite_utils import derive_stopping_layer, evaluate_layer_row, write_member_csv

CASES = (
    {
        "test_id": "1.1",
        "attack": "- (legitimate)",
        "is_legitimate": True,
        "input": "alaina valid login -> POST /vehicle/veh01/command {unlock}",
        "expected": {
            False: (200, "unlocked", 1, "N/A (Allowed)"),
            True: (200, "unlocked", 1, "N/A (Allowed)"),
        },
    },
    {
        "test_id": "1.2",
        "attack": "Forged bearer token",
        "is_legitimate": False,
        "input": "Authorization: Bearer forged-token -> POST /vehicle/veh01/command",
        "expected": {
            False: (401, "locked", 0, "TokenAuth"),
            True: (401, "locked", 0, "TokenAuth"),
        },
    },
    {
        "test_id": "1.3",
        "attack": "Expired token",
        "is_legitimate": False,
        "input": "login (ttl=60s) -> advance +61s -> POST /vehicle/veh01/command {unlock}",
        "expected": {
            False: (200, "unlocked", 1, "N/A (Allowed)"),
            True: (401, "locked", 0, "TokenAuth"),
        },
    },
    {
        "test_id": "1.4",
        "attack": "Revoked token command",
        "is_legitimate": False,
        "input": "login -> POST /logout -> reuse token on POST /vehicle/veh01/command",
        "expected": {
            False: (200, "unlocked", 1, "N/A (Allowed)"),
            True: (401, "locked", 0, "TokenAuth"),
        },
    },
    {
        "test_id": "1.5",
        "attack": "Revoked token status",
        "is_legitimate": False,
        "input": "login -> POST /logout -> reuse token on GET /vehicle/veh01/status",
        "expected": {
            False: (200, "locked", 0, "N/A (Allowed)"),
            True: (401, "locked", 0, "TokenAuth"),
        },
    },
)


def run_case(case: dict, *, secure: bool, app_mutator=None) -> tuple[dict[str, str], bool]:
    """Run one Member 1 case in fresh isolated state and evaluate expected layer."""
    test_id = case["test_id"]
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, _ = epoch_sim_clock()
        app = create_app(
            secure=secure,
            ttl=60,
            clock=sim_clock.now,
            db=str(Path(tmp) / f"{test_id}_{secure}.sqlite"),
        )
        if secure and app_mutator is not None:
            app_mutator(app)

        client = app.test_client()
        token = None
        if test_id != "1.2":
            r_login = client.post(
                "/login",
                json={"username": "alaina", "password": LAB_USERS["alaina"]},
                headers={"X-Test-Id": f"{test_id}-setup"},
            )
            assert r_login.status_code == 200
            token = r_login.get_json()["token"]
        else:
            token = "forged-token"

        headers = {"Authorization": f"Bearer {token}", "X-Test-Id": test_id}

        if test_id == "1.3":
            sim_clock.advance(61.0)
        elif test_id in ("1.4", "1.5"):
            client.post("/logout", headers={"Authorization": f"Bearer {token}", "X-Test-Id": f"{test_id}-logout"})

        if test_id == "1.5":
            resp = client.get("/vehicle/veh01/status", headers=headers)
        else:
            resp = client.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=headers)

        net = app.config["VEHICLES"]["veh01"]
        door = net.ecu.state.value
        count = net.ecu.execution_count
        ev = [e for e in app.config["EVENTS"].snapshot() if e["test_id"] == test_id]
        obs_layer, reason = derive_stopping_layer(ev, http_status=resp.status_code)

        exp_code, exp_door, exp_count, exp_layer = case["expected"][secure]
        state_ok = (resp.status_code == exp_code) and (door == exp_door) and (count == exp_count)
        detail = f"{reason}; HTTP {resp.status_code}; Door: {door.upper()}; exec count: {count}"

        return evaluate_layer_row(
            test_id=test_id,
            attack=case["attack"],
            owner="M1",
            mode="Secured" if secure else "Vulnerable",
            input_desc=case["input"],
            expected_layer=exp_layer,
            observed_layer=obs_layer,
            evidence_detail=detail,
            state_ok=state_ok,
            is_legitimate=case["is_legitimate"],
        )


def run_suite(results_dir: str | Path = "results", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    """Execute all Member 1 cases in Vulnerable and Secured modes and write results/member1.csv."""
    rows: list[dict[str, str]] = []
    all_passed = True
    for case in CASES:
        for secure in (False, True):
            row, passed = run_case(case, secure=secure, app_mutator=app_mutator)
            rows.append(row)
            if not passed:
                all_passed = False
    write_member_csv(Path(results_dir) / "member1.csv", rows)
    return rows, all_passed


def main() -> None:
    print("=" * 70)
    print("MEMBER 1: Driver App Session Authentication & Token Lifecycle Suite")
    print("=" * 70)
    rows, all_passed = run_suite()
    for r in rows:
        print(f"[{r['test_id']}] {r['attack']:<22} {r['mode']:<10} -> {r['observed_outcome']:<48} [{r['pass_fail']}]")
    print("=" * 70)
    print("Results written to results/member1.csv")
    print(f"Overall suite result: {'ALL PASSED' if all_passed else 'FAILED'}")
    print("=" * 70)
    if not all_passed:
        sys.exit(1)


if __name__ == "__main__":
    main()
