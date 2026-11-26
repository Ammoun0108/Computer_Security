"""Member 2 suite runner: Cloud API authorization (IDOR) and rate limiting."""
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
        "test_id": "2.1",
        "attack": "- (legitimate)",
        "is_legitimate": True,
        "input": "alaina unlocks own veh01 via POST /vehicle/veh01/command",
        "expected": {
            False: (200, "unlocked", 1, "N/A (Allowed)"),
            True: (200, "unlocked", 1, "N/A (Allowed)"),
        },
    },
    {
        "test_id": "2.2",
        "attack": "IDOR status read",
        "is_legitimate": False,
        "input": "alaina calls GET /vehicle/veh02/status",
        "expected": {
            False: (200, "locked", 0, "N/A (Allowed)"),
            True: (403, "locked", 0, "Ownership"),
        },
    },
    {
        "test_id": "2.3",
        "attack": "- (owner veh02)",
        "is_legitimate": True,
        "input": "chris reads & unlocks own veh02 via /vehicle/veh02/*",
        "expected": {
            False: (200, "unlocked", 1, "N/A (Allowed)"),
            True: (200, "unlocked", 1, "N/A (Allowed)"),
        },
    },
    {
        "test_id": "2.4",
        "attack": "IDOR door unlock",
        "is_legitimate": False,
        "input": "alaina calls POST /vehicle/veh02/command {unlock}",
        "expected": {
            False: (200, "unlocked", 1, "N/A (Allowed)"),
            True: (403, "locked", 0, "Ownership"),
        },
    },
    {
        "test_id": "2.5",
        "attack": "API abuse burst",
        "is_legitimate": False,
        "input": "alaina sends 50 rapid GET /vehicle/veh01/status (/login excluded)",
        "expected": {
            False: (200, "locked", 0, "N/A (Allowed)"),
            True: (429, "locked", 0, "Rate Limiter"),
        },
    },
    {
        "test_id": "2.6",
        "attack": "- (rate-limit isolation)",
        "is_legitimate": True,
        "input": "alaina throttled -> chris unlocks veh02 -> +61s alaina unlocks veh01",
        "expected": {
            False: (200, "unlocked", 1, "N/A (Allowed)"),
            True: (200, "unlocked", 1, "N/A (Allowed)"),
        },
    },
)


def _login(client, username: str, test_id: str) -> dict[str, str]:
    r = client.post(
        "/login",
        json={"username": username, "password": LAB_USERS[username]},
        headers={"X-Test-Id": f"{test_id}-login"},
    )
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.get_json()['token']}", "X-Test-Id": test_id}


def run_case(case: dict, *, secure: bool, app_mutator=None) -> tuple[dict[str, str], bool]:
    """Run one Member 2 case in fresh isolated state and evaluate expected layer."""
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
        target_vid = "veh01"
        codes: list[int] = []

        if test_id == "2.1":
            h = _login(client, "alaina", test_id)
            resp = client.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h)
            last_code = resp.status_code
        elif test_id == "2.2":
            target_vid = "veh02"
            h = _login(client, "alaina", test_id)
            resp = client.get("/vehicle/veh02/status", headers=h)
            last_code = resp.status_code
        elif test_id == "2.3":
            target_vid = "veh02"
            h = _login(client, "chris", test_id)
            r_s = client.get("/vehicle/veh02/status", headers=h)
            assert r_s.status_code == 200
            resp = client.post("/vehicle/veh02/command", json={"action": "unlock"}, headers=h)
            last_code = resp.status_code
        elif test_id == "2.4":
            target_vid = "veh02"
            h = _login(client, "alaina", test_id)
            resp = client.post("/vehicle/veh02/command", json={"action": "unlock"}, headers=h)
            last_code = resp.status_code
        elif test_id == "2.5":
            h = _login(client, "alaina", test_id)
            codes = [client.get("/vehicle/veh01/status", headers=h).status_code for _ in range(50)]
            last_code = codes[-1]
        else:  # 2.6
            h_a = _login(client, "alaina", test_id)
            h_c = _login(client, "chris", test_id)
            h_burst = {"Authorization": h_a["Authorization"], "X-Test-Id": f"{test_id}-burst"}
            for _ in range(11):
                client.get("/vehicle/veh01/status", headers=h_burst)
            r_c = client.post("/vehicle/veh02/command", json={"action": "unlock"}, headers=h_c)
            sim_clock.advance(61.0)
            r_a = client.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h_a)
            last_code = 200 if (r_c.status_code == 200 and r_a.status_code == 200) else r_a.status_code

        net = app.config["VEHICLES"][target_vid]
        door = net.ecu.state.value
        count = net.ecu.execution_count
        ev = [e for e in app.config["EVENTS"].snapshot() if e["test_id"] == test_id]
        obs_layer, reason = derive_stopping_layer(ev, http_status=last_code)

        exp_code, exp_door, exp_count, exp_layer = case["expected"][secure]
        if test_id == "2.5":
            if secure:
                state_ok = codes.count(200) == 10 and codes.count(429) == 40
            else:
                state_ok = codes.count(200) == 50 and codes.count(429) == 0
            detail = f"{reason}; 200x{codes.count(200)} 429x{codes.count(429)}"
        elif test_id == "2.6":
            v2 = app.config["VEHICLES"]["veh02"].ecu
            state_ok = (last_code == 200) and (door == "unlocked") and (count == 1) and (v2.execution_count == 1)
            detail = f"{reason}; veh01={door}/{count} veh02={v2.state.value}/{v2.execution_count}"
        else:
            state_ok = (last_code == exp_code) and (door == exp_door) and (count == exp_count)
            detail = f"{reason}; HTTP {last_code}; {target_vid}: {door.upper()}; exec count: {count}"

        return evaluate_layer_row(
            test_id=test_id,
            attack=case["attack"],
            owner="M2",
            mode="Secured" if secure else "Vulnerable",
            input_desc=case["input"],
            expected_layer=exp_layer,
            observed_layer=obs_layer,
            evidence_detail=detail,
            state_ok=state_ok,
            is_legitimate=case["is_legitimate"],
        )


def run_suite(results_dir: str | Path = "results", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    """Execute all Member 2 cases in Vulnerable and Secured modes and write results/member2.csv."""
    rows: list[dict[str, str]] = []
    all_passed = True
    for case in CASES:
        for secure in (False, True):
            row, passed = run_case(case, secure=secure, app_mutator=app_mutator)
            rows.append(row)
            if not passed:
                all_passed = False
    write_member_csv(Path(results_dir) / "member2.csv", rows)
    return rows, all_passed


def main() -> None:
    print("=" * 70)
    print("MEMBER 2: Cloud API Authorization (IDOR) & Rate Limiting Suite")
    print("=" * 70)
    rows, all_passed = run_suite()
    for r in rows:
        print(f"[{r['test_id']}] {r['attack']:<24} {r['mode']:<10} -> {r['observed_outcome']:<48} [{r['pass_fail']}]")
    print("=" * 70)
    print("Results written to results/member2.csv")
    print(f"Overall suite result: {'ALL PASSED' if all_passed else 'FAILED'}")
    print("=" * 70)
    if not all_passed:
        sys.exit(1)


if __name__ == "__main__":
    main()
