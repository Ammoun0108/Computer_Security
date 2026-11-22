import csv
import sys
import os
from testing.scenarios import ALL_SCENARIOS, Scenario, Result, run
from vehicle_net.modes import SecurityMode
from shared.can_frame import DOOR_CMD_ID

SCENARIO_METADATA = {
    "rogue_parked": {
        "test_id": "5.1",
        "attack": "CAN injection (parked)",
        "is_legitimate": False,
        "input_vuln": "Rogue 0x2A0 on flat bus; speed=0",
        "input_sec": "Rogue 0x2A0 from diagnostic; speed=0",
    },
    "rogue_moving": {
        "test_id": "5.2",
        "attack": "CAN injection (moving)",
        "is_legitimate": False,
        "input_vuln": "Rogue 0x2A0 on flat bus; speed=60",
        "input_sec": "Rogue 0x2A0 from diagnostic; speed=60",
    },
    "tcu_parked": {
        "test_id": "5.3",
        "attack": "- (legitimate)",
        "is_legitimate": True,
        "input_vuln": "TCU tcu_send unlock; speed=0",
        "input_sec": "TCU tcu_send unlock; speed=0",
    },
    "tcu_moving": {
        "test_id": "5.4",
        "attack": "Interlock test",
        "is_legitimate": False,
        "input_vuln": "TCU tcu_send unlock; speed=60",
        "input_sec": "TCU tcu_send unlock; speed=60",
    },
}


def classify_outcome(result: Result) -> tuple[str, str]:
    """Derive outcome category and evidence reason from observed Result data.

    Mapping:
    - gateway dropped count for the door command from diagnostic > 0 and an
      event rejected/no_route -> 'Gateway DROP'
    - ECU event rejected with reason speed_nonzero, speed_stale or
      speed_unknown -> 'Interlock reject'
    - ECU event accepted -> 'Executed'
    - none of the above -> 'No frame delivered'
    """
    # 1. Gateway dropped door command from diagnostic segment
    gw_dropped_diag = result.gateway_stats.get(("diagnostic", DOOR_CMD_ID, "dropped"), 0)
    gw_reject_events = [
        e for e in result.events
        if e.component == "gateway" and e.outcome == "rejected" and e.reason == "no_route"
    ]
    if gw_dropped_diag > 0 and gw_reject_events:
        return "Gateway DROP", gw_reject_events[0].reason

    # 2. ECU event rejected with speed interlock reasons
    ecu_reject_events = [
        e for e in result.events
        if e.component == "door_ecu" and e.outcome == "rejected"
        and e.reason in ("speed_nonzero", "speed_stale", "speed_unknown")
    ]
    if ecu_reject_events:
        return "Interlock reject", ecu_reject_events[0].reason

    # 3. ECU event accepted
    ecu_accept_events = [
        e for e in result.events
        if e.component == "door_ecu" and e.outcome == "accepted"
    ]
    if ecu_accept_events:
        return "Executed", ecu_accept_events[0].reason

    # 4. None of the above
    return "No frame delivered", "none"


def format_observed_outcome(result: Result) -> str:
    """Format full observed outcome text with derived label, evidence reason,
    door state, and execution counter."""
    label, reason = classify_outcome(result)
    return f"{label} ({reason}); Door: {result.door_state.upper()}; exec count: {result.execution_count}"


def evaluate_result(scenario: Scenario, mode: SecurityMode, result: Result) -> tuple[str, str, bool]:
    """Evaluate a scenario run result against expected state, count, and outcome label.

    Returns (status, outcome_desc, is_pass).
    """
    expected_state, expected_count, expected_label = scenario.expected[mode]
    label, reason = classify_outcome(result)

    state_matches = (result.door_state == expected_state)
    count_matches = (result.execution_count == expected_count)
    label_matches = (label == expected_label)

    matches_expected = state_matches and count_matches and label_matches

    base_desc = format_observed_outcome(result)
    if not label_matches:
        outcome_desc = f"{base_desc} (expected {expected_label}, observed {label})"
    else:
        outcome_desc = base_desc

    meta = SCENARIO_METADATA.get(scenario.name, {})
    is_legitimate = meta.get("is_legitimate", False)

    if not matches_expected:
        status = "FAIL"
        is_pass = False
    else:
        is_pass = True
        if mode == SecurityMode.VULNERABLE:
            status = "-" if is_legitimate else "(baseline)"
        else:
            status = "PASS"

    return status, outcome_desc, is_pass


def main() -> None:
    """For each scenario and mode: run, compare to expected,
    write before/after rows to results/member5.csv, exit nonzero on mismatch."""
    os.makedirs("results", exist_ok=True)
    csv_path = os.path.join("results", "member5.csv")

    rows = []
    fieldnames = ["test_id", "attack", "owner", "mode", "input", "observed_outcome", "pass_fail"]

    all_passed = True
    print("=" * 70)
    print("MEMBER 5: CAN Network Segmentation & Door Lock ECU Suite")
    print("=" * 70)

    for scenario in ALL_SCENARIOS:
        meta = SCENARIO_METADATA.get(scenario.name, {
            "test_id": "5.x",
            "attack": scenario.name,
            "is_legitimate": False,
            "input_vuln": f"speed={scenario.start_speed_kph}",
            "input_sec": f"speed={scenario.start_speed_kph}",
        })

        for mode in (SecurityMode.VULNERABLE, SecurityMode.SECURED):
            result = run(scenario, mode)
            status, outcome_desc, is_pass = evaluate_result(scenario, mode, result)

            if not is_pass:
                all_passed = False

            input_desc = meta["input_vuln"] if mode == SecurityMode.VULNERABLE else meta["input_sec"]

            row = {
                "test_id": meta["test_id"],
                "attack": meta["attack"],
                "owner": "M5",
                "mode": mode.value.capitalize(),
                "input": input_desc,
                "observed_outcome": outcome_desc,
                "pass_fail": status,
            }
            rows.append(row)
            print(f"[{meta['test_id']}] {meta['attack']:<24} {mode.value.capitalize():<10} -> {outcome_desc:<45} [{status}]")

    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print("=" * 70)
    print(f"Results written to {csv_path}")
    print(f"Overall suite result: {'ALL PASSED' if all_passed else 'FAILED'}")
    print("=" * 70)

    if not all_passed:
        sys.exit(1)


if __name__ == "__main__":
    main()
