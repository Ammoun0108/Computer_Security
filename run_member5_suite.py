import csv
import sys
import os
from testing.scenarios import ALL_SCENARIOS, run
from vehicle_net.modes import SecurityMode

SCENARIO_METADATA = {
    "rogue_parked": {
        "test_id": "5.1",
        "attack": "CAN injection (parked)",
        "input_vuln": "Rogue 0x2A0 on flat bus; speed=0",
        "input_sec": "Rogue 0x2A0 from diagnostic; speed=0",
    },
    "rogue_moving": {
        "test_id": "5.2",
        "attack": "CAN injection (moving)",
        "input_vuln": "Rogue 0x2A0 on flat bus; speed=60",
        "input_sec": "Rogue 0x2A0 from diagnostic; speed=60",
    },
    "tcu_parked": {
        "test_id": "5.3",
        "attack": "— (legitimate)",
        "input_vuln": "TCU tcu_send unlock; speed=0",
        "input_sec": "TCU tcu_send unlock; speed=0",
    },
    "tcu_moving": {
        "test_id": "5.4",
        "attack": "Interlock test",
        "input_vuln": "TCU tcu_send unlock; speed=60",
        "input_sec": "TCU tcu_send unlock; speed=60",
    },
}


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
            "input_vuln": f"speed={scenario.start_speed_kph}",
            "input_sec": f"speed={scenario.start_speed_kph}",
        })

        for mode in (SecurityMode.VULNERABLE, SecurityMode.SECURED):
            result = run(scenario, mode)
            expected_state, expected_count = scenario.expected[mode]

            matches_expected = (
                result.door_state == expected_state and
                result.execution_count == expected_count
            )

            if not matches_expected:
                all_passed = False
                status = "FAIL"
            else:
                if mode == SecurityMode.VULNERABLE:
                    status = "(baseline)" if meta["attack"] != "— (legitimate)" else "—"
                else:
                    status = "PASS"

            input_desc = meta["input_vuln"] if mode == SecurityMode.VULNERABLE else meta["input_sec"]
            outcome_desc = f"Door: {result.door_state.upper()}; exec count: {result.execution_count}"
            if mode == SecurityMode.SECURED and "rogue" in scenario.name:
                outcome_desc = f"Gateway DROP; {outcome_desc}"
            elif mode == SecurityMode.SECURED and scenario.name == "tcu_moving":
                outcome_desc = f"Interlock reject; {outcome_desc}"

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

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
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
