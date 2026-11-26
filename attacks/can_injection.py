"""Member 5 attack CLI: wraps scenarios.run & run_member5_suite for CAN injection & interlock."""
from __future__ import annotations

import sys

if __package__ in (None, ""):  # started as `python attacks/x.py`: make the repo importable
    import pathlib
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from attacks._cli import run_cli
from run_member5_suite import SCENARIO_METADATA, evaluate_result
from testing.scenarios import ALL_SCENARIOS, run
from vehicle_net.modes import SecurityMode

TARGET_SCENARIOS = ("rogue_parked", "rogue_moving", "tcu_moving")


def run_attack(mode: str = "both", policy_path: str | None = None) -> tuple[list[dict[str, str]], bool]:
    if mode == "vulnerable":
        modes = (SecurityMode.VULNERABLE,)
    elif mode == "secured":
        modes = (SecurityMode.SECURED,)
    else:
        modes = (SecurityMode.VULNERABLE, SecurityMode.SECURED)

    rows: list[dict[str, str]] = []
    all_passed = True
    selected = [sc for sc in ALL_SCENARIOS if sc.name in TARGET_SCENARIOS]
    for sc in selected:
        meta = SCENARIO_METADATA[sc.name]
        for sec_mode in modes:
            res = run(sc, sec_mode, policy_path=policy_path if sec_mode == SecurityMode.SECURED else None)
            status, outcome_desc, passed = evaluate_result(sc, sec_mode, res)
            if not passed:
                all_passed = False
            rows.append({
                "test_id": meta["test_id"],
                "attack": meta["attack"],
                "owner": "M5",
                "mode": sec_mode.value.capitalize(),
                "input": meta["input_vuln"] if sec_mode == SecurityMode.VULNERABLE else meta["input_sec"],
                "observed_outcome": outcome_desc,
                "pass_fail": status,
            })
    return rows, all_passed


if __name__ == "__main__":
    sys.exit(run_cli("ATTACK 5 (M5): CAN Bus Injection & Door ECU Speed Interlock", run_attack))
