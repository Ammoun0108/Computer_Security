"""Member 6 attack CLI: telemetry payload tampering (6.2) and stale replay (6.3)."""
from __future__ import annotations

import sys

from attacks._cli import run_cases_wrapper, run_cli
from run_member6_suite import CASES, run_case

TARGET_IDS = ("6.2", "6.3")


def run_attack(mode: str = "both", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    return run_cases_wrapper(CASES, run_case, TARGET_IDS, mode=mode, app_mutator=app_mutator)


if __name__ == "__main__":
    sys.exit(run_cli("ATTACK 6 (M6): Signed Telemetry Tampering & Replay", run_attack))
