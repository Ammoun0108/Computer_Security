"""Member 3 attack CLI: cloud command capture and replay via CommandTap (3.2)."""
from __future__ import annotations

import sys

from attacks._cli import run_cases_wrapper, run_cli
from run_member3_suite import CASES, run_case

TARGET_IDS = ("3.2",)


def run_attack(mode: str = "both", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    return run_cases_wrapper(CASES, run_case, TARGET_IDS, mode=mode, app_mutator=app_mutator)


if __name__ == "__main__":
    sys.exit(run_cli("ATTACK 3 (M3): Cloud Command Replay via CommandTap", run_attack))
