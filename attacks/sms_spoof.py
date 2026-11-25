"""Member 4 attack CLI: unstructured (4.2) and forged-key (4.3) SMS spoofing."""
from __future__ import annotations

import sys

from attacks._cli import run_cases_wrapper, run_cli
from run_member4_suite import CASES, run_case

TARGET_IDS = ("4.2", "4.3")


def run_attack(mode: str = "both", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    return run_cases_wrapper(CASES, run_case, TARGET_IDS, mode=mode, app_mutator=app_mutator)


if __name__ == "__main__":
    sys.exit(run_cli("ATTACK 4 (M4): SMS Spoofing (SMS Parser & TCU Validator)", run_attack))
