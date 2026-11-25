"""Member 2 attack CLI: cross-owner vehicle IDOR read (2.2) and unlock (2.4)."""
from __future__ import annotations

import sys

from attacks._cli import run_cases_wrapper, run_cli
from run_member2_suite import CASES, run_case

TARGET_IDS = ("2.2", "2.4")


def run_attack(mode: str = "both", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    return run_cases_wrapper(CASES, run_case, TARGET_IDS, mode=mode, app_mutator=app_mutator)


if __name__ == "__main__":
    sys.exit(run_cli("ATTACK 2 (M2): Cross-Owner IDOR Status & Command", run_attack))
