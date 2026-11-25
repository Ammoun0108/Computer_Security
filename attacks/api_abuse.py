"""Member 2 supporting test CLI: 50-request API burst rate limiting (2.5)."""
from __future__ import annotations

import sys

from attacks._cli import run_cases_wrapper, run_cli
from run_member2_suite import CASES, run_case

TARGET_IDS = ("2.5",)


def run_attack(mode: str = "both", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    return run_cases_wrapper(CASES, run_case, TARGET_IDS, mode=mode, app_mutator=app_mutator)


if __name__ == "__main__":
    sys.exit(run_cli("ATTACK 7 (M2): API Abuse Burst & Per-User Rate Limiter", run_attack))
