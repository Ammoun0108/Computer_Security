"""Member 1 attack CLI: expired (1.3) and revoked (1.4) session token reuse."""
from __future__ import annotations

import sys

if __package__ in (None, ""):  # started as `python attacks/x.py`: make the repo importable
    import pathlib
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from attacks._cli import run_cases_wrapper, run_cli
from run_member1_suite import CASES, run_case

TARGET_IDS = ("1.3", "1.4")


def run_attack(mode: str = "both", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    return run_cases_wrapper(CASES, run_case, TARGET_IDS, mode=mode, app_mutator=app_mutator)


if __name__ == "__main__":
    sys.exit(run_cli("ATTACK 1 (M1): Expired & Revoked Token Reuse", run_attack))
