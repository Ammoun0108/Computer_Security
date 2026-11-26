"""Member 7 attack CLI: password brute force (7.2) and leaked credential store (7.3)."""
from __future__ import annotations

import sys

if __package__ in (None, ""):  # started as `python attacks/x.py`: make the repo importable
    import pathlib
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from attacks._cli import run_cases_wrapper, run_cli
from run_member7_suite import CASES, run_case

TARGET_IDS = ('7.2', '7.3')


def run_attack(mode: str = "both", app_mutator=None) -> tuple[list[dict[str, str]], bool]:
    return run_cases_wrapper(CASES, run_case, TARGET_IDS, mode=mode, app_mutator=app_mutator)


if __name__ == "__main__":
    sys.exit(run_cli("ATTACK 7a (M7): Login Brute Force & Credential Store Leak", run_attack))
