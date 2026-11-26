"""Member 8 attack CLI: real-incident-inspired attacks vs. the research defences.

  --mode vulnerable  runs the industry BASELINE configuration
  --mode secured     runs the PROPOSED configuration
  --mode both        (default) before/after comparison
"""
from __future__ import annotations

import sys

if __package__ in (None, ""):  # started as `python attacks/x.py`: make the repo importable
    import pathlib
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from attacks._cli import parse_mode, print_report
from run_member8_suite import CASES, run_case


def run_attack(mode: str = "both", app_mutator=None):
    modes = {"vulnerable": (False,), "secured": (True,)}.get(mode, (False, True))
    rows, ok = [], True
    for case in CASES:
        for proposed in modes:
            row, passed = run_case(case, proposed, app_mutator=app_mutator)
            row = dict(row, mode="Vulnerable" if row["mode"] == "Baseline" else "Secured")
            rows.append(row)
            ok = ok and passed
    return rows, ok


if __name__ == "__main__":
    rows, ok = run_attack(parse_mode())
    print_report("RESEARCH (M8): Baseline (Vulnerable) vs. Proposed (Secured)", rows, ok)
    sys.exit(0 if ok else 1)
