"""Shared CLI wrapper helper for standalone per-attack runner scripts under attacks/."""
from __future__ import annotations

import argparse
import re
import sys
from typing import Callable


def parse_mode(default: str = "both") -> str:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["vulnerable", "secured", "both"], default=default)
    return parser.parse_args().mode


def _modes_for(mode: str) -> tuple[bool, ...]:
    if mode == "vulnerable":
        return (False,)
    if mode == "secured":
        return (True,)
    return (False, True)


def run_cases_wrapper(
    cases: tuple[dict, ...],
    run_case_fn: Callable,
    target_ids: tuple[str, ...],
    mode: str = "both",
    app_mutator=None,
) -> tuple[list[dict[str, str]], bool]:
    """Run selected test IDs via the owner's existing run_case function."""
    rows: list[dict[str, str]] = []
    all_passed = True
    selected = [c for c in cases if c["test_id"] in target_ids]
    for case in selected:
        for secure in _modes_for(mode):
            res = run_case_fn(case, secure=secure, app_mutator=app_mutator)
            row, passed = res[0], res[1]
            rows.append(row)
            if not passed:
                all_passed = False
    return rows, all_passed


def print_report(title: str, rows: list[dict[str, str]], all_passed: bool) -> None:
    print("=" * 72)
    print(title)
    print("=" * 72)
    by_id: dict[str, dict[str, dict[str, str]]] = {}
    for row in rows:
        m = re.match(r"^(N/A \(Allowed\)|[^(]+)", row["observed_outcome"])
        layer = m.group(1).strip() if m else row["observed_outcome"]
        print(f"[{row['test_id']}] {row['attack']} ({row['mode']})")
        print(f"  Input:          {row['input']}")
        print(f"  Stopping layer: {layer}")
        print(f"  Observed:       {row['observed_outcome']}")
        print(f"  Result:         {row['pass_fail']}")
        by_id.setdefault(row["test_id"], {})[row["mode"]] = row

    for tid, pair in by_id.items():
        if "Vulnerable" in pair and "Secured" in pair:
            print(
                f"Before/After [{tid}]: Before (Vulnerable) -> {pair['Vulnerable']['observed_outcome']} "
                f"| After (Secured) -> {pair['Secured']['observed_outcome']}"
            )
    print("=" * 72)
    print(f"Overall attack verification: {'PASS' if all_passed else 'FAIL'}")


def run_cli(title: str, run_fn: Callable[[str], tuple[list[dict[str, str]], bool]]) -> int:
    mode = parse_mode()
    rows, passed = run_fn(mode)
    print_report(title, rows, passed)
    return 0 if passed else 1
