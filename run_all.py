"""One-command integrated testbed runner across Member 1..6 suites."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import repo_paths  # noqa: F401
from monitoring.results_table import collect_results, write_consolidated

MEMBER_SUITES = (
    "run_member1_suite.py",
    "run_member2_suite.py",
    "run_member3_suite.py",
    "run_member4_suite.py",
    "run_member5_suite.py",
    "run_member6_suite.py",
    "run_member7_suite.py",
    "run_member8_suite.py",
)


def main() -> int:
    root = Path(__file__).resolve().parent
    failed_scripts: list[str] = []

    for script in MEMBER_SUITES:
        res = subprocess.run([sys.executable, str(root / script)], cwd=str(root), check=False)
        if res.returncode != 0:
            failed_scripts.append(script)

    results_dir = root / "results"
    consolidated_path = write_consolidated(results_dir)
    rows = collect_results(results_dir)
    fail_rows = [r for r in rows if r["pass_fail"] == "FAIL"]

    print("\n" + "=" * 92)
    print("CONSOLIDATED RESULTS SUMMARY (ALL MEMBERS + RESEARCH)")
    print("=" * 92)
    print(f"{'Owner':<5} {'ID':<5} {'Mode':<11} {'Attack':<28} {'Status':<11} {'Observed Outcome'}")
    print("-" * 92)
    for r in rows:
        print(
            f"{r['owner']:<5} {r['test_id']:<5} {r['mode']:<11} "
            f"{r['attack'][:27]:<28} {r['pass_fail']:<11} {r['observed_outcome']}"
        )
    print("=" * 92)
    print(f"Consolidated CSV: {consolidated_path} ({len(rows)} rows; {len(fail_rows)} FAIL)")

    if failed_scripts or fail_rows:
        if failed_scripts:
            print(f"Failed scripts: {', '.join(failed_scripts)}")
        return 1
    print("Overall integrated suite result: ALL PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
