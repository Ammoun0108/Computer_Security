"""Combine *observed* CSV test results; never generate hypothetical results."""
from __future__ import annotations

import argparse
import csv
from pathlib import Path

COLUMNS = ("test_id", "attack", "owner", "mode", "input", "observed_outcome", "pass_fail")


def collect_results(results_dir: str | Path = "results") -> list[dict]:
    root = Path(results_dir)
    rows: list[dict] = []
    for path in sorted(root.glob("member*.csv")):
        with path.open("r", newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames is None or not set(COLUMNS).issubset(reader.fieldnames):
                continue  # incompatible or incomplete teammate file; do not fabricate cells
            for row in reader:
                rows.append({col: row.get(col, "") for col in COLUMNS})
    return sorted(rows, key=lambda r: (r["owner"], r["test_id"], r["mode"]))


def write_consolidated(results_dir: str | Path = "results") -> Path:
    root = Path(results_dir)
    root.mkdir(parents=True, exist_ok=True)
    target = root / "consolidated.csv"
    with target.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(collect_results(root))
    return target


def main():
    parser = argparse.ArgumentParser(description="Consolidate real member test results")
    parser.add_argument("--results-dir", default="results")
    args = parser.parse_args()
    target = write_consolidated(args.results_dir)
    print(f"Wrote {target} ({len(collect_results(args.results_dir))} observed rows)")


if __name__ == "__main__":
    main()
