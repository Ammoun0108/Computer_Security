"""Unit tests for monitoring.results_table (synthetic CSVs only; never invokes run_all.py)."""
from __future__ import annotations

import csv

from monitoring.results_table import COLUMNS, collect_results, write_consolidated


def _write_csv(path, fieldnames, rows, encoding="utf-8-sig"):
    with path.open("w", newline="", encoding=encoding) as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def test_collect_results_sorts_and_ignores_incomplete_schemas(tmp_path):
    _write_csv(
        tmp_path / "member2.csv",
        list(COLUMNS),
        [
            {
                "test_id": "2.4",
                "attack": "IDOR",
                "owner": "M2",
                "mode": "Vulnerable",
                "input": "alaina -> veh02",
                "observed_outcome": "N/A (Allowed)",
                "pass_fail": "(baseline)",
            },
            {
                "test_id": "2.4",
                "attack": "IDOR",
                "owner": "M2",
                "mode": "Secured",
                "input": "alaina -> veh02",
                "observed_outcome": "Ownership (not_owner)",
                "pass_fail": "PASS",
            },
        ],
    )
    _write_csv(
        tmp_path / "member1.csv",
        list(COLUMNS),
        [
            {
                "test_id": "1.3",
                "attack": "Expired",
                "owner": "M1",
                "mode": "Secured",
                "input": "advance +61s",
                "observed_outcome": "TokenAuth (token_expired)",
                "pass_fail": "PASS",
            },
        ],
    )
    # Incomplete CSV missing pass_fail must be skipped without fabricating cells
    _write_csv(
        tmp_path / "member9.csv",
        ["test_id", "attack", "owner", "mode"],
        [{"test_id": "9.1", "attack": "bad", "owner": "M9", "mode": "Secured"}],
    )
    # Non-member CSV should be ignored by member*.csv glob
    _write_csv(
        tmp_path / "other.csv",
        list(COLUMNS),
        [
            {
                "test_id": "0.1",
                "attack": "ignored",
                "owner": "M0",
                "mode": "Secured",
                "input": "x",
                "observed_outcome": "y",
                "pass_fail": "FAIL",
            },
        ],
    )

    rows = collect_results(tmp_path)
    assert len(rows) == 3
    assert [(r["owner"], r["test_id"], r["mode"]) for r in rows] == [
        ("M1", "1.3", "Secured"),
        ("M2", "2.4", "Secured"),
        ("M2", "2.4", "Vulnerable"),
    ]


def test_write_consolidated_writes_utf8_sig_with_exact_columns(tmp_path):
    _write_csv(
        tmp_path / "member6.csv",
        list(COLUMNS),
        [
            {
                "test_id": "6.2",
                "attack": "Telemetry tamper",
                "owner": "M6",
                "mode": "Secured",
                "input": "alter_next",
                "observed_outcome": "Telemetry Validator (bad_hmac)",
                "pass_fail": "PASS",
            },
        ],
    )
    target = write_consolidated(tmp_path)
    assert target == tmp_path / "consolidated.csv"
    assert target.exists()
    with target.open("r", newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        assert tuple(reader.fieldnames) == COLUMNS
        out_rows = list(reader)
    assert len(out_rows) == 1
    assert out_rows[0]["test_id"] == "6.2" and out_rows[0]["pass_fail"] == "PASS"
