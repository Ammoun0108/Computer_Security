"""Research evaluation suite: passes, fails when a proposed defence is removed, and
reports measurements."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from monitoring.results_table import COLUMNS

ROOT = Path(__file__).resolve().parent.parent


def test_member8_suite_passes_and_writes_metrics(tmp_path):
    from run_member8_suite import run_suite

    rows, ok = run_suite(results_dir=tmp_path)
    assert ok is True and len(rows) == 22
    for r in rows:
        assert tuple(r.keys()) == COLUMNS and r["owner"] == "M8"
    prop = {r["test_id"]: r for r in rows if r["mode"] == "Proposed"}
    assert all(r["pass_fail"] == "PASS" for r in prop.values())
    m = json.loads((tmp_path / "research_metrics.json").read_text())
    assert m["false_positives"]["alerts"] == 0
    assert m["command_cost"]["proposed_frames"] > m["command_cost"]["baseline_frames"]
    assert 0 < m["tamper_arm_latency_s"] < 1


@pytest.mark.parametrize("test_id,mutator", [
    ("8.7", lambda app: [n.segment("body")._guards.clear() for n in app.config["VEHICLES"].values()]),
    ("8.10", lambda app: setattr(app.config["PROVENANCE"], "observe_frame", lambda *a: None)
              if app.config["PROVENANCE"] else None),
])
def test_member8_detects_removed_defence(tmp_path, test_id, mutator):
    from run_member8_suite import CASES, run_case

    case = next(c for c in CASES if c["test_id"] == test_id)
    row, passed = run_case(case, proposed=True, app_mutator=mutator)
    assert passed is False and row["pass_fail"] == "FAIL"


def test_research_attack_cli():
    proc = subprocess.run([sys.executable, str(ROOT / "attacks" / "research.py"), "--mode", "both"],
                          cwd=str(ROOT), capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Overall attack verification: PASS" in proc.stdout
