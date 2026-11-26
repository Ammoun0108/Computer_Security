"""Member 7 hardening suite: passes, and fails when a defence is switched off."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from monitoring.results_table import COLUMNS

ROOT = Path(__file__).resolve().parent.parent


def test_member7_suite_passes(tmp_path):
    from run_member7_suite import run_suite

    rows, all_passed = run_suite(results_dir=tmp_path)
    assert all_passed is True
    assert len(rows) == 16 and (tmp_path / "member7.csv").exists()
    for row in rows:
        assert tuple(row.keys()) == COLUMNS and row["owner"] == "M7"
    sec = {r["test_id"]: r for r in rows if r["mode"] == "Secured"}
    assert all(r["pass_fail"] == "PASS" for r in sec.values())
    assert sec["7.4"]["observed_outcome"].startswith("SecOC reject")
    assert sec["7.7"]["observed_outcome"].startswith("CAN IDS")


@pytest.mark.parametrize("mutator_name,test_id", [
    ("no_secoc", "7.4"),
    ("no_login_guard", "7.2"),
])
def test_member7_suite_detects_disabled_defence(tmp_path, mutator_name, test_id):
    from run_member7_suite import run_suite

    def no_secoc(app):
        for net in app.config["VEHICLES"].values():
            net.ecu.secoc = None

    def no_login_guard(app):
        app.config["LOGIN_GUARD"].secure = False

    rows, passed = run_suite(results_dir=tmp_path, app_mutator={"no_secoc": no_secoc,
                                                               "no_login_guard": no_login_guard}[mutator_name])
    assert passed is False
    bad = [r for r in rows if r["test_id"] == test_id and r["mode"] == "Secured"]
    assert bad and bad[0]["pass_fail"] == "FAIL"


@pytest.mark.parametrize("script", ["brute_force", "can_secoc", "stolen_key"])
def test_member7_attack_scripts_run_standalone(script):
    proc = subprocess.run([sys.executable, str(ROOT / "attacks" / f"{script}.py"), "--mode", "both"],
                          cwd=str(ROOT), capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Overall attack verification: PASS" in proc.stdout
