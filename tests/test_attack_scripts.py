"""Tests for standalone attack CLI scripts under attacks/ (Step 17)."""
from __future__ import annotations

import csv
import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

SCRIPTS = (
    ("expired_token", "member1.csv", ("1.3", "1.4"), "TokenAuth"),
    ("idor", "member2.csv", ("2.2", "2.4"), "Ownership"),
    ("api_abuse", "member2.csv", ("2.5",), "Rate Limiter"),
    ("replay", "member3.csv", ("3.2",), "TCU Replay Store"),
    ("sms_spoof", "member4.csv", ("4.2", "4.3"), "SMS Parser"),
    ("can_injection", "member5.csv", ("5.1", "5.2", "5.4"), "Gateway DROP"),
    ("telemetry_tamper", "member6.csv", ("6.2", "6.3"), "Telemetry Validator"),
)


def _load_member_csv(filename: str) -> dict[tuple[str, str], dict[str, str]]:
    with (ROOT / "results" / filename).open("r", newline="", encoding="utf-8-sig") as f:
        return {(r["test_id"], r["mode"]): r for r in csv.DictReader(f)}


@pytest.mark.parametrize("mod_name,csv_name,test_ids,expected_token", SCRIPTS)
def test_attack_script_cli_and_matches_member_csv(mod_name, csv_name, test_ids, expected_token):
    script_path = ROOT / "attacks" / f"{mod_name}.py"
    proc = subprocess.run(
        [sys.executable, str(script_path), "--mode", "both"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"{mod_name} failed:\n{proc.stdout}\n{proc.stderr}"
    out = proc.stdout
    assert "Before" in out and "After" in out
    assert expected_token in out
    assert "Stopping layer:" in out
    assert ("exec count:" in out or "cloud=" in out or "429x" in out)

    mod = importlib.import_module(f"attacks.{mod_name}")
    rows, passed = mod.run_attack("both")
    assert passed is True
    csv_rows = _load_member_csv(csv_name)
    for r in rows:
        assert r["test_id"] in test_ids
        ref = csv_rows[(r["test_id"], r["mode"])]
        assert r["attack"] == ref["attack"]
        assert r["owner"] == ref["owner"]
        assert r["observed_outcome"] == ref["observed_outcome"]
        assert r["pass_fail"] == ref["pass_fail"]


def test_attack_scripts_exit_nonzero_when_defence_disabled(tmp_path):
    from attacks import api_abuse, can_injection, expired_token, idor, replay, sms_spoof, telemetry_tamper

    bad_policy = tmp_path / "bad_policy.json"
    bad_policy.write_text(json.dumps({
        "default": "deny",
        "segments": ["telematics", "diagnostic", "body"],
        "local_ids": {"body": ["0x1F0"]},
        "rules": [{"from": "diagnostic", "to": "body", "arb_id": "0x2A0", "name": "leak"}],
    }))

    mutations = [
        (expired_token, lambda app: setattr(app.config["SESSIONS"], "secure", False)),
        (idor, lambda app: app.config.__setitem__("OWNER_CHECK", lambda _u, _v: True)),
        (api_abuse, lambda app: setattr(app.config["RATE_LIMITER"], "allow", lambda _k: True)),
        (
            replay,
            lambda app: setattr(app.config["GATEWAY"].store, "reserve", lambda _v, _c, _r: 99),
        ),
        (sms_spoof, lambda app: setattr(app.config["GATEWAY"], "_verify_hmac", lambda _m, _k: True)),
        (telemetry_tamper, lambda app: setattr(app.config["TELEMETRY"], "secure", False)),
    ]
    for mod, mutator in mutations:
        _, passed = mod.run_attack("secured", app_mutator=mutator)
        assert passed is False, f"{mod.__name__} unexpectedly passed when defence disabled"

    _, m5_passed = can_injection.run_attack("secured", policy_path=str(bad_policy))
    assert m5_passed is False

    # Verify CLI subprocess also exits nonzero under disabled defence via wrapper invocation
    code = (
        "import sys; from attacks import expired_token; "
        "_, ok = expired_token.run_attack('secured', app_mutator=lambda a: setattr(a.config['SESSIONS'], 'secure', False)); "
        "sys.exit(0 if ok else 1)"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), check=False)
    assert proc.returncode != 0
