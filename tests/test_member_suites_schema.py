from pathlib import Path

from monitoring.results_table import COLUMNS


def test_member1_suite_pass_and_layer_mismatch_fails(tmp_path):
    from run_member1_suite import run_suite

    rows, all_passed = run_suite(results_dir=tmp_path)
    assert all_passed is True
    assert len(rows) == 10
    assert (tmp_path / "member1.csv").exists()
    for row in rows:
        assert tuple(row.keys()) == COLUMNS
        assert row["owner"] == "M1"
    sec_rows = [r for r in rows if r["mode"] == "Secured"]
    assert all(r["pass_fail"] == "PASS" for r in sec_rows)
    assert any("TokenAuth" in r["observed_outcome"] for r in sec_rows)

    # Disable SessionStore.secure in Secured mode -> 1.3 / 1.4 fail expected_layer="TokenAuth"
    def disable_token_auth(app):
        app.config["SESSIONS"].secure = False

    bad_rows, bad_passed = run_suite(results_dir=tmp_path / "mutated", app_mutator=disable_token_auth)
    assert bad_passed is False
    failed_13 = [r for r in bad_rows if r["test_id"] == "1.3" and r["mode"] == "Secured"]
    assert len(failed_13) == 1 and failed_13[0]["pass_fail"] == "FAIL"
    assert "expected TokenAuth" in failed_13[0]["observed_outcome"]


def test_member2_suite_pass_and_layer_mismatch_fails(tmp_path):
    from run_member2_suite import run_suite

    rows, all_passed = run_suite(results_dir=tmp_path)
    assert all_passed is True
    assert len(rows) == 12
    assert (tmp_path / "member2.csv").exists()
    for row in rows:
        assert tuple(row.keys()) == COLUMNS
        assert row["owner"] == "M2"
    sec_rows = [r for r in rows if r["mode"] == "Secured"]
    assert all(r["pass_fail"] == "PASS" for r in sec_rows)
    assert any("Ownership" in r["observed_outcome"] for r in sec_rows)
    assert any("Rate Limiter" in r["observed_outcome"] for r in sec_rows)

    # Disable RateLimiter only -> 2.5 fails expected_layer="Rate Limiter"
    def disable_rate_limiter(app):
        app.config["RATE_LIMITER"].secure = False

    bad_rows, bad_passed = run_suite(results_dir=tmp_path / "mutated", app_mutator=disable_rate_limiter)
    assert bad_passed is False
    failed_25 = [r for r in bad_rows if r["test_id"] == "2.5" and r["mode"] == "Secured"]
    assert len(failed_25) == 1 and failed_25[0]["pass_fail"] == "FAIL"
    assert "expected Rate Limiter" in failed_25[0]["observed_outcome"]


def test_member3_suite_pass_and_layer_mismatch_fails(tmp_path):
    from run_member3_suite import run_suite

    rows, all_passed = run_suite(results_dir=tmp_path)
    assert all_passed is True
    assert len(rows) == 10
    assert (tmp_path / "member3.csv").exists()
    for row in rows:
        assert tuple(row.keys()) == COLUMNS
        assert row["owner"] == "M3"
    sec_rows = [r for r in rows if r["mode"] == "Secured"]
    assert all(r["pass_fail"] == "PASS" for r in sec_rows)
    assert any("TCU Replay Store" in r["observed_outcome"] for r in sec_rows)
    assert any("TCU Validator" in r["observed_outcome"] for r in sec_rows)

    # Disable Store.reserve deduplication only -> 3.2 fails expected_layer="TCU Replay Store"
    counter = {"n": 0}

    def disable_replay_store(app):
        def fake_reserve(vehicle, command, received):
            counter["n"] += 1
            return counter["n"]

        app.config["GATEWAY"].store.reserve = fake_reserve

    bad_rows, bad_passed = run_suite(results_dir=tmp_path / "mutated", app_mutator=disable_replay_store)
    assert bad_passed is False
    failed_32 = [r for r in bad_rows if r["test_id"] == "3.2" and r["mode"] == "Secured"]
    assert len(failed_32) == 1 and failed_32[0]["pass_fail"] == "FAIL"
    assert "expected TCU Replay Store" in failed_32[0]["observed_outcome"]


def test_member4_suite_pass_and_layer_mismatch_fails(tmp_path):
    from run_member4_suite import run_suite

    rows, all_passed = run_suite(results_dir=tmp_path)
    assert all_passed is True
    assert len(rows) == 8
    assert (tmp_path / "member4.csv").exists()
    for row in rows:
        assert tuple(row.keys()) == COLUMNS
        assert row["owner"] == "M4"
    sec_rows = [r for r in rows if r["mode"] == "Secured"]
    assert all(r["pass_fail"] == "PASS" for r in sec_rows)
    row_42 = next(r for r in sec_rows if r["test_id"] == "4.2")
    row_43 = next(r for r in sec_rows if r["test_id"] == "4.3")
    assert "SMS Parser" in row_42["observed_outcome"]
    assert "TCU Validator" in row_43["observed_outcome"]

    # Disable Gateway._verify_hmac only (D-INT-8) -> 4.3 fails expected_layer="TCU Validator"
    def disable_tcu_hmac(app):
        app.config["GATEWAY"]._verify_hmac = lambda _m, _k: True

    bad_rows, bad_passed = run_suite(results_dir=tmp_path / "mutated", app_mutator=disable_tcu_hmac)
    assert bad_passed is False
    failed_43 = [r for r in bad_rows if r["test_id"] == "4.3" and r["mode"] == "Secured"]
    assert len(failed_43) == 1 and failed_43[0]["pass_fail"] == "FAIL"
    assert "expected TCU Validator" in failed_43[0]["observed_outcome"]


def test_member6_suite_pass_and_layer_mismatch_fails(tmp_path):
    from run_member6_suite import run_suite

    rows, all_passed = run_suite(results_dir=tmp_path)
    assert all_passed is True
    assert len(rows) == 8
    assert (tmp_path / "member6.csv").exists()
    assert (tmp_path / "member6_events.jsonl").exists()
    for row in rows:
        assert tuple(row.keys()) == COLUMNS
        assert row["owner"] == "M6"
    sec_rows = [r for r in rows if r["mode"] == "Secured"]
    assert all(r["pass_fail"] == "PASS" for r in sec_rows)
    assert any("Telemetry Validator" in r["observed_outcome"] for r in sec_rows)

    # Disable TelemetryValidator.secure only -> 6.2 fails expected_layer="Telemetry Validator"
    def disable_telemetry_validator(app):
        app.config["TELEMETRY"].secure = False

    bad_rows, bad_passed = run_suite(results_dir=tmp_path / "mutated", app_mutator=disable_telemetry_validator)
    assert bad_passed is False
    failed_62 = [r for r in bad_rows if r["test_id"] == "6.2" and r["mode"] == "Secured"]
    assert len(failed_62) == 1 and failed_62[0]["pass_fail"] == "FAIL"
    assert "expected Telemetry Validator" in failed_62[0]["observed_outcome"]




