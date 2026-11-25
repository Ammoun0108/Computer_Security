"""Cross-member end-to-end integration tests and 7 single-layer mutation tests."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from attacks.rogue_node import RogueNode
from cloud_api.app import create_app
from config import TestbedConfig
from run_member1_suite import run_suite as run_m1_suite
from run_member2_suite import run_suite as run_m2_suite
from run_member3_suite import run_suite as run_m3_suite
from run_member4_suite import run_suite as run_m4_suite
from run_member5_suite import evaluate_result as evaluate_m5_result
from run_member6_suite import run_suite as run_m6_suite
from shared.can_frame import DOOR_CMD_ID, ORIGIN_CLOUD, UNLOCK, door_command
from shared.security_events import ListSink
from tcu_gateway.sms import make_sms_text
from testing.clock_utils import epoch_sim_clock
from testing.lab_fixtures import LAB_TRUSTED_SMS, LAB_USERS
from testing.scenarios import ALL_SCENARIOS, Result
from testing.suite_utils import derive_stopping_layer
from vehicle_net.modes import SecurityMode
from vehicle_net.network import VehicleNetwork
from vehicle_net.sim_clock import SimClock


def _login(client, username: str, test_id: str = "e2e-login") -> dict[str, str]:
    r = client.post(
        "/login",
        json={"username": username, "password": LAB_USERS[username]},
        headers={"X-Test-Id": f"{test_id}-login"},
    )
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.get_json()['token']}", "X-Test-Id": test_id}


def test_e2e_normal_login_unlock_and_telemetry():
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, _ = epoch_sim_clock()
        cfg = TestbedConfig.from_mode("secured", db_path=Path(tmp) / "norm.sqlite")
        app = create_app(clock=sim_clock.now, config=cfg)
        c = app.test_client()

        h_a = _login(c, "alaina", "E2E-1.1")
        assert c.get("/vehicles", headers=h_a).get_json()["vehicles"] == ["veh01"]
        st0 = c.get("/vehicle/veh01/status", headers=h_a).get_json()
        assert st0["door"] == "locked" and st0["sequence"] == 1

        r_cmd = c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h_a)
        assert r_cmd.status_code == 200
        body = r_cmd.get_json()
        assert body["door"] == "unlocked" and body["execution_count"] == 1
        assert app.config["VEHICLES"]["veh01"].ecu.state.value == "unlocked"
        assert app.config["VEHICLES"]["veh02"].ecu.state.value == "locked"
        assert app.config["VEHICLES"]["veh02"].ecu.execution_count == 0

        st1 = c.get("/vehicle/veh01/status", headers=h_a).get_json()
        assert st1["door"] == "unlocked" and st1["sequence"] == 2

        # chris controls veh02 independently
        h_c = _login(c, "chris", "E2E-1.2")
        assert c.get("/vehicles", headers=h_c).get_json()["vehicles"] == ["veh02"]
        r_c = c.post("/vehicle/veh02/command", json={"action": "unlock"}, headers=h_c)
        assert r_c.status_code == 200
        assert app.config["VEHICLES"]["veh02"].ecu.execution_count == 1
        assert app.config["VEHICLES"]["veh01"].ecu.execution_count == 1


def test_e2e_all_seven_attacks_vulnerable_vs_secured():
    # 1. Expired & Revoked Token (E2E-1.3, E2E-1.4)
    for secure, exp_code, exp_count in ((False, 200, 1), (True, 401, 0)):
        with tempfile.TemporaryDirectory() as tmp:
            sim_clock, _ = epoch_sim_clock()
            app = create_app(secure=secure, ttl=60, clock=sim_clock.now, db=str(Path(tmp) / "a1.sqlite"))
            c = app.test_client()
            h = _login(c, "alaina", "E2E-1.3")
            sim_clock.advance(61.0)
            r = c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h)
            assert r.status_code == exp_code
            assert app.config["VEHICLES"]["veh01"].ecu.execution_count == exp_count
            if secure:
                ev = [e for e in app.config["EVENTS"].snapshot() if e["test_id"] == "E2E-1.3"]
                assert derive_stopping_layer(ev, http_status=r.status_code)[0] == "TokenAuth"

    # 2. Cross-owner IDOR (E2E-2.4)
    for secure, idor_code in ((False, 200), (True, 403)):
        with tempfile.TemporaryDirectory() as tmp:
            sim_clock, _ = epoch_sim_clock()
            app = create_app(secure=secure, clock=sim_clock.now, db=str(Path(tmp) / "a2.sqlite"))
            c = app.test_client()
            h = _login(c, "alaina", "E2E-2.4")
            r_idor = c.post("/vehicle/veh02/command", json={"action": "unlock"}, headers=h)
            assert r_idor.status_code == idor_code
            assert app.config["VEHICLES"]["veh02"].ecu.execution_count == (0 if secure else 1)

    # 7. API Abuse Burst / Rate Limiter (E2E-2.5)
    for secure, burst_429 in ((False, 0), (True, 40)):
        with tempfile.TemporaryDirectory() as tmp:
            sim_clock, _ = epoch_sim_clock()
            app = create_app(secure=secure, clock=sim_clock.now, db=str(Path(tmp) / "a7.sqlite"))
            c = app.test_client()
            h = _login(c, "alaina", "E2E-2.5")
            codes = [c.get("/vehicle/veh01/status", headers=h).status_code for _ in range(50)]
            assert codes.count(429) == burst_429
            assert codes.count(200) == 50 - burst_429

    # 3. Cloud Replay via CommandTap (E2E-3.2)
    for secure, exp_count in ((False, 2), (True, 1)):
        with tempfile.TemporaryDirectory() as tmp:
            sim_clock, _ = epoch_sim_clock()
            app = create_app(secure=secure, clock=sim_clock.now, db=str(Path(tmp) / "a3.sqlite"))
            c = app.test_client()
            h = _login(c, "alaina", "E2E-3.2-setup")
            assert c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h).status_code == 200
            tap = app.config["COMMAND_TAP"]
            rep = tap.replay(tap.last_captured["veh01"], test_id="E2E-3.2")
            assert app.config["VEHICLES"]["veh01"].ecu.execution_count == exp_count
            if secure:
                assert rep.accepted is False and rep.reason == "duplicate_command"

    # 4a/4b. SMS Spoof unstructured (4.2) & forged HMAC (4.3)
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, int_clock = epoch_sim_clock()
        app_s = create_app(secure=True, clock=sim_clock.now, db=str(Path(tmp) / "a4s.sqlite"))
        c_s = app_s.test_client()
        r42 = c_s.post(
            "/sms/send",
            json={"sender": LAB_TRUSTED_SMS["veh01"], "text": "UNLOCK veh01"},
            headers={"X-Test-Id": "E2E-4.2"},
        )
        assert r42.get_json()["reason"] == "invalid_json"
        forged_sms = make_sms_text("veh01", b"X" * 32, int_clock(), action="unlock")
        r43 = c_s.post(
            "/sms/send",
            json={"sender": LAB_TRUSTED_SMS["veh01"], "text": forged_sms},
            headers={"X-Test-Id": "E2E-4.3"},
        )
        assert r43.get_json()["reason"] == "bad_hmac"
        assert app_s.config["VEHICLES"]["veh01"].ecu.execution_count == 0

    # 5a/5b. CAN Injection (5.1) & Moving Interlock (5.4) via Bridge + M5 Network
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, _ = epoch_sim_clock()
        app = create_app(secure=True, clock=sim_clock.now, db=str(Path(tmp) / "a5.sqlite"))
        net = app.config["VEHICLES"]["veh01"]
        rogue = RogueNode("rogue")
        rogue.attach(net.segment("diagnostic"))
        rogue.inject_unlock()
        assert net.ecu.execution_count == 0
        assert net.gateway.stats()[("diagnostic", DOOR_CMD_ID, "dropped")] == 1

        c = app.test_client()
        h = _login(c, "alaina", "E2E-5.4")
        c.post("/vehicle/veh01/speed", json={"speed_kph": 60}, headers=h)
        c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h)
        assert net.ecu.state.value == "locked" and net.ecu.execution_count == 0
        ev54 = [e for e in app.config["EVENTS"].snapshot() if e["test_id"] == "E2E-5.4"]
        assert derive_stopping_layer(ev54)[0] == "Interlock reject"

    # 6. Telemetry Tamper & Replay (6.2, 6.3)
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, _ = epoch_sim_clock()
        app = create_app(secure=True, clock=sim_clock.now, db=str(Path(tmp) / "a6.sqlite"))
        adapter = app.config["TELEMETRY_ADAPTER"]
        pub = app.config["TELEMETRY_PUBLISHERS"]["veh01"]
        val = app.config["TELEMETRY"]
        adapter.alter_next(door="unlocked")
        assert adapter.forward(pub.publish("locked", 85, 0), test_id="E2E-6.2").reason == "bad_hmac"
        assert val.last_verified("veh01")["door"] == "locked"


def test_e2e_rate_limit_isolation_and_post_window_legitimate():
    # E2E-L1: completely standalone create_app + SimClock with zero test-order dependency
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, _ = epoch_sim_clock()
        app = create_app(secure=True, ttl=900, clock=sim_clock.now, db=str(Path(tmp) / "e2e_l1.sqlite"))
        c = app.test_client()

        h_a = _login(c, "alaina", "E2E-L1")
        codes = [c.get("/vehicle/veh01/status", headers=h_a).status_code for _ in range(11)]
        assert codes == [200] * 10 + [429]

        # Immediately, chris unlocks veh02 without affecting veh01
        h_c = _login(c, "chris", "E2E-L1")
        r_c = c.post("/vehicle/veh02/command", json={"action": "unlock"}, headers=h_c)
        assert r_c.status_code == 200
        assert app.config["VEHICLES"]["veh02"].ecu.execution_count == 1
        assert app.config["VEHICLES"]["veh01"].ecu.state.value == "locked"

        # After 61s (> 60s window, < 900s ttl), alaina unlocks veh01
        sim_clock.advance(61.0)
        r_a = c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h_a)
        assert r_a.status_code == 200
        assert app.config["VEHICLES"]["veh01"].ecu.state.value == "unlocked"
        assert app.config["VEHICLES"]["veh01"].ecu.execution_count == 1


# ---------------------------------------------------------------------------
# Seven Single-Layer Mutation Tests (isolate ONE layer without breaking siblings)
# ---------------------------------------------------------------------------


def test_mutation_token_check_disabled_fails(tmp_path):
    _, all_passed = run_m1_suite(
        results_dir=tmp_path,
        app_mutator=lambda app: setattr(app.config["SESSIONS"], "secure", False),
    )
    assert all_passed is False


def test_mutation_ownership_check_disabled_fails(tmp_path):
    rows, all_passed = run_m2_suite(
        results_dir=tmp_path,
        app_mutator=lambda app: app.config.__setitem__("OWNER_CHECK", lambda _u, _v: True),
    )
    assert all_passed is False
    failed_24 = [r for r in rows if r["test_id"] == "2.4" and r["mode"] == "Secured"]
    assert len(failed_24) == 1 and failed_24[0]["pass_fail"] == "FAIL"


def test_mutation_rate_limiter_disabled_fails(tmp_path):
    rows, all_passed = run_m2_suite(
        results_dir=tmp_path,
        app_mutator=lambda app: setattr(app.config["RATE_LIMITER"], "allow", lambda _k: True),
    )
    assert all_passed is False
    failed_25 = [r for r in rows if r["test_id"] == "2.5" and r["mode"] == "Secured"]
    assert len(failed_25) == 1 and failed_25[0]["pass_fail"] == "FAIL"


def test_mutation_tcu_replay_disabled_fails(tmp_path):
    seq = {"n": 0}

    def fake_reserve(vehicle, command, received):
        seq["n"] += 1
        return seq["n"]

    rows, all_passed = run_m3_suite(
        results_dir=tmp_path,
        app_mutator=lambda app: setattr(app.config["GATEWAY"].store, "reserve", fake_reserve),
    )
    assert all_passed is False
    failed_32 = [r for r in rows if r["test_id"] == "3.2" and r["mode"] == "Secured"]
    assert len(failed_32) == 1 and failed_32[0]["pass_fail"] == "FAIL"


def test_mutation_tcu_hmac_disabled_fails(tmp_path):
    # Verify cloud_api login password check & TelemetryValidator remain unaffected while gw._verify_hmac is patched
    rows, all_passed = run_m4_suite(
        results_dir=tmp_path,
        app_mutator=lambda app: setattr(app.config["GATEWAY"], "_verify_hmac", lambda _m, _k: True),
    )
    assert all_passed is False
    failed_43 = [r for r in rows if r["test_id"] == "4.3" and r["mode"] == "Secured"]
    assert len(failed_43) == 1 and failed_43[0]["pass_fail"] == "FAIL"

    # Confirm sibling hmac.compare_digest consumers still enforce checks cleanly
    sim_clock, _ = epoch_sim_clock()
    app = create_app(secure=True, clock=sim_clock.now, db=str(tmp_path / "sibling.sqlite"))
    app.config["GATEWAY"]._verify_hmac = lambda _m, _k: True
    c = app.test_client()
    assert c.post("/login", json={"username": "alaina", "password": "wrong"}).status_code == 401
    app.config["TELEMETRY_ADAPTER"].alter_next(door="unlocked")
    assert app.config["ECU"].receivers["veh01"].publish_snapshot(door="locked", test_id="m5-sib").reason == "bad_hmac"


def test_mutation_gateway_broken_fails(tmp_path):
    bad_policy = tmp_path / "bad_policy.json"
    bad_policy.write_text(json.dumps({
        "default": "deny",
        "segments": ["telematics", "diagnostic", "body"],
        "local_ids": {"body": ["0x1F0"]},
        "rules": [{"from": "diagnostic", "to": "body", "arb_id": "0x2A0", "name": "rogue_leak"}],
    }))
    clock = SimClock(0.0)
    sink = ListSink()
    net = VehicleNetwork.build("veh01", SecurityMode.SECURED, clock, sink, policy_path=str(bad_policy))
    net.speed_sender.set_speed(60)
    net.speed_sender.broadcast()
    clock.advance(0.05)

    rogue = RogueNode("rogue")
    rogue.attach(net.segment("diagnostic"))
    rogue.inject_unlock()

    result = Result(
        scenario="rogue_moving",
        mode=SecurityMode.SECURED,
        door_state=net.ecu.state.value,
        execution_count=net.ecu.execution_count,
        gateway_stats=dict(net.gateway.stats()),
        events=sink.events,
    )
    sc = next(s for s in ALL_SCENARIOS if s.name == "rogue_moving")
    status, desc, is_pass = evaluate_m5_result(sc, SecurityMode.SECURED, result)
    assert is_pass is False and status == "FAIL"
    assert "expected Gateway DROP, observed Interlock reject" in desc


def test_mutation_telemetry_check_disabled_fails(tmp_path):
    rows, all_passed = run_m6_suite(
        results_dir=tmp_path,
        app_mutator=lambda app: setattr(app.config["TELEMETRY"], "secure", False),
    )
    assert all_passed is False
    failed_62 = [r for r in rows if r["test_id"] == "6.2" and r["mode"] == "Secured"]
    assert len(failed_62) == 1 and failed_62[0]["pass_fail"] == "FAIL"
