import tempfile
from pathlib import Path

from cloud_api.app import create_app
from testing.clock_utils import epoch_sim_clock
from testing.lab_fixtures import LAB_USERS


def _login(client, username: str) -> dict[str, str]:
    r = client.post("/login", json={"username": username, "password": LAB_USERS[username]})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.get_json()['token']}"}


def test_command_tap_replay_vuln_vs_sec_real_ecu():
    with tempfile.TemporaryDirectory() as tmp:
        # Vulnerable mode: replaying captured C1 executes a second time on real M5 ECU
        sim_v, _ = epoch_sim_clock()
        app_v = create_app(secure=False, clock=sim_v.now, db=str(Path(tmp) / "v.sqlite"))
        c_v = app_v.test_client()
        h_v = _login(c_v, "alaina")
        tap_v = app_v.config["COMMAND_TAP"]

        r1_v = c_v.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h_v)
        assert r1_v.status_code == 200
        assert app_v.config["VEHICLES"]["veh01"].ecu.execution_count == 1
        captured_v = tap_v.last_captured["veh01"]
        assert "hmac" in captured_v and "command_id" in captured_v

        r_rep_v = tap_v.replay(captured_v, test_id="3.2-v")
        assert r_rep_v.accepted is True
        assert app_v.config["VEHICLES"]["veh01"].ecu.execution_count == 2

        # Secured mode: identical captured C1 replay is rejected by TCU Replay Store
        sim_s, _ = epoch_sim_clock()
        app_s = create_app(secure=True, clock=sim_s.now, db=str(Path(tmp) / "s.sqlite"))
        c_s = app_s.test_client()
        h_s = _login(c_s, "alaina")
        tap_s = app_s.config["COMMAND_TAP"]

        r1_s = c_s.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h_s)
        assert r1_s.status_code == 200
        assert app_s.config["VEHICLES"]["veh01"].ecu.execution_count == 1
        captured_s = tap_s.last_captured["veh01"]

        r_rep_s = tap_s.replay(captured_s, test_id="3.2-s")
        assert r_rep_s.accepted is False
        assert r_rep_s.reason == "duplicate_command"
        assert app_s.config["VEHICLES"]["veh01"].ecu.execution_count == 1


def test_x_test_id_propagates_to_ecu_and_telemetry_events():
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, _ = epoch_sim_clock()
        app = create_app(secure=True, clock=sim_clock.now, db=str(Path(tmp) / "trace.sqlite"))
        c = app.test_client()
        h = _login(c, "alaina")
        h["X-Test-Id"] = "TRACE-HTTP-1"

        r = c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h)
        assert r.status_code == 200

        events = [e for e in app.config["EVENTS"].snapshot() if e["test_id"] == "TRACE-HTTP-1"]
        components = {e["component"] for e in events}
        assert {"cloud_api", "tcu", "gateway", "door_ecu", "telemetry_validator"}.issubset(components)
