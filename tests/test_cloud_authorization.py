import tempfile
from pathlib import Path

from cloud_api.app import create_app
from testing.clock_utils import epoch_sim_clock
from testing.lab_fixtures import LAB_USERS


def _login(client, username: str) -> dict[str, str]:
    r = client.post("/login", json={"username": username, "password": LAB_USERS[username]})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.get_json()['token']}"}


def test_idor_read_and_command_vulnerable_vs_secured():
    with tempfile.TemporaryDirectory() as tmp:
        # Vulnerable mode: alaina can read and unlock chris's veh02
        sim_v, _ = epoch_sim_clock()
        app_v = create_app(secure=False, clock=sim_v.now, db=str(Path(tmp) / "v.sqlite"))
        c_v = app_v.test_client()
        h_v = _login(c_v, "alaina")

        r_read_v = c_v.get("/vehicle/veh02/status", headers=h_v)
        assert r_read_v.status_code == 200
        assert r_read_v.get_json()["door"] == "locked"

        r_cmd_v = c_v.post("/vehicle/veh02/command", json={"action": "unlock"}, headers=h_v)
        assert r_cmd_v.status_code == 200
        assert r_cmd_v.get_json()["door"] == "unlocked"
        assert r_cmd_v.get_json()["execution_count"] == 1
        assert app_v.config["VEHICLES"]["veh02"].ecu.execution_count == 1
        assert app_v.config["VEHICLES"]["veh01"].ecu.execution_count == 0

        # Secured mode: alaina is blocked with 403 not_owner; veh02 remains locked/0
        sim_s, _ = epoch_sim_clock()
        app_s = create_app(secure=True, clock=sim_s.now, db=str(Path(tmp) / "s.sqlite"))
        c_s = app_s.test_client()
        h_s = _login(c_s, "alaina")

        r_read_s = c_s.get("/vehicle/veh02/status", headers=h_s)
        assert r_read_s.status_code == 403
        assert r_read_s.get_json()["error"] == "forbidden"

        r_cmd_s = c_s.post("/vehicle/veh02/command", json={"action": "unlock"}, headers=h_s)
        assert r_cmd_s.status_code == 403
        assert r_cmd_s.get_json()["error"] == "forbidden"
        assert app_s.config["VEHICLES"]["veh02"].ecu.state.value == "locked"
        assert app_s.config["VEHICLES"]["veh02"].ecu.execution_count == 0

        events = app_s.config["EVENTS"].snapshot()
        not_owner = [e for e in events if e["component"] == "cloud_api" and e["reason"] == "not_owner"]
        assert len(not_owner) == 2


def test_chris_controls_veh02_and_get_vehicles():
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, _ = epoch_sim_clock()
        app = create_app(secure=True, clock=sim_clock.now, db=str(Path(tmp) / "s.sqlite"))
        c = app.test_client()

        assert c.get("/vehicles").status_code == 401

        h_alaina = _login(c, "alaina")
        h_chris = _login(c, "chris")

        r_a = c.get("/vehicles", headers=h_alaina)
        assert r_a.status_code == 200
        assert r_a.get_json()["vehicles"] == ["veh01"]

        r_c = c.get("/vehicles", headers=h_chris)
        assert r_c.status_code == 200
        assert r_c.get_json()["vehicles"] == ["veh02"]

        r_unlock = c.post("/vehicle/veh02/command", json={"action": "unlock"}, headers=h_chris)
        assert r_unlock.status_code == 200
        assert r_unlock.get_json()["door"] == "unlocked"
        assert r_unlock.get_json()["execution_count"] == 1
        assert app.config["VEHICLES"]["veh02"].ecu.state.value == "unlocked"
        assert app.config["VEHICLES"]["veh01"].ecu.state.value == "locked"


def test_rate_limiter_50_request_burst_and_login_excluded():
    with tempfile.TemporaryDirectory() as tmp:
        # Vulnerable mode: all 50 requests return 200
        sim_v, _ = epoch_sim_clock()
        app_v = create_app(secure=False, clock=sim_v.now, db=str(Path(tmp) / "v.sqlite"))
        c_v = app_v.test_client()
        h_v = _login(c_v, "alaina")
        codes_v = [c_v.get("/vehicle/veh01/status", headers=h_v).status_code for _ in range(50)]
        assert codes_v.count(200) == 50
        assert codes_v.count(429) == 0

        # Secured mode: /login calls are NOT counted; 50 /vehicle/* calls -> 10x 200, 40x 429
        sim_s, _ = epoch_sim_clock()
        app_s = create_app(secure=True, clock=sim_s.now, db=str(Path(tmp) / "s.sqlite"))
        c_s = app_s.test_client()

        for _ in range(15):
            h_s = _login(c_s, "alaina")

        codes_s = [c_s.get("/vehicle/veh01/status", headers=h_s).status_code for _ in range(50)]
        assert codes_s[:10] == [200] * 10
        assert codes_s[10:] == [429] * 40

        rl_events = [
            e for e in app_s.config["EVENTS"].snapshot()
            if e["component"] == "cloud_api" and e["outcome"] == "rejected" and e["reason"] == "rate_limited"
        ]
        assert len(rl_events) == 40

        # Separate user (chris) is isolated and still allowed
        h_chris = _login(c_s, "chris")
        r_chris = c_s.post("/vehicle/veh02/command", json={"action": "unlock"}, headers=h_chris)
        assert r_chris.status_code == 200
        assert app_s.config["VEHICLES"]["veh02"].ecu.execution_count == 1

        # Window resets after 61s for alaina
        sim_s.advance(61.0)
        r_after = c_s.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h_s)
        assert r_after.status_code == 200
        assert app_s.config["VEHICLES"]["veh01"].ecu.execution_count == 1


def test_speed_hook_triggers_moving_interlock():
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, _ = epoch_sim_clock()
        app = create_app(secure=True, clock=sim_clock.now, db=str(Path(tmp) / "s.sqlite"))
        c = app.test_client()
        h = _login(c, "alaina")

        r_spd = c.post("/vehicle/veh01/speed", json={"speed_kph": 60}, headers=h)
        assert r_spd.status_code == 200
        assert r_spd.get_json()["speed_kph"] == 60

        r_cmd = c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h)
        assert r_cmd.status_code == 200  # TCU forwarded; M5 ECU stopped it
        body = r_cmd.get_json()
        assert body["accepted"] is True
        assert body["door"] == "locked"
        assert body["execution_count"] == 0
