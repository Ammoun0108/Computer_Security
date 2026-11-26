import tempfile
from pathlib import Path

from cloud_api.app import create_app
from testing.clock_utils import epoch_sim_clock
from testing.lab_fixtures import LAB_USERS


def _login(client, username: str) -> dict[str, str]:
    r = client.post("/login", json={"username": username, "password": LAB_USERS[username]})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.get_json()['token']}"}


def test_monitor_endpoints_auth_and_live_telemetry_visibility():
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, _ = epoch_sim_clock()
        app = create_app(secure=True, clock=sim_clock.now, db=str(Path(tmp) / "m6api.sqlite"))
        c = app.test_client()

        # Public HTML monitor page loads; JSON APIs require alaina
        assert c.get("/monitor").status_code == 200
        assert c.get("/monitor/events").status_code == 401
        assert c.get("/monitor/status").status_code == 401
        assert c.get("/monitor/results").status_code == 401

        h_chris = _login(c, "chris")
        assert c.get("/monitor/events", headers=h_chris).status_code == 403
        assert c.get("/monitor/status", headers=h_chris).status_code == 403
        assert c.get("/monitor/results", headers=h_chris).status_code == 403

        h_alaina = _login(c, "alaina")
        r_status0 = c.get("/monitor/status", headers=h_alaina)
        assert r_status0.status_code == 200
        v_map = r_status0.get_json()["vehicles"]
        assert v_map["veh01"]["door"] == "locked" and v_map["veh02"]["door"] == "locked"

        # Valid unlock updates both /vehicle/veh01/status and /monitor/status; tamper retains locked
        adapter = app.config["TELEMETRY_ADAPTER"]
        adapter.alter_next(door="unlocked")
        app.config["ECU"].receivers["veh01"].publish_snapshot(door="locked", test_id="api-tamper")
        r_after_tamper = c.get("/monitor/status", headers=h_alaina)
        assert r_after_tamper.get_json()["vehicles"]["veh01"]["door"] == "locked"

        r_events = c.get("/monitor/events", headers=h_alaina)
        assert r_events.status_code == 200
        events = r_events.get_json()["events"]
        assert any(e["component"] == "telemetry_validator" and e["reason"] == "bad_hmac" for e in events)
        assert c.get("/monitor/results", headers=h_alaina).status_code == 200
