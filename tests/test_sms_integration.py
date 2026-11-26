import tempfile
from pathlib import Path

from cloud_api.app import create_app
from tcu_gateway.sms import make_sms_text
from testing.clock_utils import epoch_sim_clock
from testing.lab_fixtures import LAB_TRUSTED_SMS, LAB_USERS


def _login(client, username: str) -> dict[str, str]:
    r = client.post("/login", json={"username": username, "password": LAB_USERS[username]})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.get_json()['token']}"}


def test_sms_spoof_unstructured_and_bad_hmac_live_app():
    with tempfile.TemporaryDirectory() as tmp:
        # Vulnerable mode: spoofed trusted sender with legacy "UNLOCK veh01" unlocks ECU
        sim_v, _ = epoch_sim_clock()
        app_v = create_app(secure=False, clock=sim_v.now, db=str(Path(tmp) / "v.sqlite"))
        c_v = app_v.test_client()
        r_v = c_v.post(
            "/sms/send",
            json={"sender": LAB_TRUSTED_SMS["veh01"], "text": "UNLOCK veh01"},
            headers={"X-Test-Id": "4.2-v"},
        )
        assert r_v.status_code == 200
        body_v = r_v.get_json()
        assert body_v["accepted"] is True
        assert app_v.config["VEHICLES"]["veh01"].ecu.state.value == "unlocked"
        assert app_v.config["VEHICLES"]["veh01"].ecu.execution_count == 1

        # Secured mode: unstructured legacy SMS rejected at SMS Parser (invalid_json)
        sim_s, int_s = epoch_sim_clock()
        app_s = create_app(secure=True, clock=sim_s.now, db=str(Path(tmp) / "s.sqlite"))
        c_s = app_s.test_client()
        r_legacy = c_s.post(
            "/sms/send",
            json={"sender": LAB_TRUSTED_SMS["veh01"], "text": "UNLOCK veh01"},
            headers={"X-Test-Id": "4.2-s"},
        )
        assert r_legacy.status_code in (400, 403)
        assert r_legacy.get_json()["accepted"] is False
        assert r_legacy.get_json()["reason"] == "invalid_json"
        assert app_s.config["VEHICLES"]["veh01"].ecu.state.value == "locked"
        assert app_s.config["VEHICLES"]["veh01"].ecu.execution_count == 0

        # Secured mode: signed SMS with wrong key rejected at TCU Validator (bad_hmac)
        forged_text = make_sms_text("veh01", b"X" * 32, int_s(), action="unlock")
        r_bad_hmac = c_s.post(
            "/sms/send",
            json={"sender": LAB_TRUSTED_SMS["veh01"], "text": forged_text},
            headers={"X-Test-Id": "4.3-s"},
        )
        assert r_bad_hmac.status_code in (400, 403)
        assert r_bad_hmac.get_json()["accepted"] is False
        assert r_bad_hmac.get_json()["reason"] == "bad_hmac"
        assert app_s.config["VEHICLES"]["veh01"].ecu.state.value == "locked"
        assert app_s.config["VEHICLES"]["veh01"].ecu.execution_count == 0

        events = app_s.config["EVENTS"].snapshot()
        assert any(e["component"] == "sms" and e["reason"] == "invalid_json" and e["test_id"] == "4.2-s" for e in events)
        assert any(e["component"] == "tcu" and e["reason"] == "bad_hmac" and e["test_id"] == "4.3-s" for e in events)


def test_valid_signed_sms_live_ecu():
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, int_clock = epoch_sim_clock()
        app = create_app(secure=True, clock=sim_clock.now, db=str(Path(tmp) / "s.sqlite"))
        c = app.test_client()
        sms_key = app.config["SMS_KEYS"][("veh01", "sms", "v1")]
        signed = make_sms_text("veh01", sms_key, int_clock(), action="unlock")

        # Advance >1.0s since app boot to also verify bridge current-speed rebroadcast works via Flask /sms/send
        sim_clock.advance(5.0)
        r = c.post(
            "/sms/send",
            json={"sender": "+19995550000", "text": signed},
            headers={"X-Test-Id": "4.1-s"},
        )
        assert r.status_code == 200
        body = r.get_json()
        assert body["accepted"] is True
        assert body["door"] == "unlocked"
        assert body["execution_count"] == 1
        assert app.config["VEHICLES"]["veh01"].ecu.state.value == "unlocked"
        assert app.config["TELEMETRY"].last_verified("veh01")["door"] == "unlocked"

        # Confirm ORIGIN_SMS (0x02) on CAN body segment and test_id trace
        door_cmds = [f for f in app.config["VEHICLES"]["veh01"].segment("body").history() if f.arb_id == 0x2A0]
        assert len(door_cmds) == 1
        assert door_cmds[0].data[2] == 0x02
        comps = {e["component"] for e in app.config["EVENTS"].snapshot() if e["test_id"] == "4.1-s"}
        assert {"sms", "tcu", "gateway", "door_ecu", "telemetry_validator"}.issubset(comps)


def test_sms_cannot_replay_cloud_command_id():
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, int_clock = epoch_sim_clock()
        app = create_app(secure=True, clock=sim_clock.now, db=str(Path(tmp) / "shared.sqlite"))
        c = app.test_client()
        h = _login(c, "alaina")
        tap = app.config["COMMAND_TAP"]

        r_cloud = c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h)
        assert r_cloud.status_code == 200
        cloud_cmd_id = tap.last_captured["veh01"]["command_id"]
        assert app.config["VEHICLES"]["veh01"].ecu.execution_count == 1

        # Re-sign the exact same command_id using SMS key; shared Store rejects as duplicate_command
        sms_key = app.config["SMS_KEYS"][("veh01", "sms", "v1")]
        replay_sms = make_sms_text("veh01", sms_key, int_clock(), action="lock", command_id=cloud_cmd_id)
        r_sms = c.post("/sms/send", json={"sender": LAB_TRUSTED_SMS["veh01"], "text": replay_sms})
        assert r_sms.status_code in (400, 403)
        assert r_sms.get_json()["accepted"] is False
        assert r_sms.get_json()["reason"] == "duplicate_command"
        assert app.config["VEHICLES"]["veh01"].ecu.execution_count == 1
