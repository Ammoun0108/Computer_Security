import json
import tempfile
from pathlib import Path

from cloud_api.app import create_app
from monitoring.dashboard import EventJournal, FIELDS
from tcu_gateway import Gateway, SimulatedECU, Store, make_command
from tcu_gateway.sms import SMSAdapter, SMSEmulator, make_sms_text
from testing.clock_utils import epoch_sim_clock
from testing.lab_fixtures import LAB_USERS
from vehicle_net.sim_clock import SimClock


def test_tcu_and_sms_emit_7_standard_fields():
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, int_clock = epoch_sim_clock()
        ecu = SimulatedECU()
        tcu_events = []
        sms_events = []
        keys = {
            ("veh01", "cloud", "v1"): b"C" * 32,
            ("veh01", "sms", "v1"): b"S" * 32,
        }
        gw = Gateway(
            Store(Path(tmp) / "tcu.sqlite"),
            keys,
            ecu,
            clock=int_clock,
            event_sink=tcu_events.append,
        )
        sms = SMSEmulator(SMSAdapter(gw, trusted_numbers={"+15550001111"}, event_sink=sms_events.append))

        r1 = gw.handle(make_command("veh01", b"C" * 32, int_clock()), ingress="cloud", test_id="3.1")
        assert r1.accepted is True
        assert ecu.frames[-1]["trace"]["test_id"] == "3.1"

        r2 = sms.send("+15550001111", make_sms_text("veh01", b"S" * 32, int_clock()), test_id="4.1")
        assert r2.accepted is True

        r3 = sms.send("+15550001111", "UNLOCK veh01", test_id="4.2")
        assert r3.accepted is False

        for ev in tcu_events + sms_events:
            for field in FIELDS:
                assert field in ev
            assert ev["component"] in ("tcu", "sms")
            assert ev["action"]
            assert ev["outcome"] in ("accepted", "rejected")
            assert ev["reason"]
        assert any(ev["test_id"] == "3.1" for ev in tcu_events)
        assert any(ev["test_id"] == "4.1" for ev in sms_events)
        assert any(ev["test_id"] == "4.2" for ev in sms_events)


def test_no_secrets_or_tokens_in_events():
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app(secure=True, db=str(Path(tmp) / "app.sqlite"))
        c = app.test_client()
        r = c.post("/login", json={"username": "alaina", "password": LAB_USERS["alaina"]})
        tok = r.get_json()["token"]
        h = {"Authorization": f"Bearer {tok}"}
        c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h)
        c.post("/logout", headers=h)
        c.post("/vehicle/veh01/command", json={"action": "lock"}, headers=h)

        journal: EventJournal = app.config["EVENTS"]
        serialized = json.dumps(journal.snapshot())
        assert tok not in serialized
        assert LAB_USERS["alaina"] not in serialized
        assert "hmac" not in serialized.lower()


def test_verify_hmac_seam_affects_only_target_instance():
    with tempfile.TemporaryDirectory() as tmp:
        _, int_clock = epoch_sim_clock()
        keys = {("veh01", "sms", "v1"): b"S" * 32}
        ecu1 = SimulatedECU()
        ecu2 = SimulatedECU()
        gw1 = Gateway(Store(Path(tmp) / "g1.sqlite"), keys, ecu1, clock=int_clock)
        gw2 = Gateway(Store(Path(tmp) / "g2.sqlite"), keys, ecu2, clock=int_clock)

        gw1._verify_hmac = lambda _m, _k: True
        forged = make_command("veh01", b"X" * 32, int_clock(), source="sms")

        assert gw1.handle(forged, ingress="sms").accepted is True
        assert ecu1.execution_count == 1
        r2 = gw2.handle(forged, ingress="sms")
        assert r2.accepted is False
        assert r2.reason == "bad_hmac"
        assert ecu2.execution_count == 0


def test_epoch_sim_clock_reuses_sim_clock():
    sim_clock, int_clock = epoch_sim_clock()
    assert isinstance(sim_clock, SimClock)
    t0 = int_clock()
    assert t0 >= 1_700_000_000
    sim_clock.advance(61.5)
    assert int_clock() == t0 + 61
