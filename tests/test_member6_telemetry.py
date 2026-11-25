from monitoring.dashboard import EventJournal
from monitoring.telemetry_adapter import TelemetryTestAdapter
from monitoring.telemetry_validator import TelemetryPublisher, TelemetryValidator, sign_record
from testing.clock_utils import epoch_sim_clock


def _build(secure: bool = True):
    sim_clock, _ = epoch_sim_clock()
    journal = EventJournal()
    keys = {"veh01": b"T" * 32, "veh02": b"U" * 32}
    validator = TelemetryValidator(keys, secure=secure, clock=sim_clock.now, sink=journal)
    adapter = TelemetryTestAdapter(validator)
    pub = TelemetryPublisher("veh01", keys["veh01"], clock=sim_clock.now)
    return sim_clock, journal, validator, adapter, pub


def test_tamper_and_replay_in_vulnerable_vs_secured():
    # Vulnerable mode accepts altered payload & stale sequence
    _, _, val_v, ad_v, pub_v = _build(secure=False)
    r1 = ad_v.forward(pub_v.publish("locked", battery=85, speed_kph=0), test_id="v1")
    assert r1.accepted is True and r1.reason == "unchecked_baseline"

    r2 = ad_v.forward(pub_v.publish("unlocked", battery=85, speed_kph=0), test_id="v2")
    assert r2.accepted is True
    r3 = ad_v.forward(pub_v.publish("locked", battery=85, speed_kph=0), test_id="v3")
    assert r3.accepted is True

    ad_v.alter_next(door="unlocked")
    r_tamper_v = ad_v.forward(pub_v.publish("locked", battery=85, speed_kph=0), test_id="v4")
    assert r_tamper_v.accepted is True
    assert val_v.last_verified("veh01")["door"] == "unlocked"

    # Secured mode rejects bad_hmac, stale_sequence, expired_telemetry, future_telemetry, schema, unknown_vehicle
    sim_s, journal_s, val_s, ad_s, pub_s = _build(secure=True)
    rec1 = pub_s.publish("locked", battery=85, speed_kph=0)
    assert ad_s.forward(rec1, test_id="s1").reason == "verified"

    rec2 = pub_s.publish("unlocked", battery=85, speed_kph=0)
    assert ad_s.forward(rec2, test_id="s2").reason == "verified"
    rec3 = pub_s.publish("locked", battery=85, speed_kph=0)
    assert ad_s.forward(rec3, test_id="s3").reason == "verified"

    # Tamper -> bad_hmac; retains locked
    ad_s.alter_next(door="unlocked")
    res_tamper = ad_s.forward(pub_s.publish("locked", battery=85, speed_kph=0), test_id="s4")
    assert res_tamper.accepted is False and res_tamper.reason == "bad_hmac"
    assert val_s.last_verified("veh01")["door"] == "locked"

    # Replay older valid signed seq=2 -> stale_sequence; retains locked
    ad_s.replay_next(rec2)
    res_replay = ad_s.forward(pub_s.publish("unlocked", battery=85, speed_kph=0), test_id="s5")
    assert res_replay.accepted is False and res_replay.reason == "stale_sequence"
    assert val_s.last_verified("veh01")["door"] == "locked"

    # Expired (>120s)
    stale_signed = pub_s.publish("unlocked", battery=85, speed_kph=0)
    sim_s.advance(125.0)
    res_exp = ad_s.forward(stale_signed, test_id="s6")
    assert res_exp.accepted is False and res_exp.reason == "expired_telemetry"

    # Future (>5s)
    future_rec = dict(pub_s.publish("unlocked", battery=85, speed_kph=0))
    future_rec["timestamp"] = int(sim_s.now()) + 10
    future_rec["hmac"] = sign_record(future_rec, b"T" * 32)
    res_fut = val_s.receive(future_rec, test_id="s7")
    assert res_fut.accepted is False and res_fut.reason == "future_telemetry"

    # Invalid schema & unknown vehicle
    assert val_s.receive({"vehicle_id": "veh01"}, test_id="s8").reason == "invalid_telemetry_schema"
    unknown_rec = TelemetryPublisher("veh99", b"Z" * 32, clock=sim_s.now).publish("locked", 85, 0)
    assert val_s.receive(unknown_rec, test_id="s9").reason == "unknown_vehicle"

    # Events preserve 7 fields & exclude raw HMAC digests or keys
    snap = journal_s.snapshot()
    assert snap
    for e in snap:
        assert set(e.keys()) == {"time", "component", "test_id", "vehicle_id", "action", "outcome", "reason"}
        assert rec1["hmac"] not in str(e)
        assert future_rec["hmac"] not in str(e)
