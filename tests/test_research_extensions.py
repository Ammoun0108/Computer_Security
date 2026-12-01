"""Research extensions: vehicle-anchored ownership (Idea 1), cross-layer provenance
(Idea 2), physical-tamper guard (Idea 3), CAN-TP and the extended vehicle features."""
from __future__ import annotations

import pytest

from attacks.rogue_node import RogueNode
from cloud_api.app import create_app
from config import TestbedConfig
from shared.can_frame import ORIGIN_LOCAL, CanFrame, action_frame
from shared.security_events import ListSink
from tcu_gateway import make_command
from testing.lab_fixtures import LAB_USERS
from vehicle_net.modes import SecurityMode
from vehicle_net.network import VehicleNetwork
from vehicle_net.sim_clock import SimClock
from vehicle_trust.cantp import Reassembler, segment
from vehicle_trust.phone import PhoneWallet
from vehicle_trust.provenance import ProvenanceMonitor
from vehicle_trust.vault import OwnershipVault
from vehicle_trust.vsm import deliver

T0 = 1_700_000_000.0


class FakeClock:
    def __init__(self, t: float = T0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def zt_net(tamper=True, cooling_off_s=3600.0):
    clock, sink = SimClock(T0), ListSink()
    prov = ProvenanceMonitor(sink, clock, zero_trust=True)
    net = VehicleNetwork.build("veh01", SecurityMode.SECURED, clock, sink,
                               policy_path="vehicle_net/routing_policy_zt.json", ids=True)
    net.install_extensions(can_master_key=b"M" * 32, zero_trust=True, tamper_guard=tamper,
                           provenance=prov, vault_options=dict(cooling_off_s=cooling_off_s))
    return net, clock, sink, prov


def enroll(net, clock, phone):
    res, _ = deliver(net, phone.pair_request("veh01", clock.now()))
    assert res.reason == "awaiting_cabin_approval"
    return net.vault.cabin_approve(phone.key_id)


def park(net):
    net.speed_sender.set_speed(0)
    net.speed_sender.broadcast()


def send(net, clock, phone, action, **trace):
    park(net)
    res, _ = deliver(net, phone.intent("veh01", action, clock.now()), trace or None)
    return res


# --- CAN-TP -------------------------------------------------------------------

@pytest.mark.parametrize("n", [1, 7, 8, 500, 4095])
def test_cantp_roundtrip(n):
    payload = bytes(i % 251 for i in range(n))
    got = []
    rx = Reassembler(lambda b, t: got.append(b))
    frames = segment(payload, 0x6A0)
    assert all(len(f.data) <= 8 for f in frames)
    for f in frames:
        rx.feed(f)
    assert got == [payload]


def test_cantp_injected_frame_aborts_transfer():
    got = []
    rx = Reassembler(lambda b, t: got.append(b))
    frames = segment(b"x" * 100, 0x6A0)
    rx.feed(frames[0])
    rx.feed(frames[1])
    rx.feed(CanFrame(0x6A0, bytes([0x25]) + b"evil!!!"))  # wrong sequence number
    for f in frames[2:]:
        rx.feed(f)
    assert got == [] and rx.errors >= 1


# --- Idea 1: OwnershipVault / VSM ---------------------------------------------------

def test_pairing_needs_in_car_approval():
    net, clock, *_ = zt_net()
    phone = PhoneWallet("owner")
    res, frames = deliver(net, phone.pair_request("veh01", clock.now()))
    assert res.reason == "awaiting_cabin_approval" and frames > 1
    assert send(net, clock, phone, "unlock").reason == "unknown_device"
    assert net.vault.cabin_approve(phone.key_id).reason == "enrolled_owner"
    assert send(net, clock, phone, "unlock").reason == "actuated"
    assert net.ecu.state.value == "unlocked"


def test_cloud_cannot_approve_pairing_and_window_expires():
    net, clock, *_ = zt_net()
    phone = PhoneWallet()
    deliver(net, phone.pair_request("veh01", clock.now()))
    net.advance(301)
    assert net.vault.cabin_approve(phone.key_id).reason == "no_pending_request"


def test_new_owner_after_existing_needs_cooling_off_or_owner_approval():
    net, clock, *_ = zt_net(cooling_off_s=3600)
    owner, thief = PhoneWallet("owner"), PhoneWallet("thief")
    enroll(net, clock, owner)
    assert enroll(net, clock, thief).reason == "cooling_off"  # thief sitting in the car
    assert send(net, clock, thief, "unlock").reason == "unknown_device"
    # the real owner sees the pending request and cancels it
    res, _ = deliver(net, owner.cancel_pending("veh01", thief.key_id, clock.now()))
    assert res.reason == "pending_cancelled"
    net.vault.clock.advance(3601)
    assert send(net, clock, thief, "unlock").reason == "unknown_device"


def test_cooling_off_elapses_and_owner_can_approve_early():
    net, clock, *_ = zt_net(cooling_off_s=3600)
    owner, buyer, spouse = PhoneWallet("o"), PhoneWallet("b"), PhoneWallet("s")
    enroll(net, clock, owner)
    enroll(net, clock, buyer)
    clock.advance(3601)
    assert send(net, clock, buyer, "unlock").reason == "actuated"
    enroll(net, clock, spouse)
    res, _ = deliver(net, owner.approve_owner("veh01", spouse.key_id, clock.now()))
    assert res.reason == "owner_approved"
    assert send(net, clock, spouse, "engine_stop").reason == "actuated"


def test_delegated_driver_limited_actions_and_expiry():
    net, clock, *_ = zt_net()
    owner, friend = PhoneWallet("o"), PhoneWallet("f")
    enroll(net, clock, owner)
    res, _ = deliver(net, owner.delegate("veh01", friend.public_b64, clock.now(),
                                         actions=["lock", "unlock"], expires_at=int(clock.now()) + 60))
    assert res.reason == "delegated"
    assert send(net, clock, friend, "unlock").reason == "actuated"
    assert send(net, clock, friend, "engine_start").reason == "action_not_permitted"
    clock.advance(61)
    assert send(net, clock, friend, "lock").reason == "key_expired"
    # a driver cannot share keys
    other = PhoneWallet()
    res, _ = deliver(net, friend.delegate("veh01", other.public_b64, clock.now()))
    assert res.reason in ("owner_required", "key_expired")


def test_revoke_and_last_owner_protection():
    net, clock, *_ = zt_net()
    owner, friend = PhoneWallet("o"), PhoneWallet("f")
    enroll(net, clock, owner)
    deliver(net, owner.delegate("veh01", friend.public_b64, clock.now()))
    assert deliver(net, owner.revoke("veh01", friend.key_id, clock.now()))[0].reason == "revoked"
    assert send(net, clock, friend, "unlock").reason == "unknown_device"
    assert deliver(net, owner.revoke("veh01", owner.key_id, clock.now()))[0].reason == "cannot_revoke_last_owner"


def test_replay_tamper_stale_and_wrong_vehicle_rejected():
    net, clock, *_ = zt_net()
    owner = PhoneWallet()
    enroll(net, clock, owner)
    msg = owner.intent("veh01", "unlock", clock.now())
    park(net)
    assert deliver(net, msg)[0].reason == "actuated"
    assert deliver(net, msg)[0].reason == "replayed_message"
    forged = owner.intent("veh01", "lock", clock.now())
    forged["body"]["action"] = "engine_start"
    assert deliver(net, forged)[0].reason == "bad_signature"
    old = owner.intent("veh01", "lock", clock.now() - 3600)
    assert deliver(net, old)[0].reason == "stale_message"
    assert deliver(net, owner.intent("veh02", "lock", clock.now()))[0].reason == "wrong_vehicle"


def test_compromised_tcu_cannot_actuate_in_zero_trust():
    net, clock, sink, _ = zt_net()
    park(net)
    net.tcu_send(action_frame("unlock"))  # TCU firmware tries the old direct path
    assert net.ecu.state.value == "locked"
    reasons = {e.reason for e in sink.events}
    assert "no_route" in reasons  # zero-trust routing: TCU cannot address actuators


def test_ownership_log_is_tamper_evident():
    net, clock, *_ = zt_net()
    owner, friend = PhoneWallet(), PhoneWallet()
    enroll(net, clock, owner)
    deliver(net, owner.delegate("veh01", friend.public_b64, clock.now()))
    assert net.vault.verify_log() and len(net.vault.log) >= 3
    assert net.vault.log[-1]["detail"]["role"] == "driver"
    net.vault.log[-1]["detail"]["role"] = "owner"  # rewrite history: driver -> owner
    assert net.vault.verify_log() is False


def test_vault_rejects_malformed_messages():
    v = OwnershipVault("veh01", SimClock(T0))
    for bad in (None, {}, {"type": "intent"}, {"type": "x", "body": {}, "sig": ""},
                {"type": "intent", "body": {"vehicle_id": "veh01", "counter": "1", "issued_at": 1}, "sig": ""}):
        assert v.submit(bad).ok is False


# --- Idea 2: provenance --------------------------------------------------------------

def test_provenance_flags_injection_replay_and_suppression():
    clock, sink = SimClock(T0), ListSink()
    prov = ProvenanceMonitor(sink, clock, timeout_s=1.0)
    net = VehicleNetwork.build("veh01", SecurityMode.SECURED, clock, sink,
                               policy_path="vehicle_net/routing_policy_full.json")
    net.install_extensions(provenance=prov)  # legacy car: no SecOC
    park(net)
    prov.record_intent("c1", "veh01", "unlock", "owner", signed=False)
    net.tcu_send(action_frame("unlock", trace={"command_id": "c1"}),
                 before_send=lambda f: prov.expect_actuation(f, "veh01", "unlock", "c1", "tcu"))
    assert [a.reason for a in prov.alerts] == []
    assert [s["stage"] for s in prov.chain("c1")] == ["cloud", "tcu", "can"]
    sniffer = RogueNode("sniffer")
    sniffer.attach(net.segment("body"))
    sniffer.send(action_frame("unlock"))  # identical bytes to the legit frame: a replay
    assert prov.alerts[-1].reason == "orphan_actuation"
    # registered but never delivered -> suppressed
    prov.expect_actuation(action_frame("trunk_open"), "veh01", "trunk_open", "c1", "tcu")
    net.advance(1.5)
    assert prov.alerts[-1].reason == "suppressed_actuation"


def test_provenance_flags_insider_command_and_unsigned_intent():
    app = create_app(config=TestbedConfig.from_mode("secured"))
    key = app.config["CLOUD_KEYS"][("veh01", "cloud", "v1")]
    app.config["COMMAND_TAP"].send(make_command("veh01", key, int(__import__("time").time()), action="unlock"))
    reasons = [e["reason"] for e in app.config["EVENTS"].snapshot(200)]
    assert "unbacked_actuation" in reasons
    p = ProvenanceMonitor(ListSink(), SimClock(T0), zero_trust=True)
    p.record_intent("c9", "veh01", "unlock", "admin", signed=False)
    assert p.alerts[-1].reason == "unsigned_intent"


# --- Idea 3: tamper sentinel ----------------------------------------------------------

def legacy_net(guard=True):
    clock, sink = SimClock(T0), ListSink()
    net = VehicleNetwork.build("veh01", SecurityMode.SECURED, clock, sink,
                               policy_path="vehicle_net/routing_policy_full.json")
    net.install_extensions(tamper_guard=guard)  # no SecOC: the legacy-fleet case
    net.advance(0.5)
    return net, clock, sink


def rav4_attack(net):
    """Unplug the headlight, wait, wire an injector into its harness, inject."""
    body = net.segment("body")
    body.detach(net.lighting)
    net.advance(1.0)
    injector = RogueNode("headlight_harness_injector")
    injector.attach(body)
    park(net)
    injector.send(action_frame("unlock", ORIGIN_LOCAL))
    return injector


def test_rav4_attack_succeeds_on_legacy_car_without_guard():
    net, *_ = legacy_net(guard=False)
    rav4_attack(net)
    assert net.ecu.state.value == "unlocked"


def test_rav4_attack_blocked_by_tamper_guard_without_crypto():
    net, clock, sink = legacy_net(guard=True)
    injector = rav4_attack(net)
    assert net.ecu.state.value == "locked"
    s = net.sentinel.status()
    assert s["lockdown"] and "lighting_ecu" in s["silent"] and s["blocked_frames"] == 1
    # lockdown is sticky: re-plugging the headlight does not let the thief in
    net.lighting.attach(net.segment("body"))
    net.advance(0.5)
    injector.send(action_frame("unlock", ORIGIN_LOCAL))
    assert net.ecu.state.value == "locked"
    # the gateway's own (cloud) path still works for the owner
    net.tcu_send(action_frame("unlock"))
    assert net.ecu.state.value == "unlocked"
    reasons = [e.reason for e in sink.events]
    assert reasons.index("ecu_silent") < reasons.index("physical_tamper_suspected")


def test_no_false_alarm_in_normal_operation():
    net, clock, sink = legacy_net(guard=True)
    for action in ("unlock", "lock", "horn_lights", "engine_start", "engine_stop"):
        park(net)
        net.tcu_send(action_frame(action))
        net.advance(2.0)
    assert not [e for e in sink.events if e.outcome == "alert"]


def test_heartbeat_restored_disarms_when_no_injection_happened():
    net, clock, sink = legacy_net(guard=True)
    body = net.segment("body")
    body.detach(net.lighting)
    net.advance(1.0)
    assert net.sentinel.status()["armed"] == ["body"]
    net.lighting.attach(body)
    net.advance(0.5)
    assert net.sentinel.status() == dict(armed=[], lockdown=False, reason="", silent=[], blocked_frames=0)


def test_zero_trust_lockdown_blocks_driver_but_not_owner_and_owner_clears_it():
    net, clock, sink, _ = zt_net()
    owner, friend = PhoneWallet("o"), PhoneWallet("f")
    enroll(net, clock, owner)
    deliver(net, owner.delegate("veh01", friend.public_b64, clock.now(), actions=["unlock", "lock"]))
    net.advance(0.3)
    rav4_attack(net)
    assert net.sentinel.lockdown
    assert send(net, clock, friend, "unlock").reason == "tamper_lockdown"
    assert send(net, clock, owner, "unlock").reason == "actuated"
    assert deliver(net, owner.clear_lockdown("veh01", clock.now()))[0].reason == "lockdown_cleared"
    assert not net.sentinel.lockdown


# --- extended vehicle features ----------------------------------------------------------

def _client(**cfg):
    clock = FakeClock()
    app = create_app(config=TestbedConfig.from_mode("secured", **cfg), clock=clock)
    c = app.test_client()
    tok = c.post("/login", json={"username": "owner", "password": LAB_USERS["owner"]}).get_json()["token"]
    return app, c, {"Authorization": f"Bearer {tok}"}, clock


def test_all_actions_and_state_endpoint():
    app, c, h, clock = _client()
    for a in ("trunk_open", "horn_lights", "climate_on", "engine_start"):
        r = c.post("/vehicle/veh01/command", json={"action": a}, headers=h)
        assert r.status_code == 200, (a, r.get_json())
    st = c.get("/vehicle/veh01/state", headers=h).get_json()
    assert (st["trunk"], st["climate"], st["engine"], st["horn_lights_count"]) == ("open", "on", "running", 1)
    assert st["location"]["simulated"] is True
    assert c.post("/vehicle/veh01/command", json={"action": "fly"}, headers=h).status_code == 400
    assert c.get("/vehicle/veh02/state", headers=h).status_code == 403


def test_remote_start_interlocks_and_timeout():
    app, c, h, clock = _client()
    c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h)
    r = c.post("/vehicle/veh01/command", json={"action": "engine_start"}, headers=h)
    assert r.status_code == 200 and r.get_json()["state"]["engine"] == "off"  # doors unlocked
    c.post("/vehicle/veh01/command", json={"action": "lock"}, headers=h)
    c.post("/vehicle/veh01/command", json={"action": "engine_start"}, headers=h)
    assert c.get("/vehicle/veh01/state", headers=h).get_json()["engine"] == "running"
    clock.t += 601
    assert c.get("/vehicle/veh01/state", headers=h).get_json()["engine"] == "off"


def test_zero_trust_api_requires_owner_intent_and_reassigned_cloud_owner_fails():
    app, c, h, clock = _client(zero_trust=True)
    owner = PhoneWallet("owner")
    c.post("/vehicle/veh01/secure-message", json={"message": owner.pair_request("veh01", clock())}, headers=h)
    assert c.post("/lab/vehicle/veh01/cabin/approve", json={"key_id": owner.key_id}, headers=h).status_code == 200
    assert c.post("/vehicle/veh01/command", json={"action": "unlock"}, headers=h).status_code == 400
    ok = c.post("/vehicle/veh01/command",
                json={"action": "unlock", "intent": owner.intent("veh01", "unlock", clock())}, headers=h)
    assert ok.status_code == 200 and ok.get_json()["reason"] == "actuated"
    # Insider/admin-portal attack: cloud ownership silently reassigned to chris.
    app.config["OWNER_CHECK"] = lambda user, vid: True
    tok = c.post("/login", json={"username": "chris", "password": LAB_USERS["chris"]}).get_json()["token"]
    hc = {"Authorization": f"Bearer {tok}"}
    attacker = PhoneWallet("chris")
    r = c.post("/vehicle/veh01/command",
               json={"action": "lock", "intent": attacker.intent("veh01", "lock", clock())}, headers=hc)
    assert r.status_code == 409 and r.get_json()["reason"] == "unknown_device"
    keys = c.get("/vehicle/veh01/keys", headers=h).get_json()
    assert keys["zero_trust"] and keys["log_ok"] and len(keys["devices"]) == 1


def test_trunk_close_works_even_while_moving():
    app, c, h, clock = _client()
    assert c.post("/vehicle/veh01/command", json={"action": "trunk_open"}, headers=h).get_json()["state"]["trunk"] == "open"
    c.post("/vehicle/veh01/speed", json={"speed_kph": 40}, headers=h)
    r = c.post("/vehicle/veh01/command", json={"action": "trunk_close"}, headers=h)
    assert r.status_code == 200 and r.get_json()["state"]["trunk"] == "closed"
    clock.t += 61  # stay under the 10/min command limit
    assert c.post("/vehicle/veh01/command", json={"action": "trunk_open"}, headers=h).get_json()["state"]["trunk"] == "closed"


def test_trunk_close_in_zero_trust_and_delegation():
    net, clock, *_ = zt_net()
    owner, friend = PhoneWallet("o"), PhoneWallet("f")
    enroll(net, clock, owner)
    assert send(net, clock, owner, "trunk_open").reason == "actuated" and net.body_ecu.trunk_open
    deliver(net, owner.delegate("veh01", friend.public_b64, clock.now(), actions=["trunk_close"]))
    assert send(net, clock, friend, "trunk_close").reason == "actuated" and not net.body_ecu.trunk_open
    assert send(net, clock, friend, "trunk_open").reason == "action_not_permitted"


def test_remote_engine_stop_refused_while_driving():
    app, c, h, clock = _client()
    c.post("/vehicle/veh01/command", json={"action": "engine_start"}, headers=h)
    assert app.config["VEHICLES"]["veh01"].powertrain.running
    c.post("/vehicle/veh01/speed", json={"speed_kph": 46}, headers=h)
    r = c.post("/vehicle/veh01/command", json={"action": "engine_stop"}, headers=h).get_json()
    assert (r["ecu_outcome"], r["ecu_reason"], r["state"]["engine"]) == ("rejected", "speed_nonzero", "running")
    clock.t += 700  # past the remote-run limit, but still driving: no auto shut-off
    assert c.get("/vehicle/veh01/state", headers=h).get_json()["engine"] == "running"
    c.post("/vehicle/veh01/speed", json={"speed_kph": 0}, headers=h)
    r = c.post("/vehicle/veh01/command", json={"action": "engine_stop"}, headers=h).get_json()
    assert (r["ecu_outcome"], r["state"]["engine"]) == ("accepted", "off")
