import tempfile
from pathlib import Path

from monitoring.dashboard import EventJournal
from monitoring.telemetry_adapter import TelemetryTestAdapter
from monitoring.telemetry_validator import TelemetryPublisher, TelemetryValidator
from monitoring.vehicle_bridge import VehicleTelemetryBridge
from tcu_gateway import Gateway, Store, make_command
from tcu_gateway.sms import SMSAdapter, SMSEmulator, make_sms_text
from testing.clock_utils import epoch_sim_clock


def _build_wired_stack(tmp: str, secure: bool = True):
    sim_clock, int_clock = epoch_sim_clock()
    journal = EventJournal()
    tkeys = {"veh01": b"T" * 32}
    ckeys = {("veh01", "cloud", "v1"): b"C" * 32, ("veh01", "sms", "v1"): b"S" * 32}
    validator = TelemetryValidator(tkeys, secure=secure, clock=sim_clock.now, sink=journal)
    adapter = TelemetryTestAdapter(validator)
    publishers = {"veh01": TelemetryPublisher("veh01", tkeys["veh01"], clock=sim_clock.now)}
    bridge = VehicleTelemetryBridge(
        ["veh01"],
        secure=secure,
        clock=sim_clock.now,
        sink=journal,
        publishers=publishers,
        adapter=adapter,
    )
    gw = Gateway(
        Store(Path(tmp) / "state.sqlite"),
        ckeys,
        bridge,
        clock=int_clock,
        secure=secure,
        event_sink=journal.append,
    )
    return sim_clock, int_clock, journal, validator, bridge, gw, ckeys


def test_real_tcu_via_bridge_executes_once_on_replay():
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, int_clock, _, _, bridge, gw, ckeys = _build_wired_stack(tmp, secure=True)
        cmd = make_command("veh01", ckeys[("veh01", "cloud", "v1")], int_clock(), command_id="rep-1")
        r1 = gw.handle(cmd, ingress="cloud", test_id="3.1")
        r2 = gw.handle(cmd, ingress="cloud", test_id="3.2")
        assert r1.accepted is True
        assert r2.accepted is False
        assert r2.reason == "duplicate_command"
        net = bridge.networks["veh01"]
        assert net.ecu.state.value == "unlocked"
        assert net.ecu.execution_count == 1


def test_real_tcu_moving_rejected_by_ecu_interlock():
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, int_clock, journal, _, bridge, gw, ckeys = _build_wired_stack(tmp, secure=True)
        bridge.set_speed("veh01", 60)
        cmd = make_command("veh01", ckeys[("veh01", "cloud", "v1")], int_clock(), command_id="mov-1")
        r = gw.handle(cmd, ingress="cloud", test_id="5.4")
        assert r.accepted is True  # TCU forwarded; M5 ECU stops it
        net = bridge.networks["veh01"]
        assert net.ecu.state.value == "locked"
        assert net.ecu.execution_count == 0
        ecu_events = [e for e in journal.snapshot() if e["component"] == "door_ecu" and e["test_id"] == "5.4"]
        assert len(ecu_events) == 1
        assert ecu_events[0]["outcome"] == "rejected"
        assert ecu_events[0]["reason"] == "speed_nonzero"


def test_bridge_rebroadcasts_current_speed_and_preserves_test_id():
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, int_clock, journal, validator, bridge, gw, ckeys = _build_wired_stack(tmp, secure=True)
        # Advance > 1.0s since initial speed frame; bridge rebroadcasts current speed (0) before tcu_send
        sim_clock.advance(5.0)
        sms = SMSEmulator(SMSAdapter(gw, trusted_numbers={"+15550001111"}, event_sink=journal.append))
        sms_text = make_sms_text("veh01", ckeys[("veh01", "sms", "v1")], int_clock(), command_id="sms-ok")
        r = sms.send("+15550001111", sms_text, test_id="T-SMS-1")
        assert r.accepted is True
        net = bridge.networks["veh01"]
        assert net.ecu.state.value == "unlocked"
        assert net.ecu.execution_count == 1
        assert validator.last_verified("veh01")["door"] == "unlocked"

        # Confirm origin byte on body CAN history is ORIGIN_SMS (0x02)
        door_cmds = [f for f in net.segment("body").history() if f.arb_id == 0x2A0]
        assert len(door_cmds) == 1
        assert door_cmds[0].data[2] == 0x02

        # Confirm test_id propagated to tcu, sms, gateway, door_ecu, and telemetry_validator
        comps = {e["component"] for e in journal.snapshot() if e["test_id"] == "T-SMS-1"}
        assert {"sms", "tcu", "gateway", "door_ecu", "telemetry_validator"}.issubset(comps)


def test_bridge_skip_speed_broadcast_triggers_staleness():
    with tempfile.TemporaryDirectory() as tmp:
        sim_clock, int_clock, journal, _, bridge, gw, ckeys = _build_wired_stack(tmp, secure=True)
        bridge.set_speed("veh01", 0)
        sim_clock.advance(2.5)  # > 1.0s staleness window
        bridge.skip_next_speed_broadcast("veh01")
        cmd = make_command("veh01", ckeys[("veh01", "cloud", "v1")], int_clock(), command_id="stale-1")
        gw.handle(cmd, ingress="cloud", test_id="STALE-1")
        net = bridge.networks["veh01"]
        assert net.ecu.state.value == "locked"
        assert net.ecu.execution_count == 0
        ecu_events = [e for e in journal.snapshot() if e["component"] == "door_ecu" and e["test_id"] == "STALE-1"]
        assert ecu_events[0]["reason"] == "speed_stale"
