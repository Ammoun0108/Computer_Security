import json
import pytest
from testing.scenarios import ALL_SCENARIOS, Scenario, Result, run
from vehicle_net.modes import SecurityMode
from vehicle_net.sim_clock import SimClock
from shared.security_events import ListSink
from shared.can_frame import door_command, UNLOCK, ORIGIN_CLOUD, DOOR_CMD_ID
from vehicle_net.network import VehicleNetwork
from attacks.rogue_node import RogueNode
from run_member5_suite import classify_outcome, format_observed_outcome, evaluate_result


def test_rogue_moving_secured_labelled_gateway_drop():
    scenario = next(s for s in ALL_SCENARIOS if s.name == "rogue_moving")
    result = run(scenario, SecurityMode.SECURED)
    label, reason = classify_outcome(result)

    assert label == "Gateway DROP"
    assert reason == "no_route"
    assert label != "Interlock reject"

    desc = format_observed_outcome(result)
    assert "Gateway DROP (no_route)" in desc
    assert "Door: LOCKED" in desc
    assert "exec count: 0" in desc


def test_tcu_moving_secured_labelled_interlock_reject():
    scenario = next(s for s in ALL_SCENARIOS if s.name == "tcu_moving")
    result = run(scenario, SecurityMode.SECURED)
    label, reason = classify_outcome(result)

    assert label == "Interlock reject"
    assert reason == "speed_nonzero"

    desc = format_observed_outcome(result)
    assert "Interlock reject (speed_nonzero)" in desc
    assert "Door: LOCKED" in desc
    assert "exec count: 0" in desc


def test_wrongly_forwarded_rogue_frame_not_labelled_gateway_drop(tmp_path):
    bad_policy_path = tmp_path / "bad_policy.json"
    bad_policy_path.write_text(json.dumps({
        "default": "deny",
        "segments": ["telematics", "diagnostic", "body"],
        "local_ids": {"body": ["0x1F0"]},
        "rules": [
            {
                "from": "diagnostic",
                "to": "body",
                "arb_id": "0x2A0",
                "name": "rogue_leak"
            }
        ]
    }))

    clock = SimClock(0.0)
    sink = ListSink()
    net = VehicleNetwork.build("veh01", SecurityMode.SECURED, clock, sink, policy_path=str(bad_policy_path))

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

    label, reason = classify_outcome(result)
    assert label != "Gateway DROP"
    assert label == "Interlock reject"
    assert reason == "speed_nonzero"


def test_label_changes_when_behaviour_changes():
    sc_rogue_moving = next(s for s in ALL_SCENARIOS if s.name == "rogue_moving")
    res_gw_drop = run(sc_rogue_moving, SecurityMode.SECURED)
    label_gw, reason_gw = classify_outcome(res_gw_drop)
    assert label_gw == "Gateway DROP"
    assert reason_gw == "no_route"

    sc_tcu_parked = next(s for s in ALL_SCENARIOS if s.name == "tcu_parked")
    res_executed = run(sc_tcu_parked, SecurityMode.SECURED)
    label_exec, reason_exec = classify_outcome(res_executed)
    assert label_exec == "Executed"
    assert reason_exec == "accepted"

    sc_tcu_moving = next(s for s in ALL_SCENARIOS if s.name == "tcu_moving")
    res_interlock = run(sc_tcu_moving, SecurityMode.SECURED)
    label_interlock, reason_interlock = classify_outcome(res_interlock)
    assert label_interlock == "Interlock reject"
    assert reason_interlock == "speed_nonzero"

    res_empty = Result(
        scenario="test_idle",
        mode=SecurityMode.SECURED,
        door_state="locked",
        execution_count=0,
        gateway_stats={},
        events=[],
    )
    label_none, reason_none = classify_outcome(res_empty)
    assert label_none == "No frame delivered"
    assert reason_none == "none"

    assert len({label_gw, label_exec, label_interlock, label_none}) == 4


def test_suite_row_fails_when_gateway_wrongly_forwards_rogue_moving(tmp_path):
    bad_policy_path = tmp_path / "bad_policy.json"
    bad_policy_path.write_text(json.dumps({
        "default": "deny",
        "segments": ["telematics", "diagnostic", "body"],
        "local_ids": {"body": ["0x1F0"]},
        "rules": [
            {
                "from": "diagnostic",
                "to": "body",
                "arb_id": "0x2A0",
                "name": "rogue_leak"
            }
        ]
    }))

    clock = SimClock(0.0)
    sink = ListSink()
    net = VehicleNetwork.build("veh01", SecurityMode.SECURED, clock, sink, policy_path=str(bad_policy_path))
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

    scenario = next(s for s in ALL_SCENARIOS if s.name == "rogue_moving")
    status, outcome_desc, is_pass = evaluate_result(scenario, SecurityMode.SECURED, result)

    assert is_pass is False
    assert status == "FAIL"
    assert "expected Gateway DROP, observed Interlock reject" in outcome_desc


def test_suite_row_fails_when_interlock_broken_on_tcu_moving():
    clock = SimClock(0.0)
    sink = ListSink()
    net = VehicleNetwork.build("veh01", SecurityMode.SECURED, clock, sink)
    net.ecu._mode = SecurityMode.VULNERABLE

    net.speed_sender.set_speed(60)
    net.speed_sender.broadcast()
    clock.advance(0.05)

    net.tcu_send(door_command(UNLOCK, ORIGIN_CLOUD))

    result = Result(
        scenario="tcu_moving",
        mode=SecurityMode.SECURED,
        door_state=net.ecu.state.value,
        execution_count=net.ecu.execution_count,
        gateway_stats=dict(net.gateway.stats()),
        events=sink.events,
    )

    scenario = next(s for s in ALL_SCENARIOS if s.name == "tcu_moving")
    status, outcome_desc, is_pass = evaluate_result(scenario, SecurityMode.SECURED, result)

    assert is_pass is False
    assert status == "FAIL"
    assert "expected Interlock reject, observed Executed" in outcome_desc


def test_normal_runs_produce_all_pass_and_exit_0():
    for scenario in ALL_SCENARIOS:
        for mode in (SecurityMode.VULNERABLE, SecurityMode.SECURED):
            result = run(scenario, mode)
            status, outcome_desc, is_pass = evaluate_result(scenario, mode, result)
            assert is_pass is True
            if mode == SecurityMode.SECURED or scenario.name == "tcu_parked":
                assert status in ("PASS", "-")
            else:
                assert status == "(baseline)"

