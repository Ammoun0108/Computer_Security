import json
import pytest
from vehicle_net.gateway import RoutingPolicy

def test_load_valid():
    policy = RoutingPolicy.load("vehicle_net/routing_policy.json")
    d1 = policy.decide(0x2A0, "telematics")
    assert d1.allowed is True
    assert d1.target_segment == "body"

    d2 = policy.decide(0x2A1, "body")
    assert d2.allowed is True
    assert d2.target_segment == "telematics"

def test_load_undeclared_segment_fails():
    with pytest.raises(ValueError):
        RoutingPolicy.load("vehicle_net/test_data/bad_segment_policy.json")

def test_load_bad_hex_fails():
    with pytest.raises(ValueError):
        RoutingPolicy.load("vehicle_net/test_data/bad_hex_policy.json")

def test_decide_telematics_door_cmd_allowed():
    policy = RoutingPolicy.load("vehicle_net/routing_policy.json")
    d = policy.decide(0x2A0, "telematics")
    assert d.allowed is True
    assert d.target_segment == "body"
    assert d.reason == "allowed"

def test_decide_body_door_status_allowed():
    policy = RoutingPolicy.load("vehicle_net/routing_policy.json")
    d = policy.decide(0x2A1, "body")
    assert d.allowed is True
    assert d.target_segment == "telematics"
    assert d.reason == "allowed"

def test_decide_diagnostic_door_cmd_denied():
    policy = RoutingPolicy.load("vehicle_net/routing_policy.json")
    d = policy.decide(0x2A0, "diagnostic")
    assert d.allowed is False
    assert d.target_segment is None
    assert d.reason == "no_route"

def test_decide_body_door_cmd_denied():
    policy = RoutingPolicy.load("vehicle_net/routing_policy.json")
    d = policy.decide(0x2A0, "body")
    assert d.allowed is False
    assert d.target_segment is None
    assert d.reason == "no_route"

def test_decide_diagnostic_door_status_denied():
    policy = RoutingPolicy.load("vehicle_net/routing_policy.json")
    d = policy.decide(0x2A1, "diagnostic")
    assert d.allowed is False
    assert d.target_segment is None
    assert d.reason == "no_route"

def test_decide_unknown_id_denied():
    policy = RoutingPolicy.load("vehicle_net/routing_policy.json")
    d = policy.decide(0x999, "telematics")
    assert d.allowed is False
    assert d.target_segment is None
    assert d.reason == "no_route"


def test_load_local_ids_valid(tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({
        "default": "deny",
        "segments": ["body", "telematics"],
        "local_ids": {
            "body": ["0x1F0"]
        },
        "rules": []
    }))
    p = RoutingPolicy.load(str(policy_path))
    dec = p.decide(0x1F0, "body")
    assert dec.allowed is False
    assert dec.target_segment is None
    assert dec.reason == "local_traffic"


def test_load_local_ids_undeclared_segment_fails(tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({
        "default": "deny",
        "segments": ["body"],
        "local_ids": {
            "unknown_seg": ["0x1F0"]
        },
        "rules": []
    }))
    with pytest.raises(ValueError, match="undeclared segment"):
        RoutingPolicy.load(str(policy_path))


def test_load_local_ids_bad_hex_fails(tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({
        "default": "deny",
        "segments": ["body"],
        "local_ids": {
            "body": ["not_hex_id"]
        },
        "rules": []
    }))
    with pytest.raises(ValueError, match="Invalid arb_id in local_ids"):
        RoutingPolicy.load(str(policy_path))


def test_load_local_ids_not_dict_fails(tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({
        "default": "deny",
        "segments": ["body"],
        "local_ids": ["0x1F0"],
        "rules": []
    }))
    with pytest.raises(ValueError, match="must be a dict"):
        RoutingPolicy.load(str(policy_path))
