"""Command-key rotation and the HTTPS options of run_server.py."""
from __future__ import annotations

import ssl
import subprocess
from pathlib import Path

import pytest

from cloud_api.app import create_app
from cloud_api.key_rotation import CommandKeyManager, KeyRing
from config import TestbedConfig
from run_server import build_ssl_context
from tcu_gateway import make_command
from testing.lab_fixtures import LAB_USERS


class FakeClock:
    def __init__(self, t: float = 1_700_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def _admin(c):
    tok = c.post("/login", json={"username": "alaina", "password": LAB_USERS["alaina"]}).get_json()["token"]
    return {"Authorization": f"Bearer {tok}"}


def test_keyring_hides_retired_keys():
    clock = FakeClock()
    ring = KeyRing({("veh01", "cloud", "v1"): b"A" * 32}, clock=clock)
    mgr = CommandKeyManager(ring, grace_s=30, clock=clock)
    info = mgr.rotate("veh01", "cloud")
    assert info["active_key_id"] == "v2" and info["retiring_key_id"] == "v1"
    assert mgr.active_key("veh01", "cloud")[0] == "v2"
    assert ring.get(("veh01", "cloud", "v1")) == b"A" * 32  # still in grace
    clock.t += 31
    assert ring.get(("veh01", "cloud", "v1")) is None
    assert ("veh01", "cloud", "v1") not in ring
    assert mgr.rotate("veh01", "cloud")["active_key_id"] == "v3"


def test_stolen_key_stops_working_after_rotation():
    clock = FakeClock()
    cfg = TestbedConfig.from_mode("secured", key_grace_s=30)
    app = create_app(config=cfg, clock=clock)
    c = app.test_client()
    h = _admin(c)
    stolen = app.config["CLOUD_KEYS"][("veh01", "cloud", "v1")]
    tap, ecu = app.config["COMMAND_TAP"], app.config["ECU"]

    # Before rotation, a stolen key forges a valid command.
    assert tap.send(make_command("veh01", stolen, int(clock()), action="unlock")).accepted

    r = c.post("/admin/rotate-keys", json={"vehicle_id": "veh01"}, headers=h)
    assert r.status_code == 200 and r.get_json()["active_key_id"] == "v2"
    assert "key" not in r.get_json() or isinstance(r.get_json().get("key"), type(None))

    # The app now signs with v2 and keeps working.
    ok = c.post("/vehicle/veh01/command", json={"action": "lock"}, headers=h)
    assert ok.status_code == 200 and ok.get_json()["door"] == "locked"

    clock.t += 31  # grace period over
    forged = tap.send(make_command("veh01", stolen, int(clock()), action="unlock"))
    assert not forged.accepted and forged.reason == "unknown_key"
    assert app.config["VEHICLES"]["veh01"].ecu.state.value == "locked"
    assert ecu is app.config["ECU"]


def test_rotate_requires_admin_and_known_vehicle():
    app = create_app(secure=True)
    c = app.test_client()
    tok = c.post("/login", json={"username": "chris", "password": LAB_USERS["chris"]}).get_json()["token"]
    assert c.post("/admin/rotate-keys", json={"vehicle_id": "veh02"},
                  headers={"Authorization": f"Bearer {tok}"}).status_code == 403
    assert c.post("/admin/rotate-keys", json={"vehicle_id": "nope"}, headers=_admin(c)).status_code == 404
    assert c.post("/admin/rotate-keys", json={"vehicle_id": "veh01"}).status_code == 401


def test_sms_key_rotation_updates_published_keys():
    app = create_app(secure=True)
    c = app.test_client()
    r = c.post("/admin/rotate-keys", json={"vehicle_id": "veh01", "source": "sms"}, headers=_admin(c))
    assert r.status_code == 200
    assert ("veh01", "sms", "v2") in app.config["SMS_KEYS"]


# --- TLS options ------------------------------------------------------------

def test_ssl_context_choices(tmp_path: Path):
    assert build_ssl_context(None, None, False) is None
    assert build_ssl_context(None, None, True) == "adhoc"
    with pytest.raises(SystemExit):
        build_ssl_context(tmp_path / "c.pem", None, False)
    with pytest.raises(SystemExit):
        build_ssl_context(tmp_path / "c.pem", tmp_path / "k.pem", True)


def test_ssl_context_loads_real_certificate(tmp_path: Path):
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(key), "-out", str(cert), "-days", "1",
                        "-subj", "/CN=localhost"], check=True, capture_output=True)
    except (FileNotFoundError, subprocess.CalledProcessError):
        pytest.skip("openssl not available")
    ctx = build_ssl_context(cert, key, False)
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
