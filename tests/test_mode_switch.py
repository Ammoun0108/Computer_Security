import tempfile
from pathlib import Path

from config import TestbedConfig
from cloud_api.app import create_app
from vehicle_net.modes import SecurityMode


def test_vulnerable_config_disables_all_defences():
    with tempfile.TemporaryDirectory() as tmp:
        cfg = TestbedConfig.from_mode("vulnerable", db_path=Path(tmp) / "vuln.sqlite", token_ttl_s=10)
        app = create_app(config=cfg)

        assert cfg.secure is False
        assert app.config["SESSIONS"].secure is False
        assert app.config["RATE_LIMITER"].secure is False
        assert app.config["GATEWAY"].secure is False
        assert app.config["SMS_ADAPTER"].gateway.secure is False
        assert app.config["TELEMETRY"].secure is False

        for vid in ("veh01", "veh02"):
            net = app.config["VEHICLES"][vid]
            assert net.mode == SecurityMode.VULNERABLE
            assert net.gateway is None
            assert net.ecu._mode == SecurityMode.VULNERABLE


def test_secured_config_enables_all_defences():
    with tempfile.TemporaryDirectory() as tmp:
        cfg = TestbedConfig.from_mode("secured", db_path=Path(tmp) / "sec.sqlite")
        app = create_app(config=cfg)

        assert cfg.secure is True
        assert cfg.rate_limit_max == 10
        assert cfg.rate_limit_window_s == 60.0
        assert cfg.tcu_max_age_s == 30
        assert cfg.telemetry_max_age_s == 120
        assert cfg.speed_staleness_s == 1.0

        assert app.config["SESSIONS"].secure is True
        assert app.config["RATE_LIMITER"].secure is True
        assert app.config["GATEWAY"].secure is True
        assert app.config["SMS_ADAPTER"].gateway.secure is True
        assert app.config["TELEMETRY"].secure is True

        for vid in ("veh01", "veh02"):
            net = app.config["VEHICLES"][vid]
            assert net.mode == SecurityMode.SECURED
            assert net.gateway is not None
            assert net.ecu._mode == SecurityMode.SECURED

        # Runtime keys are independent 32-byte secrets per vehicle and purpose
        c1 = app.config["CLOUD_KEYS"][("veh01", "cloud", "v1")]
        c2 = app.config["CLOUD_KEYS"][("veh02", "cloud", "v1")]
        s1 = app.config["SMS_KEYS"][("veh01", "sms", "v1")]
        assert all(isinstance(k, bytes) and len(k) == 32 for k in (c1, c2, s1))
        assert len({c1, c2, s1}) == 3
