"""Entry point for hosting the testbed online (Render, Railway, any WSGI host).

    gunicorn wsgi:app --workers 1 --threads 8 --bind 0.0.0.0:$PORT

Use ONE worker: sessions, keys and the simulated cars live in memory, so a
second worker process would be a second, separate world.

Settings come from environment variables (all optional):
    TESTBED_MODE        secured (default) or vulnerable
    ZERO_TRUST          1 (default) / 0   phone-signed commands verified by the car
    LEGACY_CAN          1 / 0 (default)   no SecOC on the CAN bus
    TAMPER_GUARD        1 (default) / 0
    PROVENANCE          1 (default) / 0
    OWNER_PASSWORD      replaces owner-pass (recommended for a public link)
    CHRIS_PASSWORD      replaces chris-pass
"""
from __future__ import annotations

import os

import repo_paths  # noqa: F401  (makes tcu_gateway importable)
from werkzeug.middleware.proxy_fix import ProxyFix

from cloud_api.app import create_app
from config import TestbedConfig
from testing.lab_fixtures import LAB_USERS


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    return default if raw is None else raw.strip().lower() in ("1", "true", "yes", "on")


for _user, _var in (("owner", "OWNER_PASSWORD"), ("chris", "CHRIS_PASSWORD")):
    # Hosting dashboards often save a trailing space or newline with the value.
    _pw = os.environ.get(_var, "").strip()
    if _pw:
        LAB_USERS[_user] = _pw
    print(f"[testbed] {_user} password: {'from ' + _var if _pw else 'default (' + _user + '-pass)'}", flush=True)

config = TestbedConfig.from_mode(
    os.environ.get("TESTBED_MODE", "secured"),
    zero_trust=_flag("ZERO_TRUST", True),
    can_auth=not _flag("LEGACY_CAN", False),
    tamper_guard=_flag("TAMPER_GUARD", True),
    provenance=_flag("PROVENANCE", True),
)

app = create_app(config=config)
# The host's load balancer sits in front of the app. Without this every visitor
# would appear to come from the same address, and the login guard's per-address
# throttle would lock everyone out together.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
