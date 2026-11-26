"""Unified single configuration object for the connected-vehicle security testbed."""
from __future__ import annotations

import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path

from testing.lab_fixtures import LAB_OWNERS
from vehicle_net.modes import SecurityMode


@dataclass
class TestbedConfig:
    """Single source of truth for vulnerable vs secured mode settings and runtime keys."""

    __test__ = False

    mode: SecurityMode = SecurityMode.SECURED
    host: str = "127.0.0.1"
    port: int = 5001
    token_ttl_s: int = 900
    rate_limit_max: int = 10
    rate_limit_window_s: float = 60.0
    read_rate_limit_max: int = 120  # separate budget for the app's /state polling
    tcu_max_age_s: int = 30
    tcu_future_skew_s: int = 5
    telemetry_max_age_s: int = 120
    telemetry_future_skew_s: int = 5
    speed_staleness_s: float = 1.0
    # Login hardening (secured mode only)
    login_max_failures: int = 5
    login_window_s: float = 300.0
    login_lockout_s: float = 300.0
    login_ip_max_failures: int = 20
    # In-vehicle CAN message authentication (secured mode only)
    can_auth: bool = True
    # Command-key rotation: how long a retired key is still accepted
    key_grace_s: float = 60.0
    # Research extensions (secured mode only)
    zero_trust: bool = False        # Idea 1: vehicle-anchored ownership, phone-signed commands
    tamper_guard: bool = True       # Idea 3: heartbeat-silence detection + active bus guard
    provenance: bool = True         # Idea 2: cross-layer command provenance monitor
    cooling_off_s: float = 72 * 3600.0
    lab_controls: bool = True       # /lab/* endpoints that simulate physical access
    db_path: Path | None = None
    vehicles: tuple[str, ...] = tuple(LAB_OWNERS.keys())

    @property
    def secure(self) -> bool:
        return self.mode == SecurityMode.SECURED

    @classmethod
    def from_mode(cls, mode: str | SecurityMode, **overrides) -> TestbedConfig:
        resolved = mode if isinstance(mode, SecurityMode) else SecurityMode(mode.lower())
        return cls(mode=resolved, **overrides)

    def build_keys(
        self,
    ) -> tuple[dict[tuple[str, str, str], bytes], dict[tuple[str, str, str], bytes], dict[str, bytes]]:
        """Generate independent fresh 32-byte secrets per (vehicle_id, purpose)."""
        cloud_keys = {(vid, "cloud", "v1"): secrets.token_bytes(32) for vid in self.vehicles}
        sms_keys = {(vid, "sms", "v1"): secrets.token_bytes(32) for vid in self.vehicles}
        telemetry_keys = {vid: secrets.token_bytes(32) for vid in self.vehicles}
        return cloud_keys, sms_keys, telemetry_keys

    def build_can_keys(self) -> dict[str, bytes]:
        """Per-vehicle key shared by the TCU and door ECU for CAN message authentication."""
        return {vid: secrets.token_bytes(32) for vid in self.vehicles}

    def resolve_db_path(self) -> tuple[Path, tempfile.TemporaryDirectory | None]:
        """Return configured db_path or provision a fresh temporary SQLite path."""
        if self.db_path is not None:
            return Path(self.db_path), None
        tmp_dir = tempfile.TemporaryDirectory(prefix="cv_testbed_")
        return Path(tmp_dir.name) / "state.sqlite", tmp_dir
