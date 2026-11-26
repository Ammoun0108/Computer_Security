"""Shared utilities for Member 1..6 suite runners (evidence-derived layer attribution)."""
from __future__ import annotations

import csv
from pathlib import Path
from typing import Iterable

from shared.can_frame import DOOR_CMD_ID

CSV_COLUMNS = ("test_id", "attack", "owner", "mode", "input", "observed_outcome", "pass_fail")


def _get(ev, key: str, default=""):
    return ev.get(key, default) if isinstance(ev, dict) else getattr(ev, key, default)


def derive_stopping_layer(
    events: Iterable,
    gateway_stats: dict | None = None,
    http_status: int | None = None,
) -> tuple[str, str]:
    """Derive stopping layer and concrete evidence reason from observed events/stats only."""
    ev_list = list(events)

    # 1. CAN Gateway drop
    if gateway_stats and gateway_stats.get(("diagnostic", DOOR_CMD_ID, "dropped"), 0) > 0:
        for e in ev_list:
            if _get(e, "component") == "gateway" and _get(e, "outcome") == "rejected" and _get(e, "reason") == "no_route":
                return "Gateway DROP", "no_route"

    # 2. ECU speed interlock reject
    for e in ev_list:
        if (
            _get(e, "component") == "door_ecu"
            and _get(e, "outcome") == "rejected"
            and _get(e, "reason") in ("speed_nonzero", "speed_stale", "speed_unknown")
        ):
            return "Interlock reject", _get(e, "reason")

    # 3. Telemetry validator reject
    for e in ev_list:
        if _get(e, "component") == "telemetry_validator" and _get(e, "outcome") == "rejected":
            return "Telemetry Validator", _get(e, "reason")

    # 4. Cloud API rejections (TokenAuth / Ownership / Rate Limiter)
    for e in ev_list:
        if _get(e, "component") == "cloud_api" and _get(e, "outcome") == "rejected":
            reason = _get(e, "reason")
            if reason in ("token_expired", "token_revoked", "invalid_token", "bad_credentials"):
                return "TokenAuth", reason
            if reason == "not_owner":
                return "Ownership", reason
            if reason == "rate_limited":
                return "Rate Limiter", reason

    # 5. SMS wire/format parser rejection vs TCU cryptographic/replay validation
    for e in ev_list:
        if _get(e, "component") == "sms" and _get(e, "outcome") == "rejected":
            reason = _get(e, "reason")
            if reason in ("invalid_json", "sender_not_trusted", "invalid_sms_format"):
                return "SMS Parser", reason

    for e in ev_list:
        if _get(e, "component") == "tcu" and _get(e, "outcome") == "rejected":
            reason = _get(e, "reason")
            if reason == "duplicate_command":
                return "TCU Replay Store", reason
            return "TCU Validator", reason

    # 6. Allowed execution on real ECU or verified telemetry
    for e in ev_list:
        if _get(e, "component") == "door_ecu" and _get(e, "outcome") == "accepted":
            return "N/A (Allowed)", _get(e, "reason")

    if http_status is not None and http_status >= 400:
        return f"HTTP {http_status}", f"http_{http_status}"

    for e in ev_list:
        if _get(e, "component") == "telemetry_validator" and _get(e, "outcome") == "accepted":
            return "N/A (Allowed)", _get(e, "reason")

    if http_status is not None and 200 <= http_status < 300:
        return "N/A (Allowed)", f"http_{http_status}"

    return "No frame delivered", "none"


def evaluate_layer_row(
    *,
    test_id: str,
    attack: str,
    owner: str,
    mode: str,
    input_desc: str,
    expected_layer: str,
    observed_layer: str,
    evidence_detail: str,
    state_ok: bool,
    is_legitimate: bool = False,
) -> tuple[dict[str, str], bool]:
    """Build one CSV row dict and return (row, is_pass)."""
    layer_ok = observed_layer == expected_layer
    passed = bool(state_ok and layer_ok)
    if not passed:
        status = "FAIL"
        outcome_text = f"{observed_layer} ({evidence_detail}; expected {expected_layer})"
    else:
        if mode == "Vulnerable":
            status = "-" if is_legitimate else "(baseline)"
        else:
            status = "PASS"
        outcome_text = f"{observed_layer} ({evidence_detail})"
    row = {
        "test_id": test_id,
        "attack": attack,
        "owner": owner,
        "mode": mode,
        "input": input_desc,
        "observed_outcome": outcome_text,
        "pass_fail": status,
    }
    return row, passed


def write_member_csv(csv_path: str | Path, rows: list[dict[str, str]]) -> Path:
    path = Path(csv_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(CSV_COLUMNS))
        writer.writeheader()
        writer.writerows(rows)
    return path
