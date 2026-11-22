"""Member 6's outbound signer and cloud-side last-verified-state validator.

The CAN frame itself is not HMAC-authenticated. This is an application-level
telemetry envelope signed at the trusted vehicle-to-cloud boundary.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
import time
from dataclasses import dataclass
from typing import Callable, Mapping

from shared.security_events import EventSink, SecurityEvent

SIGNATURE_FIELDS = ("vehicle_id", "sequence", "timestamp", "door", "battery", "speed_kph")
HEXDIGEST = re.compile(r"^[0-9a-f]{64}$")


def canonical_payload(record: Mapping) -> bytes:
    """A fixed field set + deterministic JSON; secrets are never transmitted."""
    return json.dumps(
        {field: record[field] for field in SIGNATURE_FIELDS},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def sign_record(record: Mapping, key: bytes) -> str:
    return hmac.new(key, canonical_payload(record), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class ValidationResult:
    accepted: bool
    reason: str
    state: dict | None


class TelemetryPublisher:
    """Trusted simulated vehicle: per-vehicle, monotonic outbound sequence."""

    def __init__(self, vehicle_id: str, key: bytes, clock: Callable[[], float] = time.time):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("Telemetry HMAC keys must be >=32 bytes")
        self.vehicle_id, self._key, self.clock = vehicle_id, key, clock
        self._sequence = 0
        self._lock = threading.Lock()

    def publish(self, door: str, battery: int | None = None,
                speed_kph: int | None = None) -> dict:
        if door not in ("locked", "unlocked"):
            raise ValueError("Invalid door state")
        if battery is not None and (type(battery) is not int or not 0 <= battery <= 100):
            raise ValueError("Invalid battery value")
        if speed_kph is not None and (type(speed_kph) is not int or not 0 <= speed_kph <= 255):
            raise ValueError("Invalid speed value")
        with self._lock:
            self._sequence += 1
            record = dict(vehicle_id=self.vehicle_id, sequence=self._sequence,
                          timestamp=int(self.clock()), door=door,
                          battery=battery, speed_kph=speed_kph)
            record["hmac"] = sign_record(record, self._key)
            return record


class TelemetryValidator:
    """Cloud receiver; invalid records never overwrite a previously verified status.

    Each vehicle has its own HMAC key and sequence. Timestamp freshness complements
    the sequence check but does not replace it. State is in memory for this lab.
    """

    def __init__(self, keys: Mapping[str, bytes], secure: bool = True,
                 clock: Callable[[], float] = time.time, sink: EventSink | None = None,
                 max_age_s: int = 120, future_skew_s: int = 5):
        if any(type(k) is not bytes or len(k) < 32 for k in keys.values()):
            raise ValueError("One independent 32+ byte telemetry key is needed per vehicle")
        if max_age_s < 0 or future_skew_s < 0:
            raise ValueError("Freshness windows must be nonnegative")
        self._keys, self.secure, self.clock = dict(keys), secure, clock
        self._sink = sink
        self.max_age_s, self.future_skew_s = max_age_s, future_skew_s
        self._verified: dict[str, dict] = {}
        self._lock = threading.Lock()

    def last_verified(self, vehicle_id: str) -> dict | None:
        with self._lock:
            state = self._verified.get(vehicle_id)
            return dict(state) if state is not None else None

    @staticmethod
    def _schema_ok(message: object) -> bool:
        if not isinstance(message, dict) or set(message) != set(SIGNATURE_FIELDS) | {"hmac"}:
            return False
        try:
            return (type(message["vehicle_id"]) is str and 0 < len(message["vehicle_id"]) <= 64
                    and type(message["sequence"]) is int and 0 < message["sequence"] < (1 << 63)
                    and type(message["timestamp"]) is int and 0 <= message["timestamp"] < (1 << 63)
                    and type(message["door"]) is str and message["door"] in ("locked", "unlocked")
                    and (message["battery"] is None or
                         (type(message["battery"]) is int and 0 <= message["battery"] <= 100))
                    and (message["speed_kph"] is None or
                         (type(message["speed_kph"]) is int and 0 <= message["speed_kph"] <= 255))
                    and type(message["hmac"]) is str and bool(HEXDIGEST.fullmatch(message["hmac"])))
        except (KeyError, TypeError):
            return False

    def _record_event(self, result: ValidationResult, vehicle_id: str, test_id: str):
        if self._sink is not None:
            try:
                self._sink.emit(SecurityEvent(
                    time=float(self.clock()), component="telemetry_validator", test_id=test_id,
                    vehicle_id=vehicle_id, action="vehicle_status",
                    outcome="accepted" if result.accepted else "rejected", reason=result.reason,
                ))
            except Exception:
                # A broken dashboard must not undo, retry, or alter validation.
                pass
        return result

    def receive(self, message: dict, test_id: str = "") -> ValidationResult:
        vehicle_id = message.get("vehicle_id", "") if isinstance(message, dict) else ""
        if type(vehicle_id) is not str or len(vehicle_id) > 64:
            vehicle_id = ""

        def reject(reason: str) -> ValidationResult:
            return self._record_event(
                ValidationResult(False, reason, self.last_verified(vehicle_id)), vehicle_id, test_id
            )

        if not self._schema_ok(message):
            return reject("invalid_telemetry_schema")
        if vehicle_id not in self._keys:
            return reject("unknown_vehicle")

        # Deliberately insecure baseline for the controlled classroom attack.
        if self.secure:
            try:
                expected = sign_record(message, self._keys[vehicle_id])
            except (ValueError, TypeError):
                return reject("invalid_telemetry_schema")
            if not hmac.compare_digest(expected, message["hmac"]):
                return reject("bad_hmac")
            age = self.clock() - message["timestamp"]
            if age > self.max_age_s:
                return reject("expired_telemetry")
            if age < -self.future_skew_s:
                return reject("future_telemetry")

        with self._lock:
            previous = self._verified.get(vehicle_id)
            if self.secure and previous and message["sequence"] <= previous["sequence"]:
                result = ValidationResult(False, "stale_sequence", dict(previous))
            else:
                # Never copy the HMAC into the user-facing cloud view.
                state = {field: message[field] for field in SIGNATURE_FIELDS}
                self._verified[vehicle_id] = state
                result = ValidationResult(True, "verified" if self.secure else "unchecked_baseline", dict(state))
        return self._record_event(result, vehicle_id, test_id)
