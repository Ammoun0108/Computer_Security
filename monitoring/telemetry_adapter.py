"""Local, explicit interception point for Member 6's controlled lab attacks."""
from __future__ import annotations

from copy import deepcopy
from typing import Callable

from .telemetry_validator import TelemetryValidator, ValidationResult


class TelemetryTestAdapter:
    """Deliver telemetry; optionally alter exactly the next record before verification.

    No network endpoint exposes this control. A local test must opt in.
    Signing keys are never accessible to this adapter.
    """
    def __init__(self, validator: TelemetryValidator):
        self.validator = validator
        self._next_transform: Callable[[dict], dict] | None = None

    def alter_next(self, **changes):
        if not changes:
            raise ValueError("Specify fields to alter")
        if any(k not in ("door", "battery", "speed_kph", "sequence", "timestamp") for k in changes):
            raise ValueError("Only simulated telemetry data fields may be altered")

        def transform(record: dict) -> dict:
            record.update(changes)  # HMAC is deliberately NOT re-signed
            return record

        self._next_transform = transform

    def replay_next(self, old_record: dict):
        saved = deepcopy(old_record)
        self._next_transform = lambda _record: deepcopy(saved)

    def forward(self, record: dict, test_id: str = "") -> ValidationResult:
        wire = deepcopy(record)
        transform, self._next_transform = self._next_transform, None
        if transform is not None:
            wire = transform(wire)
        return self.validator.receive(wire, test_id=test_id)
