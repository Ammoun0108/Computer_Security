"""Bounded event sink compatible with Member 5's SecurityEvent and cloud/TCU dicts."""
from __future__ import annotations

from collections import deque
from dataclasses import asdict, is_dataclass
from threading import Lock

FIELDS = ("time", "component", "test_id", "vehicle_id", "action", "outcome", "reason")


class EventJournal:
    def __init__(self, max_events: int = 1000):
        self._events = deque(maxlen=max_events)
        self._lock = Lock()

    def emit(self, event):
        """Whitelist event fields; raw commands, tokens and secrets never get stored."""
        raw = asdict(event) if is_dataclass(event) else dict(event)
        clean = {name: raw.get(name, "") for name in FIELDS}
        # Never record arbitrary attacker-controlled strings in the event dashboard.
        for name in FIELDS:
            if name == "time":
                try:
                    clean[name] = float(clean[name])
                except (ValueError, TypeError, OverflowError):
                    clean[name] = 0.0
            else:
                clean[name] = str(clean[name] if clean[name] is not None else "")[:100]
        with self._lock:
            self._events.append(clean)

    append = emit  # cloud_api and tcu_gateway already use list.append-style callbacks

    def snapshot(self, limit: int = 200) -> list[dict]:
        with self._lock:
            return [dict(e) for e in list(self._events)[-max(0, min(limit, 1000)):]][::-1]

    @property
    def events(self) -> list[dict]:
        return self.snapshot(1000)
