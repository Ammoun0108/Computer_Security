"""Command-key rotation for the cloud and SMS paths into the TCU gateway.

Every command already carries a key_id ('v1') and the TCU gateway looks keys up
by (vehicle_id, source, key_id). This module adds key *lifecycle*:

  rotate(vehicle, source)   creates a fresh 32-byte key with the next id (v2, v3 ...),
                            makes it the signing key, and schedules the old key
                            to be retired after a grace period.
  KeyRing.get(...)          what the gateway calls: retired keys are no longer
                            returned, so commands signed with them fail as
                            'unknown_key'.

Attack this limits: a stolen or leaked command key. Before rotation the key
works forever; after rotation it stops working once the grace period ends.
Within the grace period the old key is still accepted (so commands already in
flight are not dropped) -- that window is the documented residual risk.
"""
from __future__ import annotations

import re
import secrets
import threading
import time
from typing import Callable

KeyIndex = tuple[str, str, str]  # (vehicle_id, source, key_id)


class KeyRing(dict):
    """dict of (vehicle, source, key_id) -> key that hides keys past their retirement time."""

    def __init__(self, keys: dict[KeyIndex, bytes], clock: Callable[[], float] = time.time):
        super().__init__(keys)
        self.clock = clock
        self.retire_at: dict[KeyIndex, float] = {}

    def _expired(self, index) -> bool:
        t = self.retire_at.get(index)
        return t is not None and self.clock() >= t

    def get(self, index, default=None):
        if self._expired(index):
            return default
        return super().get(index, default)

    def __getitem__(self, index):
        if self._expired(index):
            raise KeyError(index)
        return super().__getitem__(index)

    def __contains__(self, index) -> bool:
        return super().__contains__(index) and not self._expired(index)


class CommandKeyManager:
    def __init__(self, ring: KeyRing, *, grace_s: float = 60.0,
                 clock: Callable[[], float] = time.time) -> None:
        if grace_s < 0:
            raise ValueError("grace period must be nonnegative")
        self.ring, self.grace_s, self.clock = ring, grace_s, clock
        self.active: dict[tuple[str, str], str] = {}
        for vid, source, key_id in list(ring):
            cur = self.active.get((vid, source))
            if cur is None or self._num(key_id) > self._num(cur):
                self.active[(vid, source)] = key_id
        self._lock = threading.Lock()

    @staticmethod
    def _num(key_id: str) -> int:
        m = re.fullmatch(r"v(\d+)", key_id)
        return int(m.group(1)) if m else 0

    def active_key(self, vehicle_id: str, source: str) -> tuple[str, bytes] | None:
        key_id = self.active.get((vehicle_id, source))
        if key_id is None:
            return None
        key = self.ring.get((vehicle_id, source, key_id))
        return None if key is None else (key_id, key)

    def rotate(self, vehicle_id: str, source: str) -> dict:
        with self._lock:
            old_id = self.active.get((vehicle_id, source))
            if old_id is None:
                raise KeyError(f"no key for {vehicle_id}/{source}")
            new_id = f"v{self._num(old_id) + 1}"
            dict.__setitem__(self.ring, (vehicle_id, source, new_id), secrets.token_bytes(32))
            retire_at = self.clock() + self.grace_s
            self.ring.retire_at[(vehicle_id, source, old_id)] = retire_at
            self.active[(vehicle_id, source)] = new_id
        return dict(vehicle_id=vehicle_id, source=source, active_key_id=new_id,
                    retiring_key_id=old_id, retire_at=retire_at, grace_s=self.grace_s)
