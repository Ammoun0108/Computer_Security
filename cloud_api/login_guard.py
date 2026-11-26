"""Login hardening: salted password hashing and brute-force lockout.

Secured mode
  * Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes, never as text.
  * After too many failed logins for one username (or from one client address)
    inside a time window, further attempts are refused with 429 until the
    lockout expires -- even with the correct password.

Vulnerable mode
  * Passwords are kept as plain text and compared directly.
  * There is no limit on how many passwords an attacker may try.

Lab note: the demo passwords are deliberately weak. Hashing stops a leaked
credential store from being used *directly* to log in, and slows offline
guessing, but a dictionary word would still be cracked offline eventually.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from collections import deque
from typing import Callable, Mapping

PBKDF2_ITERATIONS = 120_000
_ALGO = "pbkdf2_sha256"


def hash_password(password: str, *, salt: bytes | None = None,
                  iterations: int = PBKDF2_ITERATIONS) -> str:
    """Return 'pbkdf2_sha256$<iterations>$<salt b64>$<hash b64>'."""
    salt = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    b64 = lambda b: base64.b64encode(b).decode("ascii")  # noqa: E731
    return f"{_ALGO}${iterations}${b64(salt)}${b64(digest)}"


def verify_password(stored: str, candidate: str) -> bool:
    try:
        algo, iters, salt_b64, hash_b64 = stored.split("$")
        if algo != _ALGO:
            return False
        salt, expected = base64.b64decode(salt_b64), base64.b64decode(hash_b64)
        digest = hashlib.pbkdf2_hmac("sha256", candidate.encode("utf-8"), salt, int(iters))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, expected)


# Used for unknown usernames so a miss costs the same time as a real check
# (an attacker cannot tell which usernames exist from response timing).
_DUMMY_HASH = hash_password("dummy-password-for-timing")


class CredentialStore:
    """Username -> stored credential. `records` is what a database leak would expose."""

    def __init__(self, users: Mapping[str, str], secure: bool = True) -> None:
        self.secure = secure
        self.records: dict[str, str] = {
            user: (hash_password(pw) if secure else pw) for user, pw in users.items()
        }

    def verify(self, username, password) -> bool:
        if not isinstance(username, str) or not isinstance(password, str):
            return False
        stored = self.records.get(username)
        if not self.secure:
            return stored is not None and hmac.compare_digest(stored.encode(), password.encode())
        if stored is None:
            verify_password(_DUMMY_HASH, password)  # constant-ish timing
            return False
        return verify_password(stored, password)


class LoginGuard:
    """Counts failed logins per username and per client address.

    check() before verifying the password; record_failure()/record_success() after.
    Disabled (always allows) in vulnerable mode.
    """

    def __init__(self, *, max_failures: int = 5, window_s: float = 300.0,
                 lockout_s: float = 300.0, ip_max_failures: int = 20,
                 clock: Callable[[], float] = time.time, secure: bool = True) -> None:
        if max_failures < 1 or ip_max_failures < 1 or window_s <= 0 or lockout_s <= 0:
            raise ValueError("login guard limits must be positive")
        self.max_failures, self.window_s, self.lockout_s = max_failures, window_s, lockout_s
        self.ip_max_failures = ip_max_failures
        self.clock, self.secure = clock, secure
        self._fails: dict[tuple[str, str], deque[float]] = {}
        self._locked_until: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()

    def _keys(self, username, client) -> list[tuple[tuple[str, str], int]]:
        keys = []
        if isinstance(username, str) and username:
            keys.append((("user", username), self.max_failures))
        if client:
            keys.append((("ip", str(client)), self.ip_max_failures))
        return keys

    def check(self, username, client) -> str | None:
        """Return None if the attempt may proceed, else a rejection reason."""
        if not self.secure:
            return None
        now = self.clock()
        with self._lock:
            for key, _limit in self._keys(username, client):
                until = self._locked_until.get(key)
                if until is not None:
                    if now < until:
                        return "account_locked" if key[0] == "user" else "client_throttled"
                    del self._locked_until[key]
                    self._fails.pop(key, None)
        return None

    def record_failure(self, username, client) -> None:
        if not self.secure:
            return
        now = self.clock()
        with self._lock:
            for key, limit in self._keys(username, client):
                q = self._fails.setdefault(key, deque())
                q.append(now)
                while q and now - q[0] > self.window_s:
                    q.popleft()
                if len(q) >= limit:
                    self._locked_until[key] = now + self.lockout_s

    def record_success(self, username, client) -> None:
        # A correct password clears the per-user counter. The per-client counter
        # is kept so one valid account cannot be used to reset password spraying.
        if not self.secure:
            return
        with self._lock:
            self._fails.pop(("user", username), None)

    def locked(self, username) -> bool:
        return self.check(username, None) == "account_locked"
