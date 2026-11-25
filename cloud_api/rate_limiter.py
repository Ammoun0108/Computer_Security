"""Per-user sliding-window rate limiter for authenticated /vehicle/* endpoints."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Callable


class RateLimiter:
    """Enforce at most max_requests per window_s per key when secure=True."""

    def __init__(
        self,
        max_requests: int = 10,
        window_s: float = 60.0,
        clock: Callable[[], float] = time.time,
        secure: bool = True,
    ) -> None:
        self.max_requests = int(max_requests)
        self.window_s = float(window_s)
        self.clock = clock
        self.secure = secure
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """Return True if request is within quota (or limiter is disabled)."""
        if not self.secure:
            return True
        now = float(self.clock())
        with self._lock:
            q = self._hits[key]
            cutoff = now - self.window_s
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                return False
            q.append(now)
            return True

    def remaining(self, key: str) -> int:
        """Return remaining requests available for key in the active window."""
        if not self.secure:
            return self.max_requests
        now = float(self.clock())
        with self._lock:
            q = self._hits[key]
            cutoff = now - self.window_s
            while q and q[0] <= cutoff:
                q.popleft()
            return max(0, self.max_requests - len(q))
