"""Per-host rate limiter. Each host gets evenly spaced slots; hosts do not block each other."""

from __future__ import annotations

import threading
import time


class RateLimiter:
    def __init__(self, rps_for, clock=time.monotonic, sleep=time.sleep) -> None:
        self._rps_for = rps_for
        self._clock = clock
        self._sleep = sleep
        self._next: dict[str, float] = {}
        self._lock = threading.Lock()

    def acquire(self, key: str) -> float:
        """Block until `key` may send. Returns seconds waited."""
        interval = 1.0 / self._rps_for(key)
        with self._lock:
            now = self._clock()
            slot = max(now, self._next.get(key, now))
            self._next[key] = slot + interval
        wait = slot - now
        if wait > 0:
            self._sleep(wait)
        return max(wait, 0.0)
