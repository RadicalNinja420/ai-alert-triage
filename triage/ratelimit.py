"""A small in-process sliding-window rate limiter (e.g. VirusTotal: 4 requests/minute)."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable


class RateLimiter:
    def __init__(
        self,
        max_calls: int,
        period_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.max_calls = max_calls
        self.period = period_seconds
        self._clock = clock
        self._sleep = sleep
        self._calls: deque[float] = deque()
        self._lock = threading.Lock()

    def try_acquire(self, max_wait: float = 0.0) -> float | None:
        """Take a slot, waiting up to ``max_wait`` seconds for one to free up.

        Returns ``None`` on success, otherwise the seconds until a slot frees up.
        """
        while True:
            with self._lock:
                now = self._clock()
                while self._calls and now - self._calls[0] >= self.period:
                    self._calls.popleft()
                if len(self._calls) < self.max_calls:
                    self._calls.append(now)
                    return None
                wait = self._calls[0] + self.period - now
            if wait > max_wait:
                return wait
            self._sleep(wait)
            max_wait -= wait
