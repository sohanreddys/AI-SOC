# Async sliding-window token bucket, one instance per provider (each with
# its own published rate limit — see config.py). `acquire()` blocks the
# caller rather than raising, since a queued lookup is the right behavior
# for a background enrichment pipeline (see engine.py) — there's no user
# waiting on a request-response cycle who'd rather get an error than a
# short delay.

from __future__ import annotations

import asyncio
import time
from collections import deque


class RateLimiter:
    def __init__(self, max_calls: int, period_seconds: float) -> None:
        self._max_calls = max_calls
        self._period = period_seconds
        self._timestamps: "deque[float]" = deque()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            while True:
                now = time.monotonic()
                self._evict_expired(now)
                if len(self._timestamps) < self._max_calls:
                    self._timestamps.append(now)
                    return
                wait_seconds = self._period - (now - self._timestamps[0])
                await asyncio.sleep(max(wait_seconds, 0.0))

    def _evict_expired(self, now: float) -> None:
        while self._timestamps and now - self._timestamps[0] >= self._period:
            self._timestamps.popleft()

    @property
    def in_flight_count(self) -> int:
        self._evict_expired(time.monotonic())
        return len(self._timestamps)
