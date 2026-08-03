# Rolling stats with strictly bounded memory: a deque of recent event
# timestamps evicted by a sliding time window (not `maxlen`, so the window
# reflects wall-clock time rather than an arbitrary event count), plus two
# small fixed-cardinality Counters (severity has 5 possible values, source
# has one per upstream service). None of this ever stores the events
# themselves — memory here is O(events in the last `window_seconds`), not
# O(total events ever seen), which is what makes it safe to run
# indefinitely under "continuous monitoring."

from __future__ import annotations

import asyncio
import logging
import time
from collections import Counter, deque

from ..models import Event
from .base import BaseConsumer

logger = logging.getLogger(__name__)


class MetricsAggregator(BaseConsumer):
    queue_maxsize = 5000
    drop_policy = "drop_oldest"

    def __init__(self, log_interval_seconds: float = 10.0, window_seconds: float = 60.0) -> None:
        self.name = "metrics-aggregator"
        self._log_interval = log_interval_seconds
        self._window_seconds = window_seconds
        self._recent_timestamps: "deque[float]" = deque()
        self._severity_counts: Counter[str] = Counter()
        self._source_counts: Counter[str] = Counter()
        self._total = 0

    async def run(self, queue: "asyncio.Queue[Event]") -> None:
        last_log = time.monotonic()
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=self._log_interval)
                self._record(event)
            except asyncio.TimeoutError:
                pass
            now = time.monotonic()
            if now - last_log >= self._log_interval:
                self._log_snapshot()
                last_log = now

    def _record(self, event: Event) -> None:
        now = time.monotonic()
        self._recent_timestamps.append(now)
        self._evict_old(now)
        self._severity_counts[event.severity] += 1
        self._source_counts[event.source] += 1
        self._total += 1

    def _evict_old(self, now: float) -> None:
        cutoff = now - self._window_seconds
        while self._recent_timestamps and self._recent_timestamps[0] < cutoff:
            self._recent_timestamps.popleft()

    def _log_snapshot(self) -> None:
        rate = len(self._recent_timestamps) / self._window_seconds
        logger.info(
            "metrics: total=%d rate=%.2f/s severities=%s sources=%s",
            self._total,
            rate,
            dict(self._severity_counts),
            dict(self._source_counts),
        )

    @property
    def window_count(self) -> int:
        return len(self._recent_timestamps)

    @property
    def snapshot(self) -> dict:
        return {
            "total": self._total,
            "rate_per_second": len(self._recent_timestamps) / self._window_seconds,
            "severities": dict(self._severity_counts),
            "sources": dict(self._source_counts),
        }
