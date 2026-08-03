"""DedupGate — catches the same real-world event surfacing from two
overlapping sources (e.g. a process exec seen by both a future
ESF-backed plugin and the psutil-polling polyfill running side-by-side
during a phased rollout, or two plugins both watching an overlapping
directory tree).

Design decision — a time-windowed fingerprint cache, not a permanent
set: two events with the same fingerprint hours apart are two real,
distinct occurrences of the same *kind* of thing (a process named `bash`
starting twice in one day is normal, not a duplicate) — only fingerprint
matches within a short recent window are genuinely "the same emission,
seen twice." This is the same reasoning `alert-engine`'s `Deduplicator`
already applies to alerts; applied here one layer earlier, to raw
telemetry.

Design decision — bounded memory, always: `max_tracked` caps the cache
size regardless of window_seconds, with oldest-first eviction when
exceeded. An unbounded dedup cache is exactly the memory-leak class this
project's own enterprise security review (see
../../docs/ENTERPRISE_SECURITY_REVIEW.md §4) found and fixed in
alert-engine's EscalationManager — this module is written to not repeat
that mistake from day one rather than needing the same fix later.
"""

from __future__ import annotations

import logging
import time
from collections import OrderedDict

from .models import TelemetryEvent

logger = logging.getLogger("etf.dedup")


class DedupGate:
    def __init__(self, window_seconds: float = 5.0, max_tracked: int = 50_000) -> None:
        self._window_seconds = window_seconds
        self._max_tracked = max_tracked
        # OrderedDict as an LRU-ish structure: insertion order == recency
        # for eviction purposes, and dict lookup stays O(1).
        self._seen: OrderedDict[str, float] = OrderedDict()
        self.duplicate_count = 0
        self.unique_count = 0

    def check(self, event: TelemetryEvent) -> bool:
        """Returns True if `event` is a duplicate of something seen within
        the window (caller should drop it). Always sets
        `event.dedup_fingerprint` first, so even a dropped event's
        fingerprint is knowable for debugging, and a kept event carries
        it downstream to the sink.
        """
        fingerprint = event.compute_fingerprint()
        event.dedup_fingerprint = fingerprint
        now = time.monotonic()

        self._evict_expired(now)

        last_seen = self._seen.get(fingerprint)
        if last_seen is not None and (now - last_seen) < self._window_seconds:
            self.duplicate_count += 1
            return True

        self._seen[fingerprint] = now
        self._seen.move_to_end(fingerprint)
        self.unique_count += 1
        self._evict_over_capacity()
        return False

    def _evict_expired(self, now: float) -> None:
        # Entries are inserted in increasing time order (move_to_end keeps
        # them so), so the oldest entries are always at the front --
        # popping from the front until we hit one still within the window
        # is O(expired count), not O(total size).
        while self._seen:
            fingerprint, seen_at = next(iter(self._seen.items()))
            if (now - seen_at) < self._window_seconds:
                break
            del self._seen[fingerprint]

    def _evict_over_capacity(self) -> None:
        while len(self._seen) > self._max_tracked:
            self._seen.popitem(last=False)  # drop oldest
            logger.warning(
                "dedup cache exceeded max_tracked=%d -- evicting oldest entry early "
                "(window_seconds=%.1f may be too large for this event volume)",
                self._max_tracked, self._window_seconds,
            )

    @property
    def tracked_count(self) -> int:
        return len(self._seen)
