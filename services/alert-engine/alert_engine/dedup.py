# Fingerprint-based, time-windowed deduplication: the same problem (same
# host + category + severity — see Alert.fingerprint) firing repeatedly
# within `window_seconds` collapses to a single notification with a running
# occurrence count, instead of paging someone once per repeat. This is what
# stops a flapping rule from becoming a notification storm on its own,
# upstream of grouping (which handles storms across *different* problems).

from __future__ import annotations

import time
from dataclasses import dataclass

from .models import Alert


@dataclass(slots=True)
class DedupResult:
    is_duplicate: bool
    occurrence_count: int
    first_seen_alert: Alert


@dataclass(slots=True)
class _Entry:
    count: int
    window_start: float
    first_alert: Alert


class Deduplicator:
    def __init__(self, window_seconds: float = 300.0) -> None:
        self._window = window_seconds
        self._entries: dict[str, _Entry] = {}

    def check(self, alert: Alert) -> DedupResult:
        now = time.monotonic()
        fingerprint = alert.fingerprint
        entry = self._entries.get(fingerprint)
        if entry is not None and (now - entry.window_start) < self._window:
            entry.count += 1
            return DedupResult(is_duplicate=True, occurrence_count=entry.count, first_seen_alert=entry.first_alert)
        self._entries[fingerprint] = _Entry(count=1, window_start=now, first_alert=alert)
        return DedupResult(is_duplicate=False, occurrence_count=1, first_seen_alert=alert)

    def sweep(self) -> None:
        # Bounded memory: an entry older than the window can never affect a
        # future check() (a new alert with that fingerprint would open a
        # fresh window anyway), so it's safe — and necessary for a process
        # meant to run indefinitely — to drop it.
        now = time.monotonic()
        expired = [fp for fp, entry in self._entries.items() if now - entry.window_start >= self._window]
        for fp in expired:
            del self._entries[fp]

    @property
    def tracked_fingerprints(self) -> int:
        return len(self._entries)
