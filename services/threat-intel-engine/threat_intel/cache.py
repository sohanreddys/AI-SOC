# TTL cache in front of every provider call: threat intel APIs are rate
# limited and the same indicator (a scanning IP, a phishing domain)
# routinely reappears across many detections in a short window — caching
# turns N detections referencing the same IP into 1 provider round-trip
# instead of N. Bounded by both TTL (sweep()) and max_size (evict-oldest
# on insert past capacity) so a burst of distinct indicators can't grow
# this without limit — the same "bounded memory for a long-running
# process" requirement every prior async service in this project enforces.

from __future__ import annotations

import time
from collections import OrderedDict
from typing import Generic, TypeVar

V = TypeVar("V")


class TTLCache(Generic[V]):
    def __init__(self, ttl_seconds: float, max_size: int = 5000) -> None:
        self._ttl = ttl_seconds
        self._max_size = max_size
        self._store: "OrderedDict[str, tuple[float, V]]" = OrderedDict()

    def get(self, key: str) -> V | None:
        entry = self._store.get(key)
        if entry is None:
            return None
        inserted_at, value = entry
        if time.monotonic() - inserted_at >= self._ttl:
            del self._store[key]
            return None
        self._store.move_to_end(key)
        return value

    def set(self, key: str, value: V) -> None:
        self._store[key] = (time.monotonic(), value)
        self._store.move_to_end(key)
        while len(self._store) > self._max_size:
            self._store.popitem(last=False)  # evict least-recently-used

    def sweep(self) -> None:
        now = time.monotonic()
        expired = [k for k, (inserted_at, _) in self._store.items() if now - inserted_at >= self._ttl]
        for key in expired:
            del self._store[key]

    def __len__(self) -> int:
        return len(self._store)
