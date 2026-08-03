"""SlidingWindowStore — the real-time aggregation engine every online
feature value is computed from.

Design decision — a genuine sliding window (a deque of timestamped
readings, pruned against "now" on every access), not periodic batch
re-aggregation: a batch job that recomputes "failed logins in the last
hour" once a minute means a feature can be up to a minute stale, and an
attacker's burst could complete and clear a short window (5m) between
two batch runs without ever being visible in a single snapshot. This
store instead keeps every contributing (event_timestamp, value) pair
for a window's duration and recomputes the aggregate from that raw data
on every read -- always exactly "the trailing N seconds as of right
now," not "as of the last batch tick." "Time windows" (the requirement)
are the configurable durations (5m/1h/24h/7d, see `models.STANDARD_
WINDOWS`); "sliding windows" (the separate requirement) is this update
mechanism -- the two are related but distinct asks, both satisfied by
one structure rather than two.

Design decision — bounded memory on two axes, both evicting oldest
first: entries within one (entity, feature, window) bucket beyond
`max_entries_per_bucket` (protects against one pathologically hot
entity -- a host emitting thousands of events/sec -- growing one
bucket without limit even within its own time window), and whole
buckets beyond `max_tracked_buckets` (protects against tracking every
entity_id that's ever appeared, forever, the same unbounded-cardinality
leak class this project's own `docs/ENTERPRISE_SECURITY_REVIEW.md`
found in `alert-engine`'s `EscalationManager` and has since made a point
of avoiding by default in every new stateful structure -- see
`endpoint-telemetry-framework/etf/dedup.py`'s `DedupGate` and
`kafka-streaming-layer/streaming_sdk/dedup.py`'s `EventDedupGate` for
the same pattern applied earlier in this project).
"""

from __future__ import annotations

import bisect
import logging
import threading
import time
from collections import OrderedDict
from typing import Any

from .models import AggregationType, WindowSpec

logger = logging.getLogger("feature_store.windows")

BucketKey = tuple[str, str, str, int, str]  # entity_type, entity_id, feature_name, feature_version, window_name


class SlidingWindowStore:
    def __init__(self, max_entries_per_bucket: int = 100_000, max_tracked_buckets: int = 500_000) -> None:
        self._max_entries_per_bucket = max_entries_per_bucket
        self._max_tracked_buckets = max_tracked_buckets
        # Each bucket is two parallel lists (timestamps, values) kept
        # sorted by timestamp -- append-mostly (real event streams
        # arrive close to in-order), with bisect for the prune point.
        # OrderedDict for whole-bucket LRU eviction.
        self._buckets: OrderedDict[BucketKey, tuple[list[float], list[Any]]] = OrderedDict()
        self._lock = threading.Lock()

    def record(
        self,
        entity_type: str,
        entity_id: str,
        feature_name: str,
        feature_version: int,
        window: WindowSpec,
        event_timestamp: float,
        value: Any,
    ) -> None:
        key: BucketKey = (entity_type, entity_id, feature_name, feature_version, window.name)
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self._max_tracked_buckets:
                    self._buckets.popitem(last=False)
                bucket = ([], [])
                self._buckets[key] = bucket
            self._buckets.move_to_end(key)

            timestamps, values = bucket
            pos = bisect.bisect_right(timestamps, event_timestamp)
            timestamps.insert(pos, event_timestamp)
            values.insert(pos, value)

            self._prune(timestamps, values, cutoff=event_timestamp - window.seconds)
            if len(timestamps) > self._max_entries_per_bucket:
                excess = len(timestamps) - self._max_entries_per_bucket
                del timestamps[:excess]
                del values[:excess]

    def read(
        self,
        entity_type: str,
        entity_id: str,
        feature_name: str,
        feature_version: int,
        window: WindowSpec,
        aggregation: AggregationType,
        as_of: float | None = None,
    ) -> tuple[float, int]:
        """Returns (aggregated_value, event_count) for the trailing
        `window.seconds` as of `as_of` (defaults to now). Pruning
        happens here too, not just on record() -- a bucket that's gone
        quiet (no new events) still needs stale entries to age out of
        reads, not just future writes.
        """
        as_of = as_of if as_of is not None else time.time()
        key: BucketKey = (entity_type, entity_id, feature_name, feature_version, window.name)
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                return (0.0, 0)
            timestamps, values = bucket
            self._prune(timestamps, values, cutoff=as_of - window.seconds)
            # Also drop anything after as_of -- a point-in-time read
            # (offline backfill/replay) must not see events from the
            # "future" relative to the timestamp it's asking about.
            end = bisect.bisect_right(timestamps, as_of)
            relevant = values[:end]

        if not relevant:
            return (0.0, 0)
        return (_aggregate(relevant, aggregation, window.seconds), len(relevant))

    @staticmethod
    def _prune(timestamps: list[float], values: list[Any], cutoff: float) -> None:
        drop = bisect.bisect_left(timestamps, cutoff)
        if drop:
            del timestamps[:drop]
            del values[:drop]

    def tracked_bucket_count(self) -> int:
        with self._lock:
            return len(self._buckets)


def _aggregate(values: list[Any], aggregation: AggregationType, window_seconds: int) -> float:
    if aggregation == AggregationType.COUNT:
        return float(len(values))
    if aggregation == AggregationType.RATE:
        return len(values) / window_seconds
    if aggregation == AggregationType.SUM:
        return float(sum(values))
    if aggregation == AggregationType.MEAN:
        return sum(values) / len(values)
    if aggregation == AggregationType.DISTINCT_COUNT:
        return float(len(set(values)))
    if aggregation == AggregationType.LAST_VALUE:
        return float(values[-1])
    raise ValueError(f"unknown aggregation: {aggregation}")
