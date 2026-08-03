from __future__ import annotations

import time

from feature_store.models import AggregationType, WindowSpec
from feature_store.windows import SlidingWindowStore


def test_count_excludes_events_outside_the_window():
    store = SlidingWindowStore()
    w = WindowSpec("test5s", 5)
    now = time.time()
    store.record("host", "h1", "x", 1, w, now - 10, 1)  # outside
    store.record("host", "h1", "x", 1, w, now - 4, 1)
    store.record("host", "h1", "x", 1, w, now - 1, 1)

    value, count = store.read("host", "h1", "x", 1, w, AggregationType.COUNT, as_of=now)
    assert value == 2.0
    assert count == 2


def test_distinct_count_deduplicates_values():
    store = SlidingWindowStore()
    w = WindowSpec("w", 60)
    now = time.time()
    store.record("host", "h1", "ip", 1, w, now, "1.1.1.1")
    store.record("host", "h1", "ip", 1, w, now, "2.2.2.2")
    store.record("host", "h1", "ip", 1, w, now, "1.1.1.1")

    value, count = store.read("host", "h1", "ip", 1, w, AggregationType.DISTINCT_COUNT, as_of=now)
    assert value == 2.0
    assert count == 3  # raw event count, independent of distinctness


def test_sum_and_mean():
    store = SlidingWindowStore()
    w = WindowSpec("w", 60)
    now = time.time()
    for v in (10, 20, 30):
        store.record("host", "h1", "bytes", 1, w, now, v)

    total, _ = store.read("host", "h1", "bytes", 1, w, AggregationType.SUM, as_of=now)
    mean, _ = store.read("host", "h1", "bytes", 1, w, AggregationType.MEAN, as_of=now)
    assert total == 60.0
    assert mean == 20.0


def test_rate_divides_count_by_window_seconds():
    store = SlidingWindowStore()
    w = WindowSpec("w", 10)
    now = time.time()
    for _ in range(5):
        store.record("host", "h1", "x", 1, w, now, 1)

    rate, _ = store.read("host", "h1", "x", 1, w, AggregationType.RATE, as_of=now)
    assert rate == 0.5


def test_last_value_returns_most_recent():
    store = SlidingWindowStore()
    w = WindowSpec("w", 60)
    now = time.time()
    store.record("host", "h1", "score", 1, w, now - 10, 30)
    store.record("host", "h1", "score", 1, w, now, 90)

    value, _ = store.read("host", "h1", "score", 1, w, AggregationType.LAST_VALUE, as_of=now)
    assert value == 90.0


def test_true_sliding_decay_without_new_events():
    """The mechanism this module exists for: a window's value must age
    out purely from the passage of time, not require a new event to
    trigger recomputation."""
    store = SlidingWindowStore()
    w = WindowSpec("w", 1)
    now = time.time()
    store.record("host", "h1", "x", 1, w, now, 1)

    value_immediately, _ = store.read("host", "h1", "x", 1, w, AggregationType.COUNT, as_of=now)
    value_after_window, _ = store.read("host", "h1", "x", 1, w, AggregationType.COUNT, as_of=now + 1.5)

    assert value_immediately == 1.0
    assert value_after_window == 0.0


def test_point_in_time_read_excludes_future_events():
    store = SlidingWindowStore()
    w = WindowSpec("w", 60)
    now = time.time()
    store.record("host", "h1", "x", 1, w, now - 3, 1)
    store.record("host", "h1", "x", 1, w, now - 1, 1)

    value, count = store.read("host", "h1", "x", 1, w, AggregationType.COUNT, as_of=now - 2)
    assert value == 1.0
    assert count == 1


def test_reading_an_unknown_bucket_returns_zero_not_an_error():
    store = SlidingWindowStore()
    w = WindowSpec("w", 60)
    value, count = store.read("host", "never-seen", "x", 1, w, AggregationType.COUNT)
    assert value == 0.0
    assert count == 0


def test_bounded_entries_per_bucket_evicts_oldest():
    store = SlidingWindowStore(max_entries_per_bucket=3)
    w = WindowSpec("w", 3600)
    now = time.time()
    for i in range(5):
        store.record("host", "h1", "x", 1, w, now + i, i)

    value, count = store.read("host", "h1", "x", 1, w, AggregationType.COUNT, as_of=now + 10)
    assert count == 3  # capped, oldest (0, 1) evicted


def test_bounded_tracked_buckets_evicts_lru():
    store = SlidingWindowStore(max_tracked_buckets=2)
    w = WindowSpec("w", 3600)
    now = time.time()
    store.record("host", "h1", "x", 1, w, now, 1)
    store.record("host", "h2", "x", 1, w, now, 1)
    store.record("host", "h3", "x", 1, w, now, 1)  # should evict h1 (LRU)

    assert store.tracked_bucket_count() == 2
    value, _ = store.read("host", "h1", "x", 1, w, AggregationType.COUNT, as_of=now)
    assert value == 0.0
