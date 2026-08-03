from __future__ import annotations

import time

from etf.dedup import DedupGate
from etf.models import EventType, TelemetryEvent


def _event(pid: int = 1, source: str = "process_monitor", host: str = "h1") -> TelemetryEvent:
    return TelemetryEvent(
        source=source,
        event_type=EventType.PROCESS_START,
        timestamp_utc="2026-07-31T10:00:00Z",
        host_id=host,
        data={"pid": pid},
    )


def test_first_occurrence_is_never_a_duplicate():
    gate = DedupGate(window_seconds=5.0)
    assert gate.check(_event()) is False
    assert gate.unique_count == 1
    assert gate.duplicate_count == 0


def test_identical_event_within_window_is_a_duplicate():
    gate = DedupGate(window_seconds=5.0)
    gate.check(_event())
    assert gate.check(_event()) is True
    assert gate.duplicate_count == 1


def test_dedup_fingerprint_is_set_even_on_the_dropped_duplicate():
    gate = DedupGate(window_seconds=5.0)
    e1 = _event()
    e2 = _event()
    gate.check(e1)
    gate.check(e2)
    assert e1.dedup_fingerprint is not None
    assert e2.dedup_fingerprint == e1.dedup_fingerprint


def test_different_events_are_not_duplicates_of_each_other():
    gate = DedupGate(window_seconds=5.0)
    gate.check(_event(pid=1))
    assert gate.check(_event(pid=2)) is False
    assert gate.unique_count == 2


def test_same_event_after_window_expires_is_not_a_duplicate():
    gate = DedupGate(window_seconds=0.1)
    gate.check(_event())
    time.sleep(0.15)
    assert gate.check(_event()) is False
    assert gate.duplicate_count == 0


def test_cache_is_bounded_by_max_tracked():
    gate = DedupGate(window_seconds=60.0, max_tracked=3)
    for pid in range(10):
        gate.check(_event(pid=pid))
    assert gate.tracked_count <= 3


def test_eviction_keeps_the_most_recent_entries():
    gate = DedupGate(window_seconds=60.0, max_tracked=2)
    gate.check(_event(pid=1))
    gate.check(_event(pid=2))
    gate.check(_event(pid=3))  # should evict pid=1's entry, not pid=2's or pid=3's

    # pid=1 was evicted early -- seeing it again should NOT count as a duplicate.
    assert gate.check(_event(pid=1)) is False
    # pid=3 is still tracked -- seeing it again SHOULD count as a duplicate.
    assert gate.check(_event(pid=3)) is True


def test_tracked_count_reflects_current_cache_size():
    gate = DedupGate(window_seconds=60.0)
    assert gate.tracked_count == 0
    gate.check(_event(pid=1))
    gate.check(_event(pid=2))
    assert gate.tracked_count == 2
