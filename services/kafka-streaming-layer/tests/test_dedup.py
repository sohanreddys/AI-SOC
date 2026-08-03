from __future__ import annotations

import time

from streaming_sdk.dedup import EventDedupGate
from streaming_sdk.models import new_event


def test_first_occurrence_is_not_a_duplicate():
    gate = EventDedupGate()
    ev = new_event(key="k", value={})
    assert gate.is_duplicate(ev) is False
    assert gate.unique_count == 1


def test_second_occurrence_within_window_is_a_duplicate():
    gate = EventDedupGate(window_seconds=60)
    ev = new_event(key="k", value={})
    assert gate.is_duplicate(ev) is False
    assert gate.is_duplicate(ev) is True
    assert gate.duplicate_count == 1


def test_event_without_event_id_is_never_flagged_as_duplicate():
    from streaming_sdk.models import StreamEvent

    ev = StreamEvent(key="k", value={})  # no headers -> no event_id
    gate = EventDedupGate()
    assert gate.is_duplicate(ev) is False
    assert gate.is_duplicate(ev) is False


def test_expired_entries_are_evicted_and_no_longer_flagged():
    gate = EventDedupGate(window_seconds=0.05)
    ev = new_event(key="k", value={})
    assert gate.is_duplicate(ev) is False
    time.sleep(0.1)
    assert gate.is_duplicate(ev) is False  # window elapsed -> treated as new again


def test_bounded_capacity_evicts_oldest_first():
    gate = EventDedupGate(window_seconds=3600, max_tracked=3)
    events = [new_event(key="k", value={"i": i}) for i in range(5)]
    for ev in events:
        gate.is_duplicate(ev)
    # The two oldest (0, 1) should have been evicted once capacity (3) was exceeded.
    assert gate.is_duplicate(events[0]) is False
    assert gate.is_duplicate(events[4]) is True
