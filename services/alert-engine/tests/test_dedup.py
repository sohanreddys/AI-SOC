from __future__ import annotations

import asyncio

from alert_engine.dedup import Deduplicator

from .conftest import make_alert


def test_first_occurrence_is_not_a_duplicate():
    dedup = Deduplicator(window_seconds=60)
    result = dedup.check(make_alert(1))
    assert result.is_duplicate is False
    assert result.occurrence_count == 1


def test_repeat_within_window_is_deduplicated_with_incrementing_count():
    dedup = Deduplicator(window_seconds=60)
    dedup.check(make_alert(1, host="h1", category="c1"))
    r2 = dedup.check(make_alert(2, host="h1", category="c1"))
    r3 = dedup.check(make_alert(3, host="h1", category="c1"))
    assert r2.is_duplicate is True
    assert r2.occurrence_count == 2
    assert r3.is_duplicate is True
    assert r3.occurrence_count == 3


def test_different_fingerprint_is_not_deduplicated():
    dedup = Deduplicator(window_seconds=60)
    dedup.check(make_alert(1, host="h1"))
    result = dedup.check(make_alert(2, host="h2"))
    assert result.is_duplicate is False
    assert result.occurrence_count == 1


async def test_repeat_after_window_expiry_starts_a_new_window():
    dedup = Deduplicator(window_seconds=0.1)
    dedup.check(make_alert(1, host="h1", category="c1"))
    await asyncio.sleep(0.2)
    result = dedup.check(make_alert(2, host="h1", category="c1"))
    assert result.is_duplicate is False
    assert result.occurrence_count == 1


async def test_sweep_removes_expired_entries_bounding_memory():
    dedup = Deduplicator(window_seconds=0.1)
    dedup.check(make_alert(1, host="h1"))
    dedup.check(make_alert(2, host="h2"))
    assert dedup.tracked_fingerprints == 2
    await asyncio.sleep(0.2)
    dedup.sweep()
    assert dedup.tracked_fingerprints == 0
