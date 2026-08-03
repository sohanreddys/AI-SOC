from __future__ import annotations

from feature_store.models import EntityType, FeatureValue


def test_get_as_of_returns_latest_snapshot_not_after_the_cutoff(offline_store):
    t0 = 1000.0
    offline_store.write(FeatureValue(EntityType.HOST, "h1", "x", 1, "1h", value=5.0, event_count=5, as_of=t0))
    offline_store.write(FeatureValue(EntityType.HOST, "h1", "x", 1, "1h", value=8.0, event_count=8, as_of=t0 + 100))
    offline_store.write(FeatureValue(EntityType.HOST, "h1", "x", 1, "1h", value=12.0, event_count=12, as_of=t0 + 200))

    result = offline_store.get_as_of(EntityType.HOST, "h1", "x", 1, "1h", as_of=t0 + 150)
    assert result.value == 8.0  # must NOT see the t0+200 snapshot -- no future leak


def test_get_as_of_before_any_data_returns_none(offline_store):
    offline_store.write(FeatureValue(EntityType.HOST, "h1", "x", 1, "1h", value=5.0, event_count=5, as_of=1000.0))
    assert offline_store.get_as_of(EntityType.HOST, "h1", "x", 1, "1h", as_of=999.0) is None


def test_get_as_of_defaults_to_now_when_omitted(offline_store):
    import time

    offline_store.write(FeatureValue(EntityType.HOST, "h1", "x", 1, "1h", value=42.0, event_count=1, as_of=time.time()))
    result = offline_store.get_as_of(EntityType.HOST, "h1", "x", 1, "1h")
    assert result.value == 42.0


def test_get_range_returns_all_snapshots_in_window(offline_store):
    t0 = 1000.0
    for i, v in enumerate([1.0, 2.0, 3.0, 4.0]):
        offline_store.write(FeatureValue(EntityType.HOST, "h1", "x", 1, "1h", value=v, event_count=i, as_of=t0 + i * 10))

    rows = offline_store.get_range(EntityType.HOST, "h1", "x", 1, "1h", start=t0, end=t0 + 20)
    assert [r.value for r in rows] == [1.0, 2.0, 3.0]


def test_write_many_batches_correctly(offline_store):
    values = [
        FeatureValue(EntityType.HOST, "h2", "y", 1, "5m", value=float(i), event_count=i, as_of=1000.0 + i)
        for i in range(5)
    ]
    offline_store.write_many(values)
    rows = offline_store.get_range(EntityType.HOST, "h2", "y", 1, "5m", start=1000.0, end=1010.0)
    assert [r.value for r in rows] == [0.0, 1.0, 2.0, 3.0, 4.0]


def test_write_many_with_empty_list_is_a_noop(offline_store):
    offline_store.write_many([])  # must not raise
    rows = offline_store.get_range(EntityType.HOST, "h1", "x", 1, "1h", start=0, end=999999999)
    assert rows == []


def test_different_windows_are_independent(offline_store):
    offline_store.write(FeatureValue(EntityType.HOST, "h1", "x", 1, "1h", value=1.0, event_count=1, as_of=1000.0))
    offline_store.write(FeatureValue(EntityType.HOST, "h1", "x", 1, "24h", value=99.0, event_count=99, as_of=1000.0))

    r1 = offline_store.get_as_of(EntityType.HOST, "h1", "x", 1, "1h", as_of=1000.0)
    r2 = offline_store.get_as_of(EntityType.HOST, "h1", "x", 1, "24h", as_of=1000.0)
    assert r1.value == 1.0
    assert r2.value == 99.0
