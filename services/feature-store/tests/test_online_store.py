from __future__ import annotations

import time

from feature_store.models import EntityType, FeatureValue


def test_write_and_read_round_trip(online_store):
    fv = FeatureValue(EntityType.HOST, "h1", "process.exec_count", 1, "1h", value=5.0, event_count=5)
    online_store.write(fv)
    got = online_store.read(EntityType.HOST, "h1", "process.exec_count", 1, "1h")
    assert got.value == 5.0
    assert got.event_count == 5


def test_read_missing_key_returns_none(online_store):
    assert online_store.read(EntityType.HOST, "never-seen", "x", 1, "1h") is None


def test_read_many_batches_a_feature_vector(online_store):
    online_store.write(FeatureValue(EntityType.HOST, "h1", "a", 1, "1h", value=1.0, event_count=1))
    online_store.write(FeatureValue(EntityType.HOST, "h1", "b", 1, "1h", value=2.0, event_count=2))
    result = online_store.read_many(EntityType.HOST, "h1", [("a", 1, "1h"), ("b", 1, "1h"), ("c", 1, "1h")])
    assert result["a:1h"].value == 1.0
    assert result["b:1h"].value == 2.0
    assert result["c:1h"] is None


def test_ttl_expires_stale_values(online_store):
    fv = FeatureValue(EntityType.HOST, "h1", "x", 1, "1h", value=1.0, event_count=1)
    online_store.write(fv, ttl_seconds=1)
    assert online_store.read(EntityType.HOST, "h1", "x", 1, "1h") is not None
    time.sleep(1.3)
    assert online_store.read(EntityType.HOST, "h1", "x", 1, "1h") is None


def test_ping_confirms_real_connection(online_store):
    assert online_store.ping() is True
