from __future__ import annotations

import time

from feature_store.client import FeatureStoreClient
from feature_store.models import EntityType
from feature_store.pipeline import FeatureComputationEngine


def _process_start_event(host="h1"):
    return {
        "source": "process_monitor", "event_type": "process_start", "host_id": host,
        "data": {"pid": 1, "ppid": 1, "name": "a", "exe": "/bin/a", "cmdline": ["a"], "username": "u"},
    }


def test_get_online_features_returns_a_vector(online_store, offline_store):
    engine = FeatureComputationEngine(online_store=online_store, offline_store=offline_store)
    engine.process_event(_process_start_event())

    client = FeatureStoreClient(online_store=online_store, offline_store=offline_store)
    vec = client.get_online_features(EntityType.HOST, "h1", ["process.exec_count"], window_names=["1h", "24h"])
    assert vec["process.exec_count:1h"] == 1.0
    assert vec["process.exec_count:24h"] == 1.0


def test_get_online_features_missing_feature_is_none(online_store, offline_store):
    client = FeatureStoreClient(online_store=online_store, offline_store=offline_store)
    vec = client.get_online_features(EntityType.HOST, "never-seen", ["process.exec_count"], window_names=["1h"])
    assert vec["process.exec_count:1h"] is None


def test_training_dataframe_is_point_in_time_correct(online_store, offline_store):
    engine = FeatureComputationEngine(online_store=online_store, offline_store=offline_store)
    now = time.time()

    engine.process_event(_process_start_event(), event_timestamp=now)
    engine.process_event(_process_start_event(), event_timestamp=now)
    engine.materialize_snapshot(as_of=now + 1)  # snapshot: value=2

    engine.process_event(_process_start_event(), event_timestamp=now + 500)
    engine.process_event(_process_start_event(), event_timestamp=now + 500)
    engine.process_event(_process_start_event(), event_timestamp=now + 500)
    engine.materialize_snapshot(as_of=now + 501)  # snapshot: value=5

    client = FeatureStoreClient(online_store=online_store, offline_store=offline_store)
    rows = client.get_training_dataframe(
        EntityType.HOST, entity_ids=["h1"], as_of_timestamps=[now + 1],
        feature_names=["process.exec_count"], window_name="1h",
    )
    assert rows[0].features["process.exec_count"] == 2.0  # must not see the later burst

    rows2 = client.get_training_dataframe(
        EntityType.HOST, entity_ids=["h1"], as_of_timestamps=[now + 501],
        feature_names=["process.exec_count"], window_name="1h",
    )
    assert rows2[0].features["process.exec_count"] == 5.0


def test_training_dataframe_rejects_mismatched_list_lengths(online_store, offline_store):
    import pytest

    client = FeatureStoreClient(online_store=online_store, offline_store=offline_store)
    with pytest.raises(ValueError):
        client.get_training_dataframe(
            EntityType.HOST, entity_ids=["h1", "h2"], as_of_timestamps=[1.0],
            feature_names=["process.exec_count"], window_name="1h",
        )


def test_training_dataframe_multiple_entities_and_features(online_store, offline_store):
    engine = FeatureComputationEngine(online_store=online_store, offline_store=offline_store)
    now = time.time()
    engine.process_event(_process_start_event(host="h1"), event_timestamp=now)
    engine.process_event(_process_start_event(host="h2"), event_timestamp=now)
    engine.process_event(_process_start_event(host="h2"), event_timestamp=now)
    engine.materialize_snapshot(as_of=now + 1)

    client = FeatureStoreClient(online_store=online_store, offline_store=offline_store)
    rows = client.get_training_dataframe(
        EntityType.HOST, entity_ids=["h1", "h2"], as_of_timestamps=[now + 1, now + 1],
        feature_names=["process.exec_count"], window_name="1h",
    )
    assert rows[0].entity_id == "h1" and rows[0].features["process.exec_count"] == 1.0
    assert rows[1].entity_id == "h2" and rows[1].features["process.exec_count"] == 2.0
