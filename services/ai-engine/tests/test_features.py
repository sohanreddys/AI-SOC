import numpy as np

from ai_engine.features import (
    FEATURE_SCHEMA,
    HostWindowAggregator,
    extract_event_features,
    to_vector,
)


def _event(**overrides):
    base = {
        "event_id": "e1",
        "timestamp": "2026-07-28T10:00:00.000000Z",
        "host": "h1",
        "user": None,
        "process": None,
        "event_type": "event",
        "severity": "info",
        "source": "system",
        "description": "",
        "raw_log": "{}",
        "mitre_mapping": [],
        "risk_score": 5,
    }
    base.update(overrides)
    return base


def test_extract_event_features_returns_every_schema_key():
    features = extract_event_features(_event())
    assert set(features.keys()) == set(FEATURE_SCHEMA)


def test_to_vector_respects_schema_order():
    features = {name: float(i) for i, name in enumerate(FEATURE_SCHEMA)}
    vector = to_vector(features)
    assert vector.tolist() == [float(i) for i in range(len(FEATURE_SCHEMA))]


def test_to_vector_defaults_missing_features_to_zero():
    vector = to_vector({})
    assert np.all(vector == 0.0)


def test_shell_binary_and_persistence_path_detected():
    event = _event(
        source="process",
        process={"name": "nc", "pid": 1, "exe": "/Users/x/Library/LaunchAgents/nc", "cmdline": ["nc", "-e", "/bin/sh"]},
    )
    features = extract_event_features(event)
    assert features["is_shell_binary"] == 1.0
    assert features["exe_in_persistence_path"] == 1.0


def test_malformed_event_does_not_raise():
    features = extract_event_features({"source": "process", "process": {"cmdline": 12345}})
    assert isinstance(features, dict)


def test_host_window_aggregator_closes_window_after_duration():
    aggregator = HostWindowAggregator(window_seconds=10)
    e1 = _event(host="h1", timestamp="2026-07-28T10:00:00Z", source="network")
    e2 = _event(host="h1", timestamp="2026-07-28T10:00:20Z", source="network")

    assert aggregator.observe(e1) is None
    closed = aggregator.observe(e2)
    assert closed is not None
    host, features = closed
    assert host == "h1"
    assert features["event_count"] == 1.0


def test_host_window_aggregator_tracks_distinct_processes():
    aggregator = HostWindowAggregator(window_seconds=300)
    for name in ("curl", "nc", "curl"):
        aggregator.observe(_event(host="h1", process={"name": name, "cmdline": []}, source="process"))
    _, features = aggregator.flush("h1")
    assert features["distinct_processes"] == 2.0
    assert features["event_count"] == 3.0


def test_flush_all_returns_every_open_host():
    aggregator = HostWindowAggregator(window_seconds=300)
    aggregator.observe(_event(host="h1"))
    aggregator.observe(_event(host="h2"))
    results = dict(aggregator.flush_all())
    assert set(results.keys()) == {"h1", "h2"}
