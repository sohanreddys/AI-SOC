from __future__ import annotations

import math

from explainable_ai.features import FEATURE_SCHEMA, extract_event_features, to_vector


def test_schema_has_23_named_features_in_fixed_order():
    assert len(FEATURE_SCHEMA) == 23
    assert FEATURE_SCHEMA[0] == "severity_rank"
    assert FEATURE_SCHEMA[-1] == "description_length"


def test_extract_event_features_persistence_event():
    event = {
        "source": "file", "severity": "high", "user": "root",
        "timestamp": "2026-08-01T03:00:00+00:00",
        "risk_score": 70, "description": "x" * 40,
        "mitre_mapping": [{"confidence": "high"}, {"confidence": "medium"}],
        "raw_log": '{"path": "/Users/x/Library/LaunchAgents/evil.plist"}',
        "process": {"exe": "/Users/x/Library/LaunchAgents/evil", "name": "evil", "cmdline": ["evil", "-x"]},
    }
    features = extract_event_features(event)
    assert features["severity_rank"] == 3.0
    assert features["is_file"] == 1.0
    assert features["is_process"] == 0.0
    assert features["mitre_count"] == 2.0
    assert features["mitre_max_confidence"] == 3.0
    assert features["is_off_hours"] == 1.0
    assert features["has_user"] == 1.0
    assert features["exe_in_persistence_path"] == 1.0
    assert features["description_length"] == 40.0


def test_extract_event_features_empty_event_never_raises():
    features = extract_event_features({})
    assert set(features) == set(FEATURE_SCHEMA)
    assert features["severity_rank"] == 0.0
    assert features["has_user"] == 0.0


def test_hour_sin_cos_are_consistent_trig_pair():
    event = {"timestamp": "2026-08-01T06:00:00+00:00"}
    features = extract_event_features(event)
    assert math.isclose(features["hour_sin"] ** 2 + features["hour_cos"] ** 2, 1.0, abs_tol=1e-9)
    assert features["is_off_hours"] == 0.0


def test_network_event_dst_port_classification():
    well_known = extract_event_features(
        {"source": "network", "raw_log": '{"remote_address": "1.2.3.4:443"}'}
    )
    assert well_known["dst_port_is_well_known"] == 1.0
    assert well_known["dst_port_is_suspicious"] == 0.0

    suspicious = extract_event_features(
        {"source": "network", "raw_log": '{"remote_address": "1.2.3.4:4444"}'}
    )
    assert suspicious["dst_port_is_suspicious"] == 1.0
    assert suspicious["dst_port_is_well_known"] == 0.0


def test_shell_binary_and_hidden_dir_detection():
    features = extract_event_features(
        {"source": "process", "process": {"name": "bash", "exe": "/tmp/.hidden/bash", "cmdline": ["bash", "-c", "id"]}}
    )
    assert features["is_shell_binary"] == 1.0
    assert features["exe_in_hidden_dir"] == 1.0


def test_to_vector_matches_schema_order():
    features = {name: float(i) for i, name in enumerate(FEATURE_SCHEMA)}
    vector = to_vector(features)
    assert vector.tolist() == [float(i) for i in range(len(FEATURE_SCHEMA))]


def test_to_vector_defaults_missing_features_to_zero():
    vector = to_vector({"severity_rank": 3.0})
    assert vector[0] == 3.0
    assert vector[1:].sum() == 0.0
