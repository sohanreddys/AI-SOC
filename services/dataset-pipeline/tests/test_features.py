from __future__ import annotations

from dataset_pipeline.features import CATEGORICAL_FEATURES, NUMERIC_FEATURES, extract_features


def test_extract_features_returns_every_declared_feature_name():
    features = extract_features({})
    assert set(features) == set(NUMERIC_FEATURES) | set(CATEGORICAL_FEATURES)


def test_numeric_features_are_floats():
    features = extract_features({"risk_score": 42, "description": "hello", "mitre_mapping": [{"id": "T1"}]})
    for name in NUMERIC_FEATURES:
        assert isinstance(features[name], float)


def test_risk_score_and_description_length_reflect_input():
    features = extract_features({"risk_score": 77.5, "description": "12345"})
    assert features["risk_score"] == 77.5
    assert features["description_length"] == 5.0


def test_hour_of_day_parses_iso_timestamp():
    features = extract_features({"timestamp": "2026-01-01T14:30:00+00:00"})
    assert features["hour_of_day"] == 14.0


def test_hour_of_day_defaults_to_zero_on_bad_timestamp():
    features = extract_features({"timestamp": "not-a-timestamp"})
    assert features["hour_of_day"] == 0.0


def test_has_user_reflects_presence_of_user_field():
    assert extract_features({"user": "sohan"})["has_user"] == 1.0
    assert extract_features({})["has_user"] == 0.0


def test_mitre_technique_count_counts_mapping_entries():
    features = extract_features({"mitre_mapping": [{"id": "T1"}, {"id": "T2"}]})
    assert features["mitre_technique_count"] == 2.0


def test_missing_fields_fall_back_to_safe_defaults():
    features = extract_features({})
    assert features["severity"] == "info"
    assert features["event_type"] == "unknown"
    assert features["source"] == "unknown"
