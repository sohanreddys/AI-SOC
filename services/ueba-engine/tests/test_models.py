from ueba_engine.models import DetectionCategory, EntityType, FeatureBaseline


def test_entity_type_has_exactly_six_members():
    assert {e.value for e in EntityType} == {
        "user", "device", "process", "application", "host", "network_destination",
    }


def test_detection_category_has_exactly_five_members_no_impossible_travel():
    values = {c.value for c in DetectionCategory}
    assert values == {"insider_threat", "compromised_account", "credential_abuse", "lateral_movement", "abnormal_login"}
    assert "impossible_travel" not in values


def test_feature_baseline_defaults_to_untrusted_zero_state():
    baseline = FeatureBaseline()
    assert baseline.mean == 0.0
    assert baseline.variance == 0.0
    assert baseline.n_observations == 0
