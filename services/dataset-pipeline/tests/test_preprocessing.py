from __future__ import annotations

from dataset_pipeline.preprocessing import Preprocessor

from .conftest import make_event


def test_numeric_features_are_scaled_into_zero_one_range():
    train = [
        make_event("e1", features={**make_event("e1").features, "risk_score": 0.0}),
        make_event("e2", features={**make_event("e2").features, "risk_score": 100.0}),
    ]
    pp = Preprocessor().fit(train)
    mid = make_event("e3", features={**make_event("e3").features, "risk_score": 50.0})
    row = pp.transform_one(mid)
    assert row["risk_score"] == 0.5


def test_categorical_features_are_one_hot_encoded():
    train = [
        make_event("e1", features={**make_event("e1").features, "severity": "low"}),
        make_event("e2", features={**make_event("e2").features, "severity": "high"}),
    ]
    pp = Preprocessor().fit(train)
    row = pp.transform_one(make_event("e3", features={**make_event("e3").features, "severity": "high"}))
    assert row["severity=high"] == 1.0
    assert row["severity=low"] == 0.0


def test_unseen_category_at_transform_time_is_all_zero_not_a_crash():
    train = [make_event("e1", features={**make_event("e1").features, "severity": "low"})]
    pp = Preprocessor().fit(train)
    row = pp.transform_one(make_event("e2", features={**make_event("e2").features, "severity": "never-seen-before"}))
    assert row["severity=low"] == 0.0  # no column for "never-seen-before" gets created, but nothing raises


def test_fit_only_uses_train_never_looks_at_other_splits():
    train = [make_event("e1", features={**make_event("e1").features, "risk_score": 0.0, "severity": "low"})]
    pp = Preprocessor().fit(train)
    # val has a wildly different range/category -- must not have influenced fit()
    val_row = pp.transform_one(
        make_event("e2", features={**make_event("e2").features, "risk_score": 9999.0, "severity": "critical"})
    )
    assert pp.numeric_max["risk_score"] == 0.0  # fit() only ever saw train's single 0.0 value
    assert val_row["risk_score"] == 0.0  # span is 0 -> defined as 0.0, not a divide-by-zero crash


def test_serialization_round_trips_exactly():
    train = [
        make_event("e1", features={**make_event("e1").features, "risk_score": 10.0, "severity": "low"}),
        make_event("e2", features={**make_event("e2").features, "risk_score": 90.0, "severity": "high"}),
    ]
    pp = Preprocessor().fit(train)
    restored = Preprocessor.from_dict(pp.to_dict())
    probe = make_event("e3", features={**make_event("e3").features, "risk_score": 55.0, "severity": "high"})
    assert pp.transform_one(probe) == restored.transform_one(probe)


def test_save_and_load_round_trip_via_file(tmp_path):
    train = [make_event("e1", features={**make_event("e1").features, "risk_score": 5.0})]
    pp = Preprocessor().fit(train)
    path = tmp_path / "preprocessor.json"
    pp.save(path)
    loaded = Preprocessor.load(path)
    assert loaded.numeric_min == pp.numeric_min
    assert loaded.numeric_max == pp.numeric_max
    assert loaded.categorical_vocab == pp.categorical_vocab
