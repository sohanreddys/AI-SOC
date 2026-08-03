from __future__ import annotations

import numpy as np

from explainable_ai.decision_path import extract_decision_path
from explainable_ai.model_loader import load_model


def test_random_forest_decision_path_has_steps_and_agreement(trained_models_dir, sample_feature_vector):
    loaded = load_model(trained_models_dir, "log_classifier")
    predicted_idx = int(np.argmax(loaded.estimator.predict_proba(sample_feature_vector.reshape(1, -1))[0]))

    result = extract_decision_path(loaded, sample_feature_vector, predicted_idx)

    assert result.tree_index == 0
    assert result.tree_agreement_pct is not None
    assert 0.0 <= result.tree_agreement_pct <= 100.0
    for step in result.steps:
        assert step.direction in ("<=", ">")
        assert step.node_samples > 0


def test_random_forest_decision_path_steps_are_consistent_with_thresholds(trained_models_dir, sample_feature_vector):
    loaded = load_model(trained_models_dir, "log_classifier")
    result = extract_decision_path(loaded, sample_feature_vector, 0)
    for step in result.steps:
        if step.direction == "<=":
            assert step.actual_value <= step.threshold
        else:
            assert step.actual_value > step.threshold


def test_xgboost_decision_path_has_no_agreement_concept(trained_models_dir, sample_feature_vector):
    loaded = load_model(trained_models_dir, "threat_classifier")
    predicted_idx = int(np.argmax(loaded.estimator.predict_proba(sample_feature_vector.reshape(1, -1))[0]))

    result = extract_decision_path(loaded, sample_feature_vector, predicted_idx)

    assert result.tree_agreement_pct is None
    for step in result.steps:
        assert step.direction in ("<", ">=")


def test_xgboost_decision_path_steps_are_consistent_with_thresholds(trained_models_dir, sample_feature_vector):
    loaded = load_model(trained_models_dir, "threat_classifier")
    result = extract_decision_path(loaded, sample_feature_vector, 0)
    for step in result.steps:
        if step.direction == "<":
            assert step.actual_value < step.threshold
        else:
            assert step.actual_value >= step.threshold
