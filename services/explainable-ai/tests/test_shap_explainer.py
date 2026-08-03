from __future__ import annotations

import numpy as np

from explainable_ai.features import FEATURE_SCHEMA
from explainable_ai.model_loader import load_model
from explainable_ai.shap_explainer import compute_shap_contributions


def test_shap_contributions_random_forest_binary(trained_models_dir, sample_feature_vector):
    loaded = load_model(trained_models_dir, "log_classifier")
    predicted_idx = int(np.argmax(loaded.estimator.predict_proba(sample_feature_vector.reshape(1, -1))[0]))

    contributions = compute_shap_contributions(loaded, sample_feature_vector, predicted_idx)

    assert len(contributions) == len(FEATURE_SCHEMA)
    names = {c.feature_name for c in contributions}
    assert names == set(FEATURE_SCHEMA)
    for c in contributions:
        assert c.direction == ("increased_risk" if c.contribution > 0 else "decreased_risk")
    # Sorted by |contribution| descending.
    magnitudes = [abs(c.contribution) for c in contributions]
    assert magnitudes == sorted(magnitudes, reverse=True)


def test_shap_contributions_xgboost_multiclass(trained_models_dir, sample_feature_vector):
    loaded = load_model(trained_models_dir, "threat_classifier")
    predicted_idx = int(np.argmax(loaded.estimator.predict_proba(sample_feature_vector.reshape(1, -1))[0]))

    contributions = compute_shap_contributions(loaded, sample_feature_vector, predicted_idx)

    assert len(contributions) == len(FEATURE_SCHEMA)
    assert {c.feature_name for c in contributions} == set(FEATURE_SCHEMA)


def test_shap_contribution_values_are_feature_vector_values(trained_models_dir, sample_feature_vector):
    loaded = load_model(trained_models_dir, "log_classifier")
    contributions = compute_shap_contributions(loaded, sample_feature_vector, 0)
    by_name = {c.feature_name: c.value for c in contributions}
    for i, name in enumerate(FEATURE_SCHEMA):
        assert by_name[name] == float(sample_feature_vector[i])


def test_shap_class_row_selector_handles_legacy_list_shape():
    from explainable_ai.shap_explainer import _select_class_row

    raw = [np.array([[1.0, 2.0, 3.0]]), np.array([[4.0, 5.0, 6.0]])]
    row = _select_class_row(raw, predicted_class_index=1)
    assert row.tolist() == [4.0, 5.0, 6.0]


def test_shap_class_row_selector_handles_modern_3d_shape():
    from explainable_ai.shap_explainer import _select_class_row

    raw = np.zeros((1, 3, 2))
    raw[0, :, 1] = [7.0, 8.0, 9.0]
    row = _select_class_row(raw, predicted_class_index=1)
    assert row.tolist() == [7.0, 8.0, 9.0]


def test_shap_class_row_selector_handles_binary_2d_shape():
    from explainable_ai.shap_explainer import _select_class_row

    raw = np.array([[1.0, 2.0, 3.0]])
    row = _select_class_row(raw, predicted_class_index=0)
    assert row.tolist() == [1.0, 2.0, 3.0]
