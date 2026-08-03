from __future__ import annotations

from explainable_ai.feature_importance import global_importance, rank_combined
from explainable_ai.features import FEATURE_SCHEMA
from explainable_ai.model_loader import load_model
from explainable_ai.models import FeatureContribution
from explainable_ai.shap_explainer import compute_shap_contributions


def test_global_importance_covers_full_schema_and_sums_to_one(trained_models_dir):
    loaded = load_model(trained_models_dir, "log_classifier")
    importances = global_importance(loaded)
    assert set(importances) == set(FEATURE_SCHEMA)
    assert abs(sum(importances.values()) - 1.0) < 1e-6


def test_rank_combined_sorted_by_local_contribution(trained_models_dir, sample_feature_vector):
    loaded = load_model(trained_models_dir, "log_classifier")
    local = compute_shap_contributions(loaded, sample_feature_vector, 0)

    combined = rank_combined(loaded, local)

    assert len(combined) == len(FEATURE_SCHEMA)
    magnitudes = [abs(c.local_contribution) for c in combined]
    assert magnitudes == sorted(magnitudes, reverse=True)
    for row in combined:
        assert 0.0 <= row.global_importance <= 1.0


def test_rank_combined_defaults_missing_local_contribution_to_zero(trained_models_dir):
    loaded = load_model(trained_models_dir, "log_classifier")
    partial = [FeatureContribution(feature_name="severity_rank", value=3.0, contribution=5.0, direction="increased_risk")]

    combined = rank_combined(loaded, partial)

    by_name = {c.feature_name: c.local_contribution for c in combined}
    assert by_name["severity_rank"] == 5.0
    assert by_name["cmdline_length"] == 0.0
