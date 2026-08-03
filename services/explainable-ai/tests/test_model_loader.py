from __future__ import annotations

import pytest

from explainable_ai.model_loader import ModelNotFoundError, load_model, model_available


def test_model_available_true_for_real_artifacts(trained_models_dir):
    assert model_available(trained_models_dir, "log_classifier") is True
    assert model_available(trained_models_dir, "threat_classifier") is True


def test_model_available_false_for_missing_artifact(tmp_path):
    assert model_available(tmp_path, "log_classifier") is False


def test_model_available_false_for_unknown_name(trained_models_dir):
    assert model_available(trained_models_dir, "nonexistent_model") is False


def test_load_model_random_forest(trained_models_dir):
    loaded = load_model(trained_models_dir, "log_classifier")
    assert loaded.name == "log_classifier"
    assert loaded.model_type == "random_forest"
    assert loaded.label_encoder is None
    assert hasattr(loaded.estimator, "predict_proba")


def test_load_model_xgboost_has_label_encoder(trained_models_dir):
    loaded = load_model(trained_models_dir, "threat_classifier")
    assert loaded.model_type == "xgboost"
    assert loaded.label_encoder is not None
    assert list(loaded.label_encoder.classes_)


def test_load_model_raises_for_missing_artifact(tmp_path):
    with pytest.raises(ModelNotFoundError):
        load_model(tmp_path, "log_classifier")


def test_load_model_raises_for_unknown_name(trained_models_dir):
    with pytest.raises(ValueError):
        load_model(trained_models_dir, "nonexistent_model")
