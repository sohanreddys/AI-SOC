"""Loads the raw sklearn/XGBoost model objects out of `ai-engine`'s
`.joblib` artifacts -- not `ai-engine`'s `LogClassifier`/`ThreatClassifier`
wrapper classes, just the fitted estimator inside them.

Design decision — read the joblib payload directly instead of importing
`ai_engine.log_classifier.LogClassifier`: everything this service needs
from a trained model (the estimator object SHAP/decision-path extraction
walks) is the `payload["model"]` value those wrapper classes already
store; the wrapper classes themselves add `predict()`/`feature_importances()`
convenience methods this service doesn't need and re-derives its own
versions of anyway. Importing `ai_engine` wholesale would also mean
installing its heaviest dependency (`sentence-transformers`, which pulls
in `torch`) into this service purely to reach two attribute lookups --
a real, meaningful weight difference this service specifically avoids,
the same reasoning `ai-engine`'s own Dockerfile flags itself as "the
heaviest image in the project" over.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib


class ModelNotFoundError(FileNotFoundError):
    pass


@dataclass
class LoadedModel:
    name: str
    estimator: Any  # RandomForestClassifier | XGBClassifier
    #: XGBoost's fitted classes are integer-encoded; ThreatClassifier's
    #: joblib payload carries the LabelEncoder needed to turn a
    #: predicted/explained class index back into a real category name.
    #: None for LogClassifier (RandomForest predicts string labels
    #: directly, no encoder involved).
    label_encoder: Any | None
    model_type: str  # "random_forest" | "xgboost"


_ARTIFACT_FILENAMES = {
    "log_classifier": "log_classifier.joblib",
    "threat_classifier": "threat_classifier.joblib",
}


def load_model(models_dir: str | Path, model_name: str) -> LoadedModel:
    if model_name not in _ARTIFACT_FILENAMES:
        raise ValueError(f"unknown model_name {model_name!r}, expected one of {list(_ARTIFACT_FILENAMES)}")

    path = Path(models_dir) / _ARTIFACT_FILENAMES[model_name]
    if not path.exists():
        raise ModelNotFoundError(f"no trained artifact at {path} -- has `ai-engine train` been run yet?")

    payload = joblib.load(path)
    estimator = payload["model"]
    model_type = "xgboost" if model_name == "threat_classifier" else "random_forest"
    return LoadedModel(
        name=model_name,
        estimator=estimator,
        label_encoder=payload.get("label_encoder"),
        model_type=model_type,
    )


def model_available(models_dir: str | Path, model_name: str) -> bool:
    if model_name not in _ARTIFACT_FILENAMES:
        return False
    return (Path(models_dir) / _ARTIFACT_FILENAMES[model_name]).exists()
