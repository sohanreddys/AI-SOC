"""Real per-prediction SHAP attribution for `ai-engine`'s tree-ensemble
models, via `shap.TreeExplainer` -- the exact, fast (polynomial-time,
not sampling-based) SHAP method that exists specifically for tree
ensembles like `RandomForestClassifier` and `XGBClassifier`, not the
general-purpose `KernelExplainer` (which would need to sample the
feature space and be orders of magnitude slower for no accuracy gain on
a model type `TreeExplainer` already handles exactly).

Design decision — one row of SHAP values, for the specific predicted
class, not the whole per-class matrix: `TreeExplainer` on a multiclass
model returns one SHAP array per class (which feature pushed the score
*toward* class A vs. *toward* class B are different questions). An
alert's explanation only needs "why did the model predict what it
predicted," so this module always selects the SHAP row for the model's
own predicted class -- the same class `predict()` already returned to
the detection pipeline, not any other class the model considered and
rejected.
"""

from __future__ import annotations

import numpy as np
import shap

from .features import FEATURE_SCHEMA
from .model_loader import LoadedModel
from .models import FeatureContribution


def compute_shap_contributions(
    loaded_model: LoadedModel, feature_vector: np.ndarray, predicted_class_index: int
) -> list[FeatureContribution]:
    """Returns every feature's SHAP contribution toward the model's own
    predicted class, sorted by |contribution| descending -- the ranking
    "which features contributed most" actually needs.
    """
    explainer = shap.TreeExplainer(loaded_model.estimator)
    X = feature_vector.reshape(1, -1)

    raw = explainer.shap_values(X)
    row = _select_class_row(raw, predicted_class_index)

    contributions = [
        FeatureContribution(
            feature_name=name,
            value=float(feature_vector[i]),
            contribution=float(row[i]),
            direction="increased_risk" if row[i] > 0 else "decreased_risk",
        )
        for i, name in enumerate(FEATURE_SCHEMA)
    ]
    contributions.sort(key=lambda c: abs(c.contribution), reverse=True)
    return contributions


def _select_class_row(raw, predicted_class_index: int) -> np.ndarray:
    """`shap.TreeExplainer.shap_values()`'s return shape varies by SHAP
    version and model type -- newer shap (>=0.45) returns one array
    shaped (n_samples, n_features, n_classes) for multiclass models and
    (n_samples, n_features) for binary/regression; older versions
    return a list of per-class arrays instead. Both are handled
    explicitly here rather than assuming one shape and letting the
    other silently index into the wrong axis.
    """
    if isinstance(raw, list):
        # Legacy shape: list[n_classes] of (n_samples, n_features).
        class_index = min(predicted_class_index, len(raw) - 1)
        return np.asarray(raw[class_index])[0]

    arr = np.asarray(raw)
    if arr.ndim == 3:
        # (n_samples, n_features, n_classes)
        class_index = min(predicted_class_index, arr.shape[2] - 1)
        return arr[0, :, class_index]
    # (n_samples, n_features) -- binary classifier, one SHAP value per feature already.
    return arr[0]
