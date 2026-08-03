"""One unsupervised Isolation Forest per entity *type* (not per individual
entity) — the exact real precedent `ai-engine/ai_engine/anomaly.py`'s
`AnomalyDetector` already established for this project (a single global
model fit across every host's windows, not one model per host). Applied
here across all six entity types: one model trained on every USER's
feature windows, a separate one on every HOST's, etc. — each model learns
"what does a normal window look like for this entity type," which is the
real multivariate complement to `baseline.py`'s per-feature z-scores (a
window can be unremarkable on every single feature in isolation while
still being a multivariate outlier in combination -- the reason this
project already uses Isolation Forest instead of relying on per-feature
thresholds alone).

Design decision — the exact same scoring rescale ai-engine's own
`AnomalyDetector.score()` uses (`(0.5 - raw_decision_function) * 100`,
clamped to [0, 100]): not because this module imports that one (per-
service isolation), but because reusing the same convention means a
"score" means the same thing everywhere in this codebase, and an analyst
who has seen ai-engine's anomaly scores doesn't have to learn a second
scale for UEBA's.
"""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from .features import FEATURE_SCHEMAS
from .models import EntityType

MIN_TRAINING_WINDOWS = 10


class EntityAnomalyModel:
    def __init__(self, entity_type: EntityType, *, contamination: str | float = "auto", n_estimators: int = 150, random_state: int = 42) -> None:
        self.entity_type = entity_type
        self._feature_order = list(FEATURE_SCHEMAS[entity_type])
        self._model = IsolationForest(contamination=contamination, n_estimators=n_estimators, random_state=random_state)
        self._fitted = False

    @property
    def is_fitted(self) -> bool:
        return self._fitted

    def _vectorize(self, features: dict[str, float]) -> np.ndarray:
        return np.array([[features.get(name, 0.0) for name in self._feature_order]])

    def fit(self, feature_windows: list[dict[str, float]]) -> None:
        if len(feature_windows) < MIN_TRAINING_WINDOWS:
            raise ValueError(
                f"need at least {MIN_TRAINING_WINDOWS} feature windows to fit an Isolation Forest for "
                f"{self.entity_type.value}, got {len(feature_windows)}"
            )
        matrix = np.array([[fw.get(name, 0.0) for name in self._feature_order] for fw in feature_windows])
        self._model.fit(matrix)
        self._fitted = True

    def score(self, features: dict[str, float]) -> tuple[float, bool]:
        if not self._fitted:
            raise RuntimeError(f"Isolation Forest for {self.entity_type.value} is not fitted yet")
        vector = self._vectorize(features)
        raw = float(self._model.decision_function(vector)[0])
        score = max(0.0, min(100.0, (0.5 - raw) * 100.0))
        is_anomaly = bool(self._model.predict(vector)[0] == -1)
        return score, is_anomaly

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {"entity_type": self.entity_type.value, "feature_order": self._feature_order, "model": self._model, "fitted": self._fitted},
            path,
        )

    @classmethod
    def load(cls, path: str | Path) -> "EntityAnomalyModel":
        payload = joblib.load(Path(path))
        instance = cls(EntityType(payload["entity_type"]))
        instance._feature_order = payload["feature_order"]
        instance._model = payload["model"]
        instance._fitted = payload["fitted"]
        return instance
