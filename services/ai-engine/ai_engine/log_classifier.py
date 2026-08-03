"""Log Classification — Random Forest triage: is this event noise or notable?

Why this capability exists, concretely: a live run of Phase 2→3 on this
project's own development machine (see the normalization engine's README)
produced 961 "system" events out of 982 total in an 8-second window — over
97% volume from `log stream` chatter with no security relevance. A human
analyst, or any downstream system, drowns in that ratio. Log Classification
is the volume-reduction layer: a fast, cheap first pass that separates
"routine" from "worth a closer look," before Threat Classification, the
detection engine, or an analyst ever has to read the event.

Why Random Forest, specifically, for this task:

- **Robust to the feature set's mixed types with minimal tuning**:
  `extract_event_features()` mixes one-hot source flags, counts, ratios,
  and a raw string-entropy score — very different distributions and
  scales in one vector. Random Forest's splits are threshold-per-feature,
  so it doesn't care that `cmdline_entropy` ranges over a few units while
  `description_length` ranges over hundreds — no scaling/normalization
  step required, unlike distance-based or linear models.
- **Resistant to overfitting on a small, weakly-labeled training set**:
  this model's labels come from Phase 3's own risk_score/severity/mitre
  signals as a proxy for "notable" (see `training.py`) — a noisier label
  source than real analyst judgment. Bagging (each tree sees a bootstrap
  sample and a feature subset) is specifically the mechanism that keeps a
  forest from memorizing noise in a training set like that, which is why
  it's the safer choice here over a single decision tree or a model with
  more free parameters to overfit with.
- **Feature importances for free**: `feature_importances_` gives a
  ranked list of which signals actually drove the noise/notable split —
  valuable both for debugging ("why did the model call this notable?")
  and for validating that the model learned something sensible (e.g.
  `mitre_count` and `risk_score` should dominate, not `hour_sin`) rather
  than trusting it as a black box.
"""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from .features import FEATURE_SCHEMA, to_vector

LABELS = ("noise", "notable")


class LogClassifier:
    def __init__(self, n_estimators: int = 200, max_depth: int = 12, random_state: int = 42):
        self.model = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            class_weight="balanced",
            random_state=random_state,
        )
        self._fitted = False

    def fit(self, feature_dicts: list[dict[str, float]], labels: list[str]) -> None:
        if len(feature_dicts) != len(labels):
            raise ValueError("feature_dicts and labels must be the same length")
        X = np.array([to_vector(f) for f in feature_dicts])
        self.model.fit(X, labels)
        self._fitted = True

    def predict(self, features: dict[str, float]) -> tuple[str, float]:
        """Returns (label, confidence in [0,1])."""
        if not self._fitted:
            raise RuntimeError("LogClassifier.fit() must be called before predict()")
        X = to_vector(features).reshape(1, -1)
        label = self.model.predict(X)[0]
        proba = self.model.predict_proba(X)[0]
        confidence = float(max(proba))
        return label, confidence

    def feature_importances(self) -> dict[str, float]:
        if not self._fitted:
            raise RuntimeError("LogClassifier.fit() must be called before feature_importances()")
        return dict(zip(FEATURE_SCHEMA, self.model.feature_importances_.tolist()))

    def save(self, path: str | Path) -> None:
        joblib.dump({"model": self.model, "fitted": self._fitted}, path)

    @classmethod
    def load(cls, path: str | Path) -> "LogClassifier":
        payload = joblib.load(path)
        instance = cls()
        instance.model = payload["model"]
        instance._fitted = payload["fitted"]
        return instance
