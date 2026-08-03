"""Anomaly Detection — Isolation Forest over per-host behavioral windows.

Why Isolation Forest, specifically, for this task:

- **Unsupervised by construction, and this is the one capability that must
  be**: every other classical model in this engine (`log_classifier.py`,
  `threat_classifier.py`, `false_positive_reducer.py`) is trained with
  weak-supervision labels bootstrapped from Phase 4's rule engine or
  analyst feedback (see `training.py`). Anomaly detection exists
  specifically to catch what those labels *can't* name — a slow, novel, or
  distributed pattern no existing rule describes. A supervised model can
  only ever recognize categories someone thought to label; Isolation
  Forest needs no labels at all, so it can flag "this host's behavior this
  hour looks nothing like its own history" without that pattern needing a
  name in advance.
- **Isolation, not distance or density, as the anomaly signal**: Isolation
  Forest's mechanism is to randomly partition the feature space and count
  how few splits it takes to isolate a point — outliers isolate fast
  because they sit apart from the dense normal cluster. That property
  degrades gracefully in the mixed count/ratio/byte-scale feature space
  `HostWindowAggregator` produces (distinct ports, byte totals, off-hours
  ratios — all very different scales), where a distance-based method like
  k-NN or a density method like DBSCAN would need per-feature scaling
  tuned by hand to behave sensibly. Isolation Forest's splits are
  scale-invariant per feature by construction.
- **O(n log n) training, O(log n) scoring**: this runs continuously over a
  live windowed stream (see `pipeline.py`), re-fit periodically as new
  windows accumulate. A model that's cheap to retrain is what makes
  "retrain nightly on the last N days of behavior" an operationally
  realistic policy rather than a one-time offline exercise.

Trained directly on real captured behavioral windows (`HostWindowAggregator`
output) — no weak-supervision labeling step needed here, unlike the other
three classical models, precisely because this one doesn't need labels.
"""

from __future__ import annotations

import logging
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from .features import WINDOW_FEATURE_SCHEMA

logger = logging.getLogger("ai_engine.anomaly")


class AnomalyDetector:
    def __init__(self, contamination: str | float = "auto", n_estimators: int = 150, random_state: int = 42):
        self.model = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=random_state,
        )
        self._fitted = False

    def fit(self, window_features: list[dict[str, float]]) -> None:
        if len(window_features) < 10:
            raise ValueError(
                f"need at least 10 behavioral windows to fit a meaningful Isolation Forest, got {len(window_features)}"
            )
        X = self._to_matrix(window_features)
        self.model.fit(X)
        self._fitted = True

    def score(self, features: dict[str, float]) -> tuple[float, bool]:
        """Returns (anomaly_score in [0,100], is_anomaly).

        `decision_function` is negative for outliers, positive for
        inliers, roughly in [-0.5, 0.5]. Flipping sign and rescaling to
        0-100 gives every consumer of this score (the pipeline, tests, an
        eventual dashboard) one consistent, bounded number to reason about
        — the same design choice made for `risk_score` throughout this
        project, applied here to a fundamentally different underlying
        statistic.
        """
        if not self._fitted:
            raise RuntimeError("AnomalyDetector.fit() must be called before score()")
        X = self._to_matrix([features])
        raw = self.model.decision_function(X)[0]
        is_anomaly = bool(self.model.predict(X)[0] == -1)
        score = max(0.0, min(100.0, (0.5 - raw) * 100))
        return score, is_anomaly

    @staticmethod
    def _to_matrix(window_features: list[dict[str, float]]) -> np.ndarray:
        return np.array(
            [[wf.get(name, 0.0) for name in WINDOW_FEATURE_SCHEMA] for wf in window_features],
            dtype=float,
        )

    def save(self, path: str | Path) -> None:
        joblib.dump({"model": self.model, "fitted": self._fitted}, path)

    @classmethod
    def load(cls, path: str | Path) -> "AnomalyDetector":
        payload = joblib.load(path)
        instance = cls()
        instance.model = payload["model"]
        instance._fitted = payload["fitted"]
        return instance
