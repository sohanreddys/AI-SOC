"""Threat Classification — XGBoost, an ML second opinion alongside Phase 4's rules.

What this adds beyond Phase 4's rule engine: Phase 4's `RuleEngine` already
assigns a deterministic category to any event that matches one of its
hand-written patterns (a `curl | bash` pipe, a LaunchAgents write). Those
patterns are precise but brittle — they only catch the exact shapes their
author thought to write. `ThreatClassifier` is trained *using those same
rule matches as weak labels* (see `training.py`), so it learns the
statistical pattern behind each category — not just the exact regex — and
can flag an event as resembling `reverse_shell` or `persistence` even when
no rule fired for it. It's a complement to Phase 4, not a replacement: this
model's job is to widen recall past what a fixed rule set can enumerate,
at the cost of being probabilistic instead of deterministic.

Why XGBoost, specifically, over the Random Forest used for Log
Classification:

- **Gradient boosting handles class imbalance and inter-class structure
  better than bagging, here specifically because the label distribution
  is heavily skewed**: the overwhelming majority of events are `benign`
  (no rule fired), with the ten attack categories each rare by comparison,
  and rare relative to each other too (persistence writes vastly
  outnumber reverse-shell binaries on any real capture). Boosting builds
  each tree to correct the *errors* of the ensemble so far, which
  concentrates model capacity on the hard, minority classes in a way
  bagging's independent-trees-averaged approach doesn't; combined with
  `sample_weight` this handles the "the categories aren't just imbalanced
  vs. benign, they're imbalanced against each other" problem `training.py`
  actually has to solve.
- **Calibrated-enough probabilities for ranking, not just a label**: this
  model's output (`predict_proba`) is used to rank "how confident is this
  ML opinion" so a low-confidence disagreement with Phase 4 can be treated
  differently from a high-confidence one (see `pipeline.py`). Gradient
  boosted trees with a softmax/log-loss objective produce better-behaved
  probability estimates for this kind of ranking than plain bagged-vote
  fractions.
- **Built-in L1/L2 regularization**: with only as much weakly-labeled
  training data as this project's own captured traffic and Phase 4's
  rules can generate, overfitting on the minority attack classes is a
  real risk. XGBoost's regularization terms are a direct lever against
  that, on top of the usual `max_depth`/`n_estimators` controls.
"""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import xgboost as xgb
from sklearn.preprocessing import LabelEncoder

from .features import FEATURE_SCHEMA, to_vector


class ThreatClassifier:
    def __init__(self, n_estimators: int = 200, max_depth: int = 6, learning_rate: float = 0.1, random_state: int = 42):
        # objective/eval_metric are deliberately left unset — XGBClassifier
        # auto-selects (and, critically, auto-sets num_class) based on how
        # many distinct classes actually show up at fit() time. Hardcoding
        # "multi:softprob" broke on any training run with fewer than three
        # classes present (verified: XGBoost raised "num_class should be
        # greater equal to 1" when only two labels appeared) — a real
        # scenario here, since a weak-labeled training set only contains
        # whichever categories the captured data or synthetic scenario
        # actually exercised, not a guaranteed full set of eleven.
        self.model = xgb.XGBClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            learning_rate=learning_rate,
            random_state=random_state,
        )
        self.label_encoder = LabelEncoder()
        self._fitted = False

    def fit(self, feature_dicts: list[dict[str, float]], labels: list[str]) -> None:
        if len(feature_dicts) != len(labels):
            raise ValueError("feature_dicts and labels must be the same length")
        X = np.array([to_vector(f) for f in feature_dicts])
        y = self.label_encoder.fit_transform(labels)

        # Balanced sample weights (sklearn's "balanced" formula: n_samples /
        # (n_classes * count[class])), not raw 1/count: XGBoost's default
        # min_child_weight=1 is a threshold on the *sum* of instance weights
        # in a leaf, not a sample count. Raw inverse-frequency weights sum to
        # exactly 1.0 across an entire class, so almost any split immediately
        # drops a leaf's weight-sum below that threshold and gets pruned —
        # the model silently stops learning (verified: it degenerated to
        # predicting the same probability for every class). The balanced
        # formula keeps per-class weight sums of order n_samples, so the
        # minority-class up-weighting this is here for actually survives
        # tree construction instead of being pruned away by it.
        counts = np.bincount(y)
        n_classes = len(counts)
        n_samples = len(y)
        sample_weight = np.array([n_samples / (n_classes * counts[label]) for label in y])

        self.model.fit(X, y, sample_weight=sample_weight)
        self._fitted = True

    def predict(self, features: dict[str, float]) -> tuple[str, float]:
        """Returns (predicted_category, confidence in [0,1])."""
        if not self._fitted:
            raise RuntimeError("ThreatClassifier.fit() must be called before predict()")
        X = to_vector(features).reshape(1, -1)
        proba = self.model.predict_proba(X)[0]
        best_idx = int(np.argmax(proba))
        label = self.label_encoder.inverse_transform([best_idx])[0]
        return label, float(proba[best_idx])

    def feature_importances(self) -> dict[str, float]:
        if not self._fitted:
            raise RuntimeError("ThreatClassifier.fit() must be called before feature_importances()")
        return dict(zip(FEATURE_SCHEMA, self.model.feature_importances_.tolist()))

    def save(self, path: str | Path) -> None:
        joblib.dump(
            {"model": self.model, "label_encoder": self.label_encoder, "fitted": self._fitted}, path
        )

    @classmethod
    def load(cls, path: str | Path) -> "ThreatClassifier":
        payload = joblib.load(path)
        instance = cls()
        instance.model = payload["model"]
        instance.label_encoder = payload["label_encoder"]
        instance._fitted = payload["fitted"]
        return instance
