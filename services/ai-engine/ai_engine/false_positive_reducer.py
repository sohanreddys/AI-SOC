"""False Positive Reduction — a second XGBoost model, over Detections, not Events.

Design decision — a distinct model from `ThreatClassifier`, not the same
instance reused: both are XGBoost classifiers, but they operate on
different objects for a reason. `ThreatClassifier` asks "what does this raw
*event* look like" before any detection exists. `FalsePositiveReducer` asks
"given that Phase 4 already fired a *detection*, was it right" — its
features describe the detection itself (which category, which engine, how
much evidence, how confident the MITRE mapping was), not the underlying
event. Sharing one model across two different feature spaces and two
different questions would mean one of them silently getting the wrong
schema; two small classifiers, each answering one question, is clearer
and just as cheap to maintain given they already share the same
`XGBClassifier` construction pattern.

Why XGBoost here specifically, same as `ThreatClassifier`: this is
architecturally the same problem shape (tabular classification with a
skewed label distribution — most detections in a healthy pipeline are true
positives, false positives are the minority the analyst actually wants
surfaced) so the same reasoning applies: boosting concentrates capacity on
the harder, rarer class, and produces a probability rather than a bare
label — which matters here specifically, because the output isn't "drop
this detection," it's "how much should this detection's priority be
discounted," i.e. a continuous input to ranking, not a hard filter (see
`pipeline.py`'s "downrank, never silently discard" policy below).

Training labels come from **analyst feedback**, not weak supervision from
Phase 4's own rules (unlike `ThreatClassifier`, which legitimately can
bootstrap from the rule engine that generated its labels). Using Phase 4's
rules to both create a detection *and* judge whether it's a false positive
would be circular — the rules can't grade their own homework. Real
feedback (an analyst marking a past detection as a false positive) doesn't
exist yet in this project, so `training.py` seeds a small, explicitly
synthetic dataset to make the pipeline runnable end-to-end — see that
module's docstring for why that's an honest placeholder, not a substitute
for real feedback.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import xgboost as xgb

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_MITRE_CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}

_CATEGORIES = [
    "port_scanning", "persistence", "credential_attack", "data_exfiltration",
    "suspicious_download", "malware_behavior", "reverse_shell", "dns_tunneling",
    "privilege_escalation", "lateral_movement",
]

DETECTION_FEATURE_SCHEMA: list[str] = [
    "severity_rank",
    "risk_score",
    "mitre_count",
    "mitre_max_confidence",
    "is_behavior_engine",
    "evidence_count",
    "has_user",
    "hour_sin",
    "hour_cos",
    "is_off_hours",
    *[f"category_{c}" for c in _CATEGORIES],
]


def extract_detection_features(detection: dict[str, Any]) -> dict[str, float]:
    import math

    mitre = detection.get("mitre_mapping") or []
    confidences = [_MITRE_CONFIDENCE_RANK.get(m.get("confidence"), 0) for m in mitre]

    hour = 12
    ts = detection.get("timestamp")
    if ts:
        try:
            hour = datetime.fromisoformat(ts.replace("Z", "+00:00")).hour
        except ValueError:
            pass

    features = {
        "severity_rank": float(_SEVERITY_RANK.get(detection.get("severity"), 0)),
        "risk_score": float(detection.get("risk_score") or 0),
        "mitre_count": float(len(mitre)),
        "mitre_max_confidence": float(max(confidences) if confidences else 0),
        "is_behavior_engine": float(detection.get("engine") == "behavior"),
        "evidence_count": float(len(detection.get("evidence") or [])),
        "has_user": float(bool(detection.get("user"))),
        "hour_sin": math.sin(2 * math.pi * hour / 24),
        "hour_cos": math.cos(2 * math.pi * hour / 24),
        "is_off_hours": float(hour < 6 or hour >= 22),
    }
    category = detection.get("category")
    for c in _CATEGORIES:
        features[f"category_{c}"] = float(category == c)
    return features


def _to_vector(features: dict[str, float]) -> np.ndarray:
    return np.array([features.get(name, 0.0) for name in DETECTION_FEATURE_SCHEMA], dtype=float)


class FalsePositiveReducer:
    def __init__(self, n_estimators: int = 150, max_depth: int = 5, learning_rate: float = 0.1, random_state: int = 42):
        self.model = xgb.XGBClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            learning_rate=learning_rate,
            objective="binary:logistic",
            eval_metric="logloss",
            random_state=random_state,
        )
        self._fitted = False

    def fit(self, feature_dicts: list[dict[str, float]], labels: list[str]) -> None:
        """`labels` entries must be 'true_positive' or 'false_positive'."""
        if len(feature_dicts) != len(labels):
            raise ValueError("feature_dicts and labels must be the same length")
        X = np.array([_to_vector(f) for f in feature_dicts])
        y = np.array([1 if label == "false_positive" else 0 for label in labels])

        positives = max(int(y.sum()), 1)
        negatives = max(int(len(y) - y.sum()), 1)
        self.model.set_params(scale_pos_weight=negatives / positives)
        self.model.fit(X, y)
        self._fitted = True

    def predict_fp_probability(self, detection: dict[str, Any]) -> float:
        if not self._fitted:
            raise RuntimeError("FalsePositiveReducer.fit() must be called before predict_fp_probability()")
        features = extract_detection_features(detection)
        X = _to_vector(features).reshape(1, -1)
        return float(self.model.predict_proba(X)[0][1])

    def save(self, path: str | Path) -> None:
        joblib.dump({"model": self.model, "fitted": self._fitted}, path)

    @classmethod
    def load(cls, path: str | Path) -> "FalsePositiveReducer":
        payload = joblib.load(path)
        instance = cls()
        instance.model = payload["model"]
        instance._fitted = payload["fitted"]
        return instance
