"""Weak-supervision training data generation and the train-all entry point.

The problem every supervised model in this engine faces: there is no
analyst-labeled corpus for this project. `LogClassifier` and
`ThreatClassifier` solve it with **weak supervision** — deriving training
labels from a signal that already exists, rather than from human review.
This is standard practice for cold-starting a supervised model in a new
pipeline (the same reasoning Phase 3's `mitre.py` used to justify its own
heuristics), and both label sources here are legitimate, not arbitrary:

- `LogClassifier`'s "notable" label comes from Phase 3's own risk_score and
  MITRE mapping — signal the normalization engine already computed from
  each event's content.
- `ThreatClassifier`'s category label comes from actually **running Phase
  4's `RuleEngine`** against each event and using whichever rule fired (or
  "benign" if none did) as the label. This is the one place in the whole
  AI-SOC project where a training script imports another service's code
  directly (see `_load_rule_engine()` below) — a deliberate, narrow
  exception to the service-independence principle every *live* service
  in this pipeline follows (collection, normalization, detection, and this
  engine's own `pipeline.py` all duplicate small utilities rather than
  cross-import). Training is offline tooling, not a live service boundary:
  it runs once, out of band, and re-implementing Phase 4's exact rule
  logic here — instead of importing the real thing — would just create a
  second copy of those rules that silently drifts out of sync with the
  ones actually protecting the pipeline.

`FalsePositiveReducer` cannot be weakly supervised the same way — Phase 4's
rules can't grade whether their own output was a false positive without
being circular. Its labels are meant to come from real analyst feedback
(an analyst marking a past detection "not a real threat" — the same
`alerts.status` field the Phase 0 architecture already scopes for this).
That feedback loop doesn't exist yet in this project, so
`generate_seed_fp_feedback()` produces a small, explicitly **synthetic**
dataset from a documented heuristic — clearly labeled as a bootstrap
placeholder in every place it's used, never presented as real ground truth.
"""

from __future__ import annotations

import logging
import random
import sys
from pathlib import Path
from typing import Any

from .anomaly import AnomalyDetector
from .false_positive_reducer import FalsePositiveReducer, extract_detection_features
from .features import HostWindowAggregator, extract_event_features
from .log_classifier import LogClassifier
from .threat_classifier import ThreatClassifier

logger = logging.getLogger("ai_engine.training")

NOTABLE_RISK_THRESHOLD = 40

_DETECTION_ENGINE_ROOT = Path(__file__).resolve().parents[2] / "threat-detection-engine"


def _load_rule_engine():
    if str(_DETECTION_ENGINE_ROOT) not in sys.path:
        sys.path.insert(0, str(_DETECTION_ENGINE_ROOT))
    from detection.rule_engine import RuleEngine
    from detection.rules import ALL_RULES

    return RuleEngine(ALL_RULES)


def label_log_classification(events: list[dict[str, Any]]) -> list[str]:
    labels = []
    for event in events:
        notable = (event.get("risk_score") or 0) >= NOTABLE_RISK_THRESHOLD or bool(event.get("mitre_mapping"))
        labels.append("notable" if notable else "noise")
    return labels


def label_threat_classification(events: list[dict[str, Any]]) -> list[str]:
    engine = _load_rule_engine()
    labels = []
    for event in events:
        detections = engine.evaluate(event)
        labels.append(detections[0].category if detections else "benign")
    return labels


def generate_seed_fp_feedback(detections: list[dict[str, Any]], seed: int = 42) -> list[str]:
    """Synthetic true_positive/false_positive labels for bootstrap training only.

    The heuristic below is deliberately independent of `risk_score` alone
    (which the model could otherwise learn to trivially echo back) — it
    combines evidence count and MITRE confidence with randomness, so the
    resulting labels are noisy in the way real analyst judgment is noisy,
    not a clean function of one existing field. This is documentation, not
    a claim of realism: swap this function's output for real
    `alerts.status` feedback the moment any exists.
    """
    rng = random.Random(seed)
    labels = []
    for detection in detections:
        risk = detection.get("risk_score") or 0
        evidence_count = len(detection.get("evidence") or [])
        mitre = detection.get("mitre_mapping") or []
        has_high_confidence = any(m.get("confidence") == "high" for m in mitre)

        p_true_positive = 0.5
        if risk >= 80:
            p_true_positive += 0.35
        elif risk < 40:
            p_true_positive -= 0.30
        if evidence_count >= 3:
            p_true_positive += 0.15
        if has_high_confidence:
            p_true_positive += 0.10
        p_true_positive = max(0.02, min(0.98, p_true_positive))

        labels.append("true_positive" if rng.random() < p_true_positive else "false_positive")
    return labels


def build_window_features(events: list[dict[str, Any]], window_seconds: float = 300.0) -> list[dict[str, float]]:
    aggregator = HostWindowAggregator(window_seconds=window_seconds)
    windows: list[dict[str, float]] = []
    for event in events:
        closed = aggregator.observe(event)
        if closed is not None:
            windows.append(closed[1])
    for _, features in aggregator.flush_all():
        windows.append(features)
    return windows


def train_all(
    events: list[dict[str, Any]],
    detections: list[dict[str, Any]],
    output_dir: str | Path,
) -> dict[str, Any]:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    summary: dict[str, Any] = {}

    # --- Log Classification (Random Forest) ---------------------------------
    # Guarded the same way anomaly detection and FP reduction already are
    # below: a caller retraining just one model (e.g. only fresh detections
    # for the FP reducer, no new events) is a legitimate use of this
    # function, not a misuse — scikit-learn's fit() has no graceful empty-
    # input path of its own, so this function needs one.
    log_features = [extract_event_features(e) for e in events]
    if events:
        log_labels = label_log_classification(events)
        log_classifier = LogClassifier()
        log_classifier.fit(log_features, log_labels)
        log_classifier.save(output_dir / "log_classifier.joblib")
        summary["log_classifier"] = {"n_samples": len(events), "label_counts": _counts(log_labels)}
    else:
        logger.warning("no events provided — skipping LogClassifier training")
        summary["log_classifier"] = {"n_samples": 0, "trained": False}

    # --- Threat Classification (XGBoost, weak-labeled by Phase 4's rules) ---
    if events:
        threat_labels = label_threat_classification(events)
        threat_classifier = ThreatClassifier()
        threat_classifier.fit(log_features, threat_labels)
        threat_classifier.save(output_dir / "threat_classifier.joblib")
        summary["threat_classifier"] = {"n_samples": len(events), "label_counts": _counts(threat_labels)}
    else:
        logger.warning("no events provided — skipping ThreatClassifier training")
        summary["threat_classifier"] = {"n_samples": 0, "trained": False}

    # --- Anomaly Detection (Isolation Forest, unsupervised) -----------------
    window_features = build_window_features(events)
    anomaly_summary: dict[str, Any] = {"n_windows": len(window_features)}
    if len(window_features) >= 10:
        detector = AnomalyDetector()
        detector.fit(window_features)
        detector.save(output_dir / "anomaly_detector.joblib")
        anomaly_summary["trained"] = True
    else:
        logger.warning(
            "only %d behavioral window(s) available (need >= 10) — skipping Isolation Forest training",
            len(window_features),
        )
        anomaly_summary["trained"] = False
    summary["anomaly_detector"] = anomaly_summary

    # --- False Positive Reduction (XGBoost, synthetic seed labels) ----------
    fp_summary: dict[str, Any] = {"n_samples": len(detections)}
    if detections:
        fp_labels = generate_seed_fp_feedback(detections)
        fp_features = [extract_detection_features(d) for d in detections]
        reducer = FalsePositiveReducer()
        reducer.fit(fp_features, fp_labels)
        reducer.save(output_dir / "false_positive_reducer.joblib")
        fp_summary["label_counts"] = _counts(fp_labels)
        fp_summary["trained"] = True
    else:
        logger.warning("no detections available — skipping FalsePositiveReducer training")
        fp_summary["trained"] = False
    summary["false_positive_reducer"] = fp_summary

    return summary


def _counts(labels: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for label in labels:
        counts[label] = counts.get(label, 0) + 1
    return counts
