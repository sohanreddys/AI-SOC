from __future__ import annotations

import random
import time
import uuid

import numpy as np
import pytest

from model_monitor.models import DeploymentStage, PredictionRecord
from model_monitor.pipeline import MonitoringService
from model_monitor.retraining import RetrainingTriggerEngine


@pytest.fixture
def service(registry, store):
    registry.register_version("threat_classifier", "/models/v1.joblib", {"f1": 0.9})
    registry.promote("threat_classifier", 1, DeploymentStage.PRODUCTION)
    return MonitoringService(registry, store)


def _record(model="threat_classifier", version=1, label="benign", conf=0.5, features=None, ts=None):
    return PredictionRecord(
        model_name=model, version=version, prediction_id=str(uuid.uuid4()), predicted_label=label,
        confidence=conf, stage=DeploymentStage.PRODUCTION, features=features or {"risk": 50.0},
        timestamp=ts or time.time(),
    )


def test_compute_metrics_returns_none_without_labeled_data(service):
    now = time.time()
    service.record_prediction(_record(ts=now))  # no ground truth recorded
    result = service.compute_metrics("threat_classifier", 1, positive_label="malicious", since=now - 10)
    assert result is None


def test_compute_metrics_matches_known_confusion_matrix(service):
    now = time.time()
    scenarios = [("mal", "mal"), ("mal", "mal"), ("mal", "benign"), ("benign", "mal"),
                 ("benign", "benign"), ("benign", "benign"), ("benign", "benign")]
    for true, pred in scenarios:
        rec = _record(label=pred, conf=0.7, ts=now)
        service.record_prediction(rec)
        service.record_ground_truth(rec.prediction_id, true)

    snapshot = service.compute_metrics("threat_classifier", 1, positive_label="mal", since=now - 10)
    assert snapshot.n_samples == 7
    assert snapshot.precision == pytest.approx(2 / 3)
    assert snapshot.recall == pytest.approx(2 / 3)


def test_compute_confidence_distribution_reflects_recorded_predictions(service):
    now = time.time()
    for conf in [0.1, 0.9, 0.9, 0.9]:
        service.record_prediction(_record(conf=conf, ts=now))
    dist = service.compute_confidence_distribution("threat_classifier", 1, since=now - 10)
    assert dist["n_samples"] == 4
    assert dist["bin_counts"][-1] == 3


def test_check_all_drift_detects_real_feature_and_confidence_shift(service):
    np.random.seed(3)
    now = time.time()
    for _ in range(150):
        service.record_prediction(_record(
            conf=float(np.random.normal(0.3, 0.05)), features={"risk": float(np.random.normal(20, 5))}, ts=now - 1000,
        ))
    for _ in range(150):
        service.record_prediction(_record(
            conf=float(np.random.normal(0.85, 0.05)), features={"risk": float(np.random.normal(90, 5))}, ts=now,
        ))

    reports = service.check_all_drift("threat_classifier", 1, reference_since=now - 1500, reference_until=now - 500, current_since=now - 500)
    types_drifting = {r.drift_type.value: r.is_drifting for r in reports}
    assert types_drifting["data"] is True
    assert types_drifting["prediction"] is True


def test_check_all_drift_returns_empty_without_enough_history(service):
    reports = service.check_all_drift("threat_classifier", 1, reference_since=0, reference_until=1, current_since=2)
    assert reports == []


def test_evaluate_retraining_uses_most_recent_snapshot(registry, store):
    registry.register_version("m", "/a", {"f1": 0.9})
    registry.promote("m", 1, DeploymentStage.PRODUCTION)
    triggered = []
    engine = RetrainingTriggerEngine(min_f1=0.7, on_trigger=lambda n, v, r: triggered.append((n, v, r)))
    service = MonitoringService(registry, store, engine)

    now = time.time()
    random.seed(5)
    for i in range(50):
        true = "malicious" if i % 2 == 0 else "benign"
        pred = true if random.random() < 0.5 else ("benign" if true == "malicious" else "malicious")
        rec = PredictionRecord("m", 1, str(uuid.uuid4()), pred, 0.6, DeploymentStage.PRODUCTION, {"x": 1.0}, timestamp=now)
        service.record_prediction(rec)
        service.record_ground_truth(rec.prediction_id, true)

    service.compute_metrics("m", 1, positive_label="malicious", since=now - 10)
    decision = service.evaluate_retraining("m", 1)
    assert decision.triggered is True
    assert len(triggered) == 1
