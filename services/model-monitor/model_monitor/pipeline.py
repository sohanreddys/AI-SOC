"""MonitoringService — the orchestrator every caller (a live scoring
path, a scheduled evaluation job, the CLI) actually talks to. Ties
`registry.py` (what versions exist), `store.py` (prediction/metric/
drift history), `metrics.py`/`confidence.py`/`drift.py` (the actual
computations), and `retraining.py` (what happens when something's
wrong) into one object with a small, task-shaped API.
"""

from __future__ import annotations

import logging
import time

from .confidence import ConfidenceDistribution, compute_confidence_distribution
from .drift import detect_concept_drift, detect_data_drift, detect_prediction_drift
from .metrics import ClassificationMetrics, compute_classification_metrics
from .models import DeploymentStage, DriftReport, DriftType, MetricSnapshot, PredictionRecord
from .registry import ModelRegistry
from .retraining import RetrainingDecision, RetrainingTriggerEngine
from .store import MetricsStore

logger = logging.getLogger("model_monitor.pipeline")


class MonitoringService:
    def __init__(
        self,
        registry: ModelRegistry,
        store: MetricsStore,
        retraining_engine: RetrainingTriggerEngine | None = None,
    ) -> None:
        self.registry = registry
        self.store = store
        self.retraining_engine = retraining_engine or RetrainingTriggerEngine()

    def record_prediction(self, record: PredictionRecord) -> None:
        self.store.write_prediction(record)

    def record_ground_truth(self, prediction_id: str, true_label: str) -> bool:
        return self.store.update_ground_truth(prediction_id, true_label, labeled_at=time.time())

    def compute_metrics(
        self, model_name: str, version: int, positive_label: str, since: float, stage: DeploymentStage | None = None
    ) -> MetricSnapshot | None:
        """Computes a MetricSnapshot from every labeled prediction since
        `since`, persists it, and returns it. Returns None (not a
        snapshot full of zeros) when there's nothing labeled yet in the
        window -- an honest "no data," not a fabricated result."""
        labeled = self.store.get_labeled_predictions(model_name, version, since, stage=stage)
        if not labeled:
            return None

        y_true = [p.true_label for p in labeled]  # type: ignore[misc] -- filtered non-None by get_labeled_predictions
        y_pred = [p.predicted_label for p in labeled]
        y_scores = [p.confidence for p in labeled]

        result: ClassificationMetrics = compute_classification_metrics(y_true, y_pred, positive_label, y_scores)
        snapshot = MetricSnapshot(
            model_name=model_name, version=version, window_start=since, window_end=time.time(),
            n_samples=result["n_samples"], precision=result["precision"], recall=result["recall"],
            f1=result["f1"], roc_auc=result["roc_auc"], false_positive_rate=result["false_positive_rate"],
            false_negative_rate=result["false_negative_rate"],
        )
        self.store.write_metric_snapshot(snapshot)
        return snapshot

    def compute_confidence_distribution(
        self, model_name: str, version: int, since: float, stage: DeploymentStage | None = None
    ) -> ConfidenceDistribution:
        confidences = self.store.get_confidence_values(model_name, version, since, stage=stage)
        return compute_confidence_distribution(confidences)

    def check_all_drift(
        self, model_name: str, version: int, reference_since: float, reference_until: float, current_since: float
    ) -> list[DriftReport]:
        """Runs all three drift detectors and persists each report.
        `reference_since`/`reference_until` bound the baseline window
        (typically training-time or an early post-deployment window);
        `current_since` bounds the recent window being compared against
        it. Returns whichever reports could actually be computed --
        concept drift needs the model's training-time F1 as a baseline
        (see `_get_baseline_f1`), which isn't always available.
        """
        reports: list[DriftReport] = []

        reference_features = self.store.get_feature_values(model_name, version, reference_since)
        current_features = self.store.get_feature_values(model_name, version, current_since)
        if reference_features and current_features:
            data_report = detect_data_drift(model_name, version, reference_features, current_features)
            self.store.write_drift_report(data_report)
            reports.append(data_report)

        reference_confidences = self.store.get_confidence_values(model_name, version, reference_since)
        current_confidences = self.store.get_confidence_values(model_name, version, current_since)
        if reference_confidences and current_confidences:
            pred_report = detect_prediction_drift(model_name, version, reference_confidences, current_confidences)
            self.store.write_drift_report(pred_report)
            reports.append(pred_report)

        baseline_f1 = self._get_baseline_f1(model_name, version)
        recent_snapshots = self.store.get_recent_metric_snapshots(model_name, version, limit=10)
        if baseline_f1 is not None and recent_snapshots:
            concept_report = detect_concept_drift(model_name, version, baseline_f1, [s.f1 for s in recent_snapshots])
            self.store.write_drift_report(concept_report)
            reports.append(concept_report)

        return reports

    def evaluate_retraining(self, model_name: str, version: int) -> RetrainingDecision:
        recent_snapshots = self.store.get_recent_metric_snapshots(model_name, version, limit=1)
        latest_metrics = recent_snapshots[0] if recent_snapshots else None
        drift_reports = self.store.get_latest_drift_reports(model_name, version)
        return self.retraining_engine.evaluate(model_name, version, latest_metrics, drift_reports)

    def _get_baseline_f1(self, model_name: str, version: int) -> float | None:
        model_version = self.registry.get_version(model_name, version)
        if model_version is None:
            return None
        return model_version.training_metrics.get("f1")

    def close(self) -> None:
        self.registry.close()
        self.store.close()
