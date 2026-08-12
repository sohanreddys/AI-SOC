from __future__ import annotations

from pathlib import Path

import pytest

from model_monitor.bootstrap import DEFAULT_MODEL_NAME, POSITIVE_LABEL, ensure_default_model_registered
from model_monitor.models import DeploymentStage
from model_monitor.pipeline import MonitoringService
from model_monitor.retraining import RetrainingTriggerEngine


@pytest.fixture
def service(registry, store):
    return MonitoringService(registry, store, RetrainingTriggerEngine())


def test_bootstraps_a_production_model_from_empty(service):
    assert service.registry.list_model_names() == []
    did_bootstrap = ensure_default_model_registered(service)
    assert did_bootstrap is True

    prod = service.registry.get_production_version(DEFAULT_MODEL_NAME)
    assert prod is not None
    assert prod.stage == DeploymentStage.PRODUCTION
    assert Path(prod.artifact_path).exists()


def test_is_idempotent_when_a_model_already_exists(service):
    ensure_default_model_registered(service)
    n_versions_after_first = len(service.registry.list_versions(DEFAULT_MODEL_NAME))

    did_bootstrap_again = ensure_default_model_registered(service)

    assert did_bootstrap_again is False
    assert len(service.registry.list_versions(DEFAULT_MODEL_NAME)) == n_versions_after_first


def test_no_op_when_a_different_model_is_already_registered(service):
    service.registry.register_version("some_other_model", "/models/other.joblib", {"f1": 0.5})

    did_bootstrap = ensure_default_model_registered(service)

    assert did_bootstrap is False
    assert service.registry.list_model_names() == ["some_other_model"]


def test_training_metrics_are_real_and_non_trivial(service):
    ensure_default_model_registered(service)
    prod = service.registry.get_production_version(DEFAULT_MODEL_NAME)

    for key in ("precision", "recall", "f1", "false_positive_rate", "false_negative_rate"):
        assert key in prod.training_metrics
        assert 0.0 <= prod.training_metrics[key] <= 1.0
    # A real classifier trained on overlapping, noisy-labeled data should
    # score well but not suspiciously perfect -- see bootstrap.py's own
    # docstring on why label noise is injected.
    assert prod.training_metrics["f1"] < 1.0


def test_records_predictions_with_real_measured_latency(service):
    ensure_default_model_registered(service)
    prod = service.registry.get_production_version(DEFAULT_MODEL_NAME)

    avg_latency = service.store.get_average_latency_ms(DEFAULT_MODEL_NAME, prod.version, since=0)
    assert avg_latency is not None
    assert avg_latency >= 0.0

    confidences = service.store.get_confidence_values(DEFAULT_MODEL_NAME, prod.version, since=0)
    assert len(confidences) > 0
    assert all(0.0 <= c <= 1.0 for c in confidences)


def test_computes_metric_snapshots_and_drift_reports(service):
    ensure_default_model_registered(service)
    prod = service.registry.get_production_version(DEFAULT_MODEL_NAME)

    snapshots = service.store.get_recent_metric_snapshots(DEFAULT_MODEL_NAME, prod.version)
    assert len(snapshots) >= 1
    for snapshot in snapshots:
        assert snapshot.n_samples > 0

    drift_reports = service.store.get_latest_drift_reports(DEFAULT_MODEL_NAME, prod.version)
    drift_types = {r.drift_type.value for r in drift_reports}
    assert drift_types == {"data", "concept", "prediction"}


def test_uses_the_positive_label_cmd_serve_defaults_to(service):
    # cmd_serve's own --positive-label default is "malicious" (see
    # main.py's build_parser) -- the bootstrapped model must use the same
    # label so cmd_serve's ongoing monitoring loop keeps computing real
    # metrics against it after startup, not silently going empty again.
    assert POSITIVE_LABEL == "malicious"
