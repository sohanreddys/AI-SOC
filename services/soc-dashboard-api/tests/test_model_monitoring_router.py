"""Proves /api/model-monitoring/* is never empty once model-monitor has
bootstrapped a model -- the concrete regression this guards against is
the dashboard permanently showing "No models registered yet" because
this API's reader silently disagrees with model-monitor's own schema or
data-dir resolution (see app/config.py's load_model_monitor_paths() and
model_monitor/bootstrap.py's ensure_default_model_registered(), which
this test's fixture data is modeled on).

Seeds the registry/metrics SQLite files directly with raw SQL rather
than importing the model-monitor package: same per-service isolation
this API's own model_monitor_reader.py docstring already commits to
("a deliberate, minimal duplicate of registry.py and store.py's own
schemas ... the per-service isolation convention this project uses
everywhere else").
"""

from __future__ import annotations

import json
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from app.deps import get_model_monitor_reader
from app.main import app
from app.model_monitor_reader import ModelMonitorReader

MODEL_NAME = "threat_classifier"


def _seed_registry(db_path, *, registered_at: float) -> None:
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE model_versions (model_name TEXT, version INTEGER, artifact_path TEXT, stage TEXT, "
        "training_metrics TEXT, canary_traffic_pct REAL, registered_at REAL, promoted_at REAL)"
    )
    conn.execute(
        "INSERT INTO model_versions VALUES (?,?,?,?,?,?,?,?)",
        (
            MODEL_NAME, 1, "/data/bootstrap_models/threat_classifier_bootstrap_v1.joblib", "production",
            json.dumps({"precision": 0.94, "recall": 0.91, "f1": 0.925, "roc_auc": 0.93}),
            0.0, registered_at, registered_at,
        ),
    )
    conn.commit()
    conn.close()


def _seed_metrics(db_path, *, now: float) -> None:
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE metric_snapshots (model_name TEXT, version INTEGER, window_start REAL, window_end REAL, "
        "n_samples INTEGER, precision REAL, recall REAL, f1 REAL, roc_auc REAL, false_positive_rate REAL, "
        "false_negative_rate REAL, computed_at REAL)"
    )
    conn.execute(
        "CREATE TABLE predictions (prediction_id TEXT PRIMARY KEY, model_name TEXT, version INTEGER, "
        "predicted_label TEXT, confidence REAL, stage TEXT, features TEXT, true_label TEXT, "
        "timestamp REAL, labeled_at REAL, latency_ms REAL)"
    )
    conn.execute(
        "CREATE TABLE drift_reports (model_name TEXT, version INTEGER, drift_type TEXT, score REAL, "
        "threshold REAL, is_drifting INTEGER, detail TEXT, computed_at REAL)"
    )
    conn.execute(
        "INSERT INTO metric_snapshots VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (MODEL_NAME, 1, now - 3600, now, 60, 0.94, 0.91, 0.925, 0.93, 0.04, 0.06, now),
    )
    for i in range(5):
        conn.execute(
            "INSERT INTO predictions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                f"pred-{i}", MODEL_NAME, 1, "malicious" if i % 2 else "benign", 0.8 + i * 0.02, "production",
                json.dumps({"login_failure_count": float(i)}), None, now - i * 60, None, 0.5 + i * 0.1,
            ),
        )
    conn.execute(
        "INSERT INTO drift_reports VALUES (?,?,?,?,?,?,?,?)",
        (MODEL_NAME, 1, "data", 0.12, 0.25, 0, json.dumps({}), now),
    )
    conn.commit()
    conn.close()


@pytest.fixture
def bootstrapped_client(tmp_path) -> TestClient:
    now = time.time()
    registry_db = tmp_path / "registry.db"
    metrics_db = tmp_path / "metrics.db"
    _seed_registry(registry_db, registered_at=now - 7200)
    _seed_metrics(metrics_db, now=now)

    reader = ModelMonitorReader(registry_db, metrics_db)
    app.dependency_overrides[get_model_monitor_reader] = lambda: reader
    client = TestClient(app)
    yield client
    app.dependency_overrides.pop(get_model_monitor_reader, None)


def test_models_endpoint_is_non_empty_after_bootstrap(bootstrapped_client):
    response = bootstrapped_client.get("/api/model-monitoring/models")
    assert response.status_code == 200
    assert response.json() == [MODEL_NAME]


def test_versions_endpoint_reports_the_production_version(bootstrapped_client):
    response = bootstrapped_client.get(f"/api/model-monitoring/models/{MODEL_NAME}/versions")
    assert response.status_code == 200
    versions = response.json()
    assert len(versions) == 1
    assert versions[0]["stage"] == "production"
    assert versions[0]["training_metrics"]["f1"] == pytest.approx(0.925)


def test_metrics_endpoint_includes_latency(bootstrapped_client):
    response = bootstrapped_client.get(f"/api/model-monitoring/models/{MODEL_NAME}/versions/1/metrics")
    assert response.status_code == 200
    snapshots = response.json()
    assert len(snapshots) == 1
    assert snapshots[0]["n_samples"] == 60
    assert snapshots[0]["avg_latency_ms"] is not None
    assert snapshots[0]["avg_latency_ms"] > 0


def test_drift_endpoint_returns_the_seeded_report(bootstrapped_client):
    response = bootstrapped_client.get(f"/api/model-monitoring/models/{MODEL_NAME}/versions/1/drift")
    assert response.status_code == 200
    reports = response.json()
    assert len(reports) == 1
    assert reports[0]["drift_type"] == "data"
    assert reports[0]["is_drifting"] is False


def test_confidence_endpoint_reflects_recorded_predictions(bootstrapped_client):
    response = bootstrapped_client.get(f"/api/model-monitoring/models/{MODEL_NAME}/versions/1/confidence")
    assert response.status_code == 200
    body = response.json()
    assert body["n_samples"] == 5


def test_models_endpoint_degrades_to_empty_list_without_crashing(tmp_path):
    # No registry.db/metrics.db written at all -- the "fresh deployment,
    # nothing bootstrapped yet" state model_monitor_reader.py's own
    # docstring says must degrade gracefully, not 500.
    reader = ModelMonitorReader(tmp_path / "missing_registry.db", tmp_path / "missing_metrics.db")
    app.dependency_overrides[get_model_monitor_reader] = lambda: reader
    try:
        client = TestClient(app)
        response = client.get("/api/model-monitoring/models")
        assert response.status_code == 200
        assert response.json() == []
    finally:
        app.dependency_overrides.pop(get_model_monitor_reader, None)
