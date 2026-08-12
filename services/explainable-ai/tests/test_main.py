from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient


def _write_jsonl(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as fh:
        for record in records:
            fh.write(json.dumps(record) + "\n")


@pytest.fixture
def api_client(tmp_path, trained_models_dir, feature_store_db, monkeypatch):
    logs_dir = tmp_path / "logs"
    detection = {
        "detection_id": "det-123", "rule_id": "PERSIST-001", "title": "File written to LaunchAgents/LaunchDaemons",
        "category": "persistence", "severity": "high", "host": "h1", "engine": "rule", "risk_score": 95,
        "mitre_mapping": [{"technique_id": "T1547.011", "technique_name": "Boot or Logon Autostart Execution", "tactic": "Persistence", "confidence": "high"},
                           {"technique_id": "T1543.001", "technique_name": "Launch Agent", "tactic": "Persistence", "confidence": "medium"}],
        "evidence": [{"event_id": "evt-1"}],
    }
    normalized_event = {
        "event_id": "evt-1", "source": "file", "severity": "high", "user": "sohan",
        "timestamp": "2026-08-01T03:00:00+00:00", "risk_score": 70, "description": "x" * 40,
        "mitre_mapping": [{"technique_id": "T1547.011", "confidence": "high"}],
        "raw_log": '{"path": "/Users/sohan/Library/LaunchAgents/evil.plist"}', "process": None,
    }
    _write_jsonl(logs_dir / "detections" / "detections.jsonl", [detection])
    _write_jsonl(logs_dir / "normalized" / "normalized_events.jsonl", [normalized_event])

    monkeypatch.setenv("AISOC_LOGS_DIR", str(logs_dir))
    monkeypatch.setenv("AISOC_MODELS_DIR", str(trained_models_dir))
    monkeypatch.setenv("AISOC_FEATURE_STORE_SQLITE_PATH", str(feature_store_db))

    from explainable_ai.main import app

    with TestClient(app) as client:
        yield client


def test_healthz(api_client):
    response = api_client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_explain_known_detection_returns_full_explanation(api_client):
    response = api_client.get("/explain/det-123")
    assert response.status_code == 200
    body = response.json()

    assert body["detection_id"] == "det-123"
    assert body["risk_reasoning"]["total_risk_score"] == 95
    assert sum(f["contribution_points"] for f in body["risk_reasoning"]["factors"]) == 70 + 25
    assert len(body["mitre_explanations"]) == 2
    assert body["remediation"][0]["action"] == "Remove the persistence artifact"
    assert body["model_name"] in ("threat_classifier", "log_classifier")
    assert len(body["feature_contributions"]) == 23
    assert body["historical_comparisons"]
    assert body["llm_generated"] is False
    assert body["analyst_summary"]
    assert body["executive_summary"]


def test_explain_unknown_detection_returns_404(api_client):
    response = api_client.get("/explain/does-not-exist")
    assert response.status_code == 404


def test_explain_never_leaks_a_stack_trace_on_unexpected_failure(api_client, monkeypatch):
    # forces a failure somewhere ExplanationEngine.explain() itself
    # doesn't already guard, to prove the route's own try/except (and
    # the module-level exception handler as backstop) both hold.
    def _boom(*args, **kwargs):
        raise RuntimeError("simulated internal failure: /data/models/threat_classifier.joblib is corrupted")

    from explainable_ai.main import app

    monkeypatch.setattr(app.state.engine, "explain", _boom)

    response = api_client.get("/explain/det-123")

    assert response.status_code == 500
    body = response.json()
    assert body == {"detail": "internal error while generating explanation"}
    assert "joblib" not in json.dumps(body)
    assert "RuntimeError" not in json.dumps(body)
    assert "Traceback" not in json.dumps(body)


def test_explain_missing_feature_store_still_returns_200(tmp_path, trained_models_dir, monkeypatch):
    logs_dir = tmp_path / "logs"
    detection = {
        "detection_id": "det-1", "rule_id": "R1", "title": "t", "category": "persistence",
        "severity": "low", "host": "h1", "engine": "rule", "risk_score": 20, "mitre_mapping": [], "evidence": [],
    }
    _write_jsonl(logs_dir / "detections" / "detections.jsonl", [detection])
    _write_jsonl(logs_dir / "normalized" / "normalized_events.jsonl", [])

    monkeypatch.setenv("AISOC_LOGS_DIR", str(logs_dir))
    monkeypatch.setenv("AISOC_MODELS_DIR", str(trained_models_dir))
    monkeypatch.setenv("AISOC_FEATURE_STORE_SQLITE_PATH", str(tmp_path / "no-such-feature-store.db"))

    from explainable_ai.main import app

    with TestClient(app) as client:
        response = client.get("/explain/det-1")
        assert response.status_code == 200
        body = response.json()
        assert any("feature-store not configured" in w for w in body["warnings"])
