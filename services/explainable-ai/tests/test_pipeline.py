from __future__ import annotations

import time

from explainable_ai.llm_explainer import LLMExplainer
from explainable_ai.pipeline import ExplanationEngine


def _offline_store(feature_store_db):
    from feature_store.config import OfflineStoreSettings
    from feature_store.offline_store import OfflineFeatureStore

    return OfflineFeatureStore(OfflineStoreSettings(sqlite_path=feature_store_db))


def _detection(risk_score=95, evidence_count=1, engine="rule"):
    return {
        "detection_id": "det-123",
        "rule_id": "PERSIST-001",
        "title": "File written to LaunchAgents/LaunchDaemons",
        "category": "persistence",
        "severity": "high",
        "host": "h1",
        "engine": engine,
        "risk_score": risk_score,
        "mitre_mapping": [
            {"technique_id": "T1547.011", "technique_name": "Boot or Logon Autostart Execution", "tactic": "Persistence", "confidence": "high"},
            {"technique_id": "T1543.001", "technique_name": "Launch Agent", "tactic": "Persistence", "confidence": "medium"},
        ],
        "evidence": [{"event_id": "evt-1"}] * evidence_count,
    }


def _normalized_event():
    return {
        "event_id": "evt-1", "source": "file", "severity": "high", "user": "sohan",
        "timestamp": "2026-08-01T03:00:00+00:00", "risk_score": 70, "description": "x" * 40,
        "mitre_mapping": [{"technique_id": "T1547.011", "confidence": "high"}],
        "raw_log": '{"path": "/Users/sohan/Library/LaunchAgents/evil.plist"}',
        "process": None,
    }


def test_explain_always_populates_mitre_risk_and_remediation_without_model_or_store(trained_models_dir):
    engine = ExplanationEngine(models_dir=trained_models_dir / "does-not-exist", llm_explainer=LLMExplainer())
    explanation = engine.explain(_detection(), normalized_event=None)

    assert explanation.detection_id == "det-123"
    assert explanation.trigger_reason == "PERSIST-001: File written to LaunchAgents/LaunchDaemons"
    assert len(explanation.mitre_explanations) == 2
    assert explanation.risk_reasoning.total_risk_score == 95
    assert sum(f.contribution_points for f in explanation.risk_reasoning.factors) == 70 + 25
    assert explanation.remediation[0].action == "Remove the persistence artifact"
    assert explanation.model_name is None
    assert any("original normalized event not found" in w for w in explanation.warnings)
    assert any("feature-store not configured" in w for w in explanation.warnings)


def test_explain_warns_when_no_trained_model_artifact_available(trained_models_dir):
    engine = ExplanationEngine(models_dir=trained_models_dir / "does-not-exist", llm_explainer=LLMExplainer())
    explanation = engine.explain(_detection(), normalized_event=_normalized_event())

    assert explanation.model_name is None
    assert explanation.feature_contributions == []
    assert any("no trained model artifact available" in w for w in explanation.warnings)


def test_explain_adds_model_explanation_when_artifact_and_event_available(trained_models_dir):
    engine = ExplanationEngine(models_dir=trained_models_dir, llm_explainer=LLMExplainer())
    explanation = engine.explain(_detection(), normalized_event=_normalized_event())

    assert explanation.model_name in ("threat_classifier", "log_classifier")
    assert 0.0 <= explanation.model_confidence <= 1.0
    assert len(explanation.feature_contributions) == 23
    assert explanation.decision_path  # at least one split evaluated
    top = explanation.feature_contributions[0]
    assert abs(top.contribution) >= abs(explanation.feature_contributions[-1].contribution)


def test_explain_adds_historical_comparison_when_store_and_host_available(trained_models_dir, feature_store_db):
    store = _offline_store(feature_store_db)
    engine = ExplanationEngine(models_dir=trained_models_dir, offline_store=store, llm_explainer=LLMExplainer())
    explanation = engine.explain(_detection(), normalized_event=_normalized_event())

    assert explanation.historical_comparisons
    assert explanation.behavioral_deviation_summary
    store.close()


def test_explain_generates_summaries_honestly_marked_non_llm(trained_models_dir):
    engine = ExplanationEngine(models_dir=trained_models_dir, llm_explainer=LLMExplainer())
    explanation = engine.explain(_detection(), normalized_event=_normalized_event())

    assert explanation.analyst_summary
    assert explanation.executive_summary
    assert explanation.llm_generated is False  # no ANTHROPIC_API_KEY configured in the test environment


def test_explain_no_host_warns_and_skips_historical_comparison(trained_models_dir, feature_store_db):
    store = _offline_store(feature_store_db)
    engine = ExplanationEngine(models_dir=trained_models_dir, offline_store=store, llm_explainer=LLMExplainer())
    detection = _detection()
    detection["host"] = ""

    explanation = engine.explain(detection, normalized_event=_normalized_event())

    assert explanation.historical_comparisons == []
    assert any("no host" in w for w in explanation.warnings)
    store.close()


def test_explain_caches_loaded_model_across_calls(trained_models_dir):
    engine = ExplanationEngine(models_dir=trained_models_dir, llm_explainer=LLMExplainer())
    engine.explain(_detection(), normalized_event=_normalized_event())
    assert engine._model_cache
    cached = dict(engine._model_cache)
    engine.explain(_detection(), normalized_event=_normalized_event())
    assert engine._model_cache.keys() == cached.keys()


def test_explain_degrades_to_a_warning_when_model_explanation_raises(trained_models_dir, monkeypatch):
    # simulates a corrupted model artifact / malformed event -- anything
    # inside SHAP/feature-extraction/decision-path raising unexpectedly.
    # Before this was fixed, this propagated all the way out of
    # explain() uncaught; see pipeline.py's _add_model_explanation
    # docstring.
    def _boom(*args, **kwargs):
        raise ValueError("simulated feature-extraction failure")

    monkeypatch.setattr("explainable_ai.pipeline.extract_event_features", _boom)

    engine = ExplanationEngine(models_dir=trained_models_dir, llm_explainer=LLMExplainer())
    explanation = engine.explain(_detection(), normalized_event=_normalized_event())  # must not raise

    assert explanation.model_name is None
    assert explanation.feature_contributions == []
    assert any("classical-model explanation failed unexpectedly" in w for w in explanation.warnings)
    # everything independent of the model explanation must still be populated
    assert explanation.risk_reasoning.total_risk_score == 95
    assert explanation.analyst_summary


def test_explain_generated_at_is_recent(trained_models_dir):
    engine = ExplanationEngine(models_dir=trained_models_dir, llm_explainer=LLMExplainer())
    before = time.time()
    explanation = engine.explain(_detection(), normalized_event=None)
    assert before <= explanation.generated_at <= time.time() + 1
