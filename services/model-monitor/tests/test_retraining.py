from __future__ import annotations

from model_monitor.models import DriftReport, DriftType, MetricSnapshot
from model_monitor.retraining import RetrainingTriggerEngine


def _metrics(f1=0.9, precision=0.9, recall=0.9):
    return MetricSnapshot(
        "m", 1, 0, 100, 500, precision=precision, recall=recall, f1=f1, roc_auc=0.9,
        false_positive_rate=0.05, false_negative_rate=0.05,
    )


def test_no_trigger_when_everything_healthy():
    engine = RetrainingTriggerEngine()
    decision = engine.evaluate("m", 1, _metrics(), [])
    assert decision.triggered is False
    assert decision.reasons == []


def test_triggers_on_low_f1():
    engine = RetrainingTriggerEngine(min_f1=0.7)
    decision = engine.evaluate("m", 1, _metrics(f1=0.4), [])
    assert decision.triggered is True
    assert any("F1" in r for r in decision.reasons)


def test_triggers_on_low_precision_and_recall_independently():
    engine = RetrainingTriggerEngine(min_precision=0.6, min_recall=0.6)
    decision = engine.evaluate("m", 1, _metrics(precision=0.3, recall=0.9), [])
    assert decision.triggered is True
    assert any("precision" in r for r in decision.reasons)
    assert not any("recall" in r for r in decision.reasons)


def test_triggers_on_any_drift_report():
    engine = RetrainingTriggerEngine()
    drift = DriftReport("m", 1, DriftType.CONCEPT, score=0.5, threshold=0.15, is_drifting=True)
    decision = engine.evaluate("m", 1, _metrics(), [drift])
    assert decision.triggered is True
    assert any("concept drift" in r for r in decision.reasons)


def test_does_not_trigger_on_non_drifting_report():
    engine = RetrainingTriggerEngine()
    drift = DriftReport("m", 1, DriftType.DATA, score=0.05, threshold=0.25, is_drifting=False)
    decision = engine.evaluate("m", 1, _metrics(), [drift])
    assert decision.triggered is False


def test_none_metrics_does_not_crash_and_only_drift_is_checked():
    engine = RetrainingTriggerEngine()
    decision = engine.evaluate("m", 1, None, [])
    assert decision.triggered is False


def test_on_trigger_hook_is_called_with_reasons():
    calls = []
    engine = RetrainingTriggerEngine(min_f1=0.7, on_trigger=lambda name, v, reasons: calls.append((name, v, reasons)))
    engine.evaluate("m", 3, _metrics(f1=0.2), [])
    assert len(calls) == 1
    assert calls[0][0] == "m"
    assert calls[0][1] == 3


def test_on_trigger_hook_not_called_when_healthy():
    calls = []
    engine = RetrainingTriggerEngine(on_trigger=lambda name, v, reasons: calls.append((name, v, reasons)))
    engine.evaluate("m", 1, _metrics(), [])
    assert calls == []


def test_missing_on_trigger_hook_does_not_crash():
    engine = RetrainingTriggerEngine(min_f1=0.99)  # no hook wired
    decision = engine.evaluate("m", 1, _metrics(f1=0.5), [])
    assert decision.triggered is True  # evaluates and logs fine without a hook
