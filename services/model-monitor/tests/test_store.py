from __future__ import annotations

import time

from model_monitor.models import DeploymentStage, DriftReport, DriftType, MetricSnapshot, PredictionRecord


def _prediction(pid="p1", label="malicious", conf=0.9, ts=None, features=None):
    return PredictionRecord(
        model_name="m", version=1, prediction_id=pid, predicted_label=label, confidence=conf,
        stage=DeploymentStage.PRODUCTION, features=features or {"x": 1.0}, timestamp=ts or time.time(),
    )


def test_write_and_update_ground_truth(store):
    store.write_prediction(_prediction())
    assert store.update_ground_truth("p1", "malicious", time.time()) is True
    assert store.update_ground_truth("does-not-exist", "malicious", time.time()) is False


def test_get_labeled_predictions_excludes_unlabeled(store):
    now = time.time()
    store.write_prediction(_prediction("p1", ts=now))
    store.write_prediction(_prediction("p2", ts=now))
    store.update_ground_truth("p1", "malicious", now)

    labeled = store.get_labeled_predictions("m", 1, since=now - 10)
    assert [p.prediction_id for p in labeled] == ["p1"]


def test_get_labeled_predictions_respects_stage_filter(store):
    now = time.time()
    prod = _prediction("p1", ts=now)
    shadow = PredictionRecord("m", 1, "p2", "malicious", 0.9, DeploymentStage.SHADOW, {"x": 1.0}, timestamp=now)
    store.write_prediction(prod)
    store.write_prediction(shadow)
    store.update_ground_truth("p1", "malicious", now)
    store.update_ground_truth("p2", "malicious", now)

    prod_only = store.get_labeled_predictions("m", 1, since=now - 10, stage=DeploymentStage.PRODUCTION)
    assert [p.prediction_id for p in prod_only] == ["p1"]


def test_get_confidence_values(store):
    now = time.time()
    store.write_prediction(_prediction("p1", conf=0.7, ts=now))
    store.write_prediction(_prediction("p2", conf=0.3, ts=now))
    assert sorted(store.get_confidence_values("m", 1, since=now - 10)) == [0.3, 0.7]


def test_get_feature_values_pivots_across_predictions(store):
    now = time.time()
    store.write_prediction(_prediction("p1", ts=now, features={"risk": 80.0, "cmdline_len": 3.0}))
    store.write_prediction(_prediction("p2", ts=now, features={"risk": 20.0, "cmdline_len": 1.0}))
    pivoted = store.get_feature_values("m", 1, since=now - 10)
    assert pivoted == {"risk": [80.0, 20.0], "cmdline_len": [3.0, 1.0]}


def test_metric_snapshot_round_trip(store):
    snapshot = MetricSnapshot("m", 1, 0, 100, 500, precision=0.8, recall=0.7, f1=0.75, roc_auc=0.9,
                               false_positive_rate=0.1, false_negative_rate=0.2)
    store.write_metric_snapshot(snapshot)
    recent = store.get_recent_metric_snapshots("m", 1)
    assert len(recent) == 1
    assert recent[0].f1 == 0.75
    assert recent[0].roc_auc == 0.9


def test_metric_snapshot_with_none_roc_auc_round_trips(store):
    snapshot = MetricSnapshot("m", 1, 0, 100, 500, precision=0.8, recall=0.7, f1=0.75, roc_auc=None,
                               false_positive_rate=0.1, false_negative_rate=0.2)
    store.write_metric_snapshot(snapshot)
    recent = store.get_recent_metric_snapshots("m", 1)
    assert recent[0].roc_auc is None


def test_recent_snapshots_ordered_most_recent_first(store):
    for i in range(3):
        store.write_metric_snapshot(
            MetricSnapshot("m", 1, 0, 100, 500, precision=0.8, recall=0.7, f1=0.5 + i * 0.1, roc_auc=0.9,
                            false_positive_rate=0.1, false_negative_rate=0.2, computed_at=time.time() + i)
        )
    recent = store.get_recent_metric_snapshots("m", 1, limit=3)
    assert [round(s.f1, 1) for s in recent] == [0.7, 0.6, 0.5]


def test_drift_report_round_trip(store):
    report = DriftReport("m", 1, DriftType.DATA, score=0.3, threshold=0.25, is_drifting=True, detail={"a": 1})
    store.write_drift_report(report)
    latest = store.get_latest_drift_reports("m", 1)
    assert len(latest) == 1
    assert latest[0].drift_type == DriftType.DATA
    assert latest[0].detail == {"a": 1}


def test_latest_drift_reports_returns_one_per_type_with_the_newest_values(store):
    now = time.time()
    store.write_drift_report(DriftReport("m", 1, DriftType.DATA, 0.1, 0.25, False, computed_at=now))
    store.write_drift_report(DriftReport("m", 1, DriftType.DATA, 0.3, 0.25, True, computed_at=now + 10))  # newer, same type
    store.write_drift_report(DriftReport("m", 1, DriftType.PREDICTION, 0.6, 0.05, True, computed_at=now))

    latest = store.get_latest_drift_reports("m", 1)
    by_type = {r.drift_type: r for r in latest}
    assert set(by_type) == {DriftType.DATA, DriftType.PREDICTION}
    # Must be the newer DATA row's own score/is_drifting, not the older one's.
    assert by_type[DriftType.DATA].score == 0.3
    assert by_type[DriftType.DATA].is_drifting is True
