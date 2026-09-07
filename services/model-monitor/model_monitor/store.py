"""MetricsStore — append-only SQLite history of predictions, computed
metric snapshots, and drift reports. Same "append-only, one row per
observation, point-in-time history" convention `feature-store/
feature_store/offline_store.py` already established, applied here to
model-quality signal instead of behavioral features.

Design decision — predictions are stored with `true_label` nullable and
updated in place exactly once (via `update_ground_truth()`), the one
deliberate exception to "append-only" in this store: a prediction is a
single real event (this model scored this input at this moment) whose
*label* arrives later, not a new observation -- updating the existing
row is what keeps `prediction_id` a stable join key for anything that
already referenced it (a dashboard link, an audit log), rather than
producing two rows for one real event.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .models import DeploymentStage, DriftReport, DriftType, MetricSnapshot, PredictionRecord

_SCHEMA = """
CREATE TABLE IF NOT EXISTS predictions (
    prediction_id TEXT PRIMARY KEY,
    model_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    predicted_label TEXT NOT NULL,
    confidence REAL NOT NULL,
    stage TEXT NOT NULL,
    features TEXT NOT NULL,
    true_label TEXT,
    timestamp REAL NOT NULL,
    labeled_at REAL,
    latency_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_predictions_lookup ON predictions (model_name, version, stage, timestamp);

CREATE TABLE IF NOT EXISTS metric_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    model_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    window_start REAL NOT NULL,
    window_end REAL NOT NULL,
    n_samples INTEGER NOT NULL,
    precision REAL NOT NULL,
    recall REAL NOT NULL,
    f1 REAL NOT NULL,
    roc_auc REAL,
    false_positive_rate REAL NOT NULL,
    false_negative_rate REAL NOT NULL,
    computed_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_metric_snapshots_lookup ON metric_snapshots (model_name, version, computed_at);

CREATE TABLE IF NOT EXISTS drift_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    model_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    drift_type TEXT NOT NULL,
    score REAL NOT NULL,
    threshold REAL NOT NULL,
    is_drifting INTEGER NOT NULL,
    detail TEXT NOT NULL,
    computed_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_drift_reports_lookup ON drift_reports (model_name, version, drift_type, computed_at);
"""


class MetricsStore:
    def __init__(self, db_path: str | Path) -> None:
        self._path = Path(db_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        with self._conn:
            self._conn.executescript(_SCHEMA)

    # ------------------------------------------------------------------ predictions
    def write_prediction(self, record: PredictionRecord) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT INTO predictions "
                "(prediction_id, model_name, version, predicted_label, confidence, stage, features, true_label, timestamp, labeled_at, latency_ms) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    record.prediction_id, record.model_name, record.version, record.predicted_label,
                    record.confidence, record.stage.value, json.dumps(record.features),
                    record.true_label, record.timestamp, record.labeled_at, record.latency_ms,
                ),
            )

    def update_ground_truth(self, prediction_id: str, true_label: str, labeled_at: float) -> bool:
        with self._conn:
            cur = self._conn.execute(
                "UPDATE predictions SET true_label = ?, labeled_at = ? WHERE prediction_id = ?",
                (true_label, labeled_at, prediction_id),
            )
        return cur.rowcount > 0

    def get_labeled_predictions(
        self, model_name: str, version: int, since: float, stage: DeploymentStage | None = None
    ) -> list[PredictionRecord]:
        query = (
            "SELECT prediction_id, predicted_label, confidence, stage, features, true_label, timestamp, labeled_at, latency_ms "
            "FROM predictions WHERE model_name=? AND version=? AND timestamp>=? AND true_label IS NOT NULL"
        )
        params: list = [model_name, version, since]
        if stage is not None:
            query += " AND stage=?"
            params.append(stage.value)
        cur = self._conn.cursor()
        cur.execute(query, params)
        return [self._row_to_prediction(model_name, version, row) for row in cur.fetchall()]

    def get_average_latency_ms(
        self, model_name: str, version: int, since: float, stage: DeploymentStage | None = None
    ) -> float | None:
        """None (not 0.0) when nothing in the window has a measured
        latency -- same "absent means unmeasured, not instant" reasoning
        `PredictionRecord.latency_ms`'s own docstring gives."""
        query = "SELECT AVG(latency_ms) FROM predictions WHERE model_name=? AND version=? AND timestamp>=? AND latency_ms IS NOT NULL"
        params: list = [model_name, version, since]
        if stage is not None:
            query += " AND stage=?"
            params.append(stage.value)
        cur = self._conn.cursor()
        cur.execute(query, params)
        row = cur.fetchone()
        return row[0] if row and row[0] is not None else None

    def get_confidence_values(
        self, model_name: str, version: int, since: float, stage: DeploymentStage | None = None
    ) -> list[float]:
        query = "SELECT confidence FROM predictions WHERE model_name=? AND version=? AND timestamp>=?"
        params: list = [model_name, version, since]
        if stage is not None:
            query += " AND stage=?"
            params.append(stage.value)
        cur = self._conn.cursor()
        cur.execute(query, params)
        return [r[0] for r in cur.fetchall()]

    def get_feature_values(self, model_name: str, version: int, since: float) -> dict[str, list[float]]:
        cur = self._conn.cursor()
        cur.execute(
            "SELECT features FROM predictions WHERE model_name=? AND version=? AND timestamp>=?",
            (model_name, version, since),
        )
        pivoted: dict[str, list[float]] = {}
        for (features_json,) in cur.fetchall():
            for name, value in json.loads(features_json).items():
                pivoted.setdefault(name, []).append(value)
        return pivoted

    @staticmethod
    def _row_to_prediction(model_name: str, version: int, row: tuple) -> PredictionRecord:
        prediction_id, predicted_label, confidence, stage, features_json, true_label, timestamp, labeled_at, latency_ms = row
        return PredictionRecord(
            model_name=model_name, version=version, prediction_id=prediction_id, predicted_label=predicted_label,
            confidence=confidence, stage=DeploymentStage(stage), features=json.loads(features_json),
            true_label=true_label, timestamp=timestamp, labeled_at=labeled_at, latency_ms=latency_ms,
        )

    # ------------------------------------------------------------------ metric snapshots
    def write_metric_snapshot(self, snapshot: MetricSnapshot) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT INTO metric_snapshots "
                "(model_name, version, window_start, window_end, n_samples, precision, recall, f1, roc_auc, "
                " false_positive_rate, false_negative_rate, computed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    snapshot.model_name, snapshot.version, snapshot.window_start, snapshot.window_end,
                    snapshot.n_samples, snapshot.precision, snapshot.recall, snapshot.f1, snapshot.roc_auc,
                    snapshot.false_positive_rate, snapshot.false_negative_rate, snapshot.computed_at,
                ),
            )

    def get_recent_metric_snapshots(self, model_name: str, version: int, limit: int = 20) -> list[MetricSnapshot]:
        cur = self._conn.cursor()
        cur.execute(
            "SELECT window_start, window_end, n_samples, precision, recall, f1, roc_auc, "
            "false_positive_rate, false_negative_rate, computed_at FROM metric_snapshots "
            "WHERE model_name=? AND version=? ORDER BY computed_at DESC LIMIT ?",
            (model_name, version, limit),
        )
        return [
            MetricSnapshot(
                model_name=model_name, version=version, window_start=r[0], window_end=r[1], n_samples=r[2],
                precision=r[3], recall=r[4], f1=r[5], roc_auc=r[6],
                false_positive_rate=r[7], false_negative_rate=r[8], computed_at=r[9],
            )
            for r in cur.fetchall()
        ]

    # ------------------------------------------------------------------ drift reports
    def write_drift_report(self, report: DriftReport) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT INTO drift_reports (model_name, version, drift_type, score, threshold, is_drifting, detail, computed_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (
                    report.model_name, report.version, report.drift_type.value, report.score, report.threshold,
                    int(report.is_drifting), json.dumps(report.detail), report.computed_at,
                ),
            )

    def get_latest_drift_reports(self, model_name: str, version: int) -> list[DriftReport]:
        """Most recent report per drift_type -- what a caller assembling
        "the current drift picture" for a model version wants, not the
        full history (see get_drift_history for that)."""
        cur = self._conn.cursor()
        cur.execute(
            "SELECT drift_type, score, threshold, is_drifting, detail, computed_at, MAX(computed_at) "
            "FROM drift_reports WHERE model_name=? AND version=? GROUP BY drift_type",
            (model_name, version),
        )
        return [self._row_to_drift_report(model_name, version, r[:6]) for r in cur.fetchall()]

    def get_drift_history(
        self, model_name: str, version: int, drift_type: DriftType | None = None, limit: int = 50
    ) -> list[DriftReport]:
        query = "SELECT drift_type, score, threshold, is_drifting, detail, computed_at FROM drift_reports WHERE model_name=? AND version=?"
        params: list = [model_name, version]
        if drift_type is not None:
            query += " AND drift_type=?"
            params.append(drift_type.value)
        query += " ORDER BY computed_at DESC LIMIT ?"
        params.append(limit)
        cur = self._conn.cursor()
        cur.execute(query, params)
        return [self._row_to_drift_report(model_name, version, r) for r in cur.fetchall()]

    @staticmethod
    def _row_to_drift_report(model_name: str, version: int, row: tuple) -> DriftReport:
        drift_type, score, threshold, is_drifting, detail_json, computed_at = row
        return DriftReport(
            model_name=model_name, version=version, drift_type=DriftType(drift_type), score=score,
            threshold=threshold, is_drifting=bool(is_drifting), detail=json.loads(detail_json), computed_at=computed_at,
        )

    def close(self) -> None:
        self._conn.close()
