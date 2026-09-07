"""Read-only view onto `model-monitor`'s SQLite registry and metrics
store, on the shared volume that service already writes to.

Design decision — this reads `model-monitor`'s SQLite files directly,
not its Python objects: same "communicate through the published data
contract, not code" principle `app/config.py`'s own docstring already
states for why this API reads JSONL files instead of calling the other
six engines' internals — SQLite files on a shared volume are that same
contract, just a different storage shape than JSONL for this
particular producer. The table layouts here are a deliberate, minimal
duplicate of `model-monitor/model_monitor/registry.py` and `store.py`'s
own schemas (read-only `SELECT`s only, this service never writes to
these files) -- the per-service isolation convention this project uses
everywhere else.

Design decision — every method degrades to an empty result, never
raises, when the underlying SQLite file doesn't exist yet: a fresh
deployment with no models trained/registered yet is a normal, expected
state (the same "is_demo" graceful-empty philosophy `DataStore` already
follows for JSONL logs that haven't been written yet), not an error
condition the dashboard should surface as a 500.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


class ModelMonitorReader:
    def __init__(self, registry_db_path: Path, metrics_db_path: Path) -> None:
        self._registry_db_path = registry_db_path
        self._metrics_db_path = metrics_db_path

    def _connect(self, path: Path) -> sqlite3.Connection | None:
        if not path.exists():
            return None
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        return conn

    # ------------------------------------------------------------------ registry
    def list_models(self) -> list[str]:
        conn = self._connect(self._registry_db_path)
        if conn is None:
            return []
        try:
            cur = conn.execute("SELECT DISTINCT model_name FROM model_versions ORDER BY model_name")
            return [row["model_name"] for row in cur.fetchall()]
        finally:
            conn.close()

    def list_versions(self, model_name: str) -> list[dict[str, Any]]:
        conn = self._connect(self._registry_db_path)
        if conn is None:
            return []
        try:
            cur = conn.execute(
                "SELECT version, artifact_path, stage, training_metrics, canary_traffic_pct, registered_at, promoted_at "
                "FROM model_versions WHERE model_name = ? ORDER BY version DESC",
                (model_name,),
            )
            return [
                {
                    "model_name": model_name,
                    "version": row["version"],
                    "artifact_path": row["artifact_path"],
                    "stage": row["stage"],
                    "training_metrics": json.loads(row["training_metrics"]),
                    "canary_traffic_pct": row["canary_traffic_pct"],
                    "registered_at": row["registered_at"],
                    "promoted_at": row["promoted_at"],
                }
                for row in cur.fetchall()
            ]
        finally:
            conn.close()

    # ------------------------------------------------------------------ metrics
    def get_metrics_history(self, model_name: str, version: int, limit: int = 50) -> list[dict[str, Any]]:
        conn = self._connect(self._metrics_db_path)
        if conn is None:
            return []
        try:
            # avg_latency_ms is a correlated subquery, not a stored
            # snapshot column: model-monitor's own `MetricSnapshot`
            # dataclass deliberately keeps latency out of the persisted
            # snapshot (see model_monitor/store.py's get_average_latency_ms,
            # a separate query), so this recomputes it here over the exact
            # same [window_start, window_end) each snapshot already
            # describes, from the same predictions rows that fed the
            # snapshot's precision/recall/f1 -- NULL (not 0) when nothing
            # in that window had a measured latency.
            cur = conn.execute(
                "SELECT ms.window_start, ms.window_end, ms.n_samples, ms.precision, ms.recall, ms.f1, ms.roc_auc, "
                "ms.false_positive_rate, ms.false_negative_rate, ms.computed_at, "
                "(SELECT AVG(p.latency_ms) FROM predictions p WHERE p.model_name = ms.model_name "
                " AND p.version = ms.version AND p.timestamp >= ms.window_start AND p.timestamp < ms.window_end "
                " AND p.latency_ms IS NOT NULL) AS avg_latency_ms "
                "FROM metric_snapshots ms WHERE ms.model_name = ? AND ms.version = ? "
                "ORDER BY ms.computed_at DESC LIMIT ?",
                (model_name, version, limit),
            )
            return [dict(row) for row in cur.fetchall()]
        finally:
            conn.close()

    def get_latest_metrics(self, model_name: str, version: int) -> dict[str, Any] | None:
        history = self.get_metrics_history(model_name, version, limit=1)
        return history[0] if history else None

    # ------------------------------------------------------------------ drift
    def get_latest_drift(self, model_name: str, version: int) -> list[dict[str, Any]]:
        conn = self._connect(self._metrics_db_path)
        if conn is None:
            return []
        try:
            cur = conn.execute(
                "SELECT drift_type, score, threshold, is_drifting, detail, MAX(computed_at) as computed_at "
                "FROM drift_reports WHERE model_name = ? AND version = ? GROUP BY drift_type",
                (model_name, version),
            )
            return [
                {
                    "drift_type": row["drift_type"],
                    "score": row["score"],
                    "threshold": row["threshold"],
                    "is_drifting": bool(row["is_drifting"]),
                    "detail": json.loads(row["detail"]),
                    "computed_at": row["computed_at"],
                }
                for row in cur.fetchall()
            ]
        finally:
            conn.close()

    # ------------------------------------------------------------------ confidence distribution
    def get_confidence_distribution(
        self, model_name: str, version: int, since: float, n_bins: int = 10
    ) -> dict[str, Any]:
        """Bucketed directly here in pure Python (no numpy dependency
        added to this lightweight API service just for a 10-bucket
        histogram) rather than importing `model-monitor`'s own
        `compute_confidence_distribution()` -- same per-service
        isolation reasoning as everywhere else, proportionate to how
        small this computation actually is.
        """
        conn = self._connect(self._metrics_db_path)
        bin_counts = [0] * n_bins
        confidences: list[float] = []
        if conn is not None:
            try:
                cur = conn.execute(
                    "SELECT confidence FROM predictions WHERE model_name = ? AND version = ? AND timestamp >= ?",
                    (model_name, version, since),
                )
                confidences = [row["confidence"] for row in cur.fetchall()]
            finally:
                conn.close()

        for c in confidences:
            bucket = min(int(c * n_bins), n_bins - 1) if 0.0 <= c <= 1.0 else None
            if bucket is not None:
                bin_counts[bucket] += 1

        bin_edges = [i / n_bins for i in range(n_bins + 1)]
        n = len(confidences)
        mean = sum(confidences) / n if n else 0.0
        return {"n_samples": n, "bin_edges": bin_edges, "bin_counts": bin_counts, "mean": mean}
