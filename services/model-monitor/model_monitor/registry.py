"""ModelRegistry — versioned model metadata + deployment stage, backed
by SQLite (same "own SQL layer, self-contained, no cross-service
import" convention `feature-store/feature_store/offline_store.py`
already established for this project).

Design decision — registry rows hold `artifact_path`, not the model
artifact itself: model binaries (`.joblib` files, tens of KB to
several MB) belong on the shared `aisoc_models` volume `ai-engine`
already writes to and mounts, exactly where they already are. Making
this table the *source of truth for which path is live at which
deployment stage*, rather than a duplicate artifact store, is what lets
shadow/canary routing (`deployment.py`) resolve "load this version's
model" with one lookup instead of guessing a filename convention.

Design decision — promoting a version to PRODUCTION automatically
archives whatever version previously held that stage, in the same
transaction: "two versions both marked PRODUCTION for the same model"
is not a state this registry allows to exist, even momentarily, because
`deployment.py`'s canary routing logic depends on `get_production_version()`
returning exactly one answer. SHADOW and CANARY stages don't get this
exclusivity constraint — running two shadow candidates side by side, or
two canaries splitting different traffic slices, are both legitimate.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from .models import DeploymentStage, ModelVersion

_SCHEMA = """
CREATE TABLE IF NOT EXISTS model_versions (
    model_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    artifact_path TEXT NOT NULL,
    stage TEXT NOT NULL,
    training_metrics TEXT NOT NULL,
    canary_traffic_pct REAL NOT NULL DEFAULT 0.0,
    registered_at REAL NOT NULL,
    promoted_at REAL,
    PRIMARY KEY (model_name, version)
);
"""

_INDEX = """
CREATE INDEX IF NOT EXISTS idx_model_versions_stage ON model_versions (model_name, stage);
"""


class ModelRegistry:
    def __init__(self, db_path: str | Path) -> None:
        self._path = Path(db_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        with self._conn:
            self._conn.execute(_SCHEMA)
            self._conn.execute(_INDEX)

    def register_version(
        self, model_name: str, artifact_path: str, training_metrics: dict[str, float]
    ) -> ModelVersion:
        """Always registers into STAGING -- a freshly trained model has
        no traffic-serving privileges until something (an operator, or
        `retraining.py`'s trigger evaluation) explicitly promotes it.
        Version numbers are per-model_name and monotonically increasing,
        never reused even if earlier versions are later archived."""
        cur = self._conn.cursor()
        cur.execute("SELECT MAX(version) FROM model_versions WHERE model_name = ?", (model_name,))
        row = cur.fetchone()
        next_version = (row[0] or 0) + 1

        version_obj = ModelVersion(
            model_name=model_name, version=next_version, artifact_path=artifact_path,
            stage=DeploymentStage.STAGING, training_metrics=training_metrics,
        )
        with self._conn:
            self._conn.execute(
                "INSERT INTO model_versions "
                "(model_name, version, artifact_path, stage, training_metrics, canary_traffic_pct, registered_at, promoted_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (
                    version_obj.model_name, version_obj.version, version_obj.artifact_path,
                    version_obj.stage.value, json.dumps(version_obj.training_metrics),
                    version_obj.canary_traffic_pct, version_obj.registered_at, version_obj.promoted_at,
                ),
            )
        return version_obj

    def promote(
        self, model_name: str, version: int, stage: DeploymentStage, canary_traffic_pct: float = 0.0
    ) -> ModelVersion:
        existing = self.get_version(model_name, version)
        if existing is None:
            raise KeyError(f"no such model version: {model_name} v{version}")

        now = time.time()
        with self._conn:
            if stage == DeploymentStage.PRODUCTION:
                # Exclusivity constraint -- see this module's docstring.
                self._conn.execute(
                    "UPDATE model_versions SET stage = ? WHERE model_name = ? AND stage = ? AND version != ?",
                    (DeploymentStage.ARCHIVED.value, model_name, DeploymentStage.PRODUCTION.value, version),
                )
            self._conn.execute(
                "UPDATE model_versions SET stage = ?, canary_traffic_pct = ?, promoted_at = ? "
                "WHERE model_name = ? AND version = ?",
                (stage.value, canary_traffic_pct, now, model_name, version),
            )
        return self.get_version(model_name, version)  # type: ignore[return-value]

    def get_version(self, model_name: str, version: int) -> ModelVersion | None:
        cur = self._conn.cursor()
        cur.execute(
            "SELECT artifact_path, stage, training_metrics, canary_traffic_pct, registered_at, promoted_at "
            "FROM model_versions WHERE model_name = ? AND version = ?",
            (model_name, version),
        )
        row = cur.fetchone()
        if row is None:
            return None
        return self._row_to_version(model_name, version, row)

    def get_production_version(self, model_name: str) -> ModelVersion | None:
        versions = self.get_stage_versions(model_name, DeploymentStage.PRODUCTION)
        return versions[0] if versions else None

    def get_stage_versions(self, model_name: str, stage: DeploymentStage) -> list[ModelVersion]:
        cur = self._conn.cursor()
        cur.execute(
            "SELECT version, artifact_path, stage, training_metrics, canary_traffic_pct, registered_at, promoted_at "
            "FROM model_versions WHERE model_name = ? AND stage = ? ORDER BY version DESC",
            (model_name, stage.value),
        )
        return [self._row_to_version(model_name, r[0], r[1:]) for r in cur.fetchall()]

    def list_versions(self, model_name: str) -> list[ModelVersion]:
        cur = self._conn.cursor()
        cur.execute(
            "SELECT version, artifact_path, stage, training_metrics, canary_traffic_pct, registered_at, promoted_at "
            "FROM model_versions WHERE model_name = ? ORDER BY version DESC",
            (model_name,),
        )
        return [self._row_to_version(model_name, r[0], r[1:]) for r in cur.fetchall()]

    def list_model_names(self) -> list[str]:
        cur = self._conn.cursor()
        cur.execute("SELECT DISTINCT model_name FROM model_versions ORDER BY model_name")
        return [r[0] for r in cur.fetchall()]

    @staticmethod
    def _row_to_version(model_name: str, version: int, row: tuple) -> ModelVersion:
        artifact_path, stage, training_metrics_json, canary_traffic_pct, registered_at, promoted_at = row
        return ModelVersion(
            model_name=model_name, version=version, artifact_path=artifact_path,
            stage=DeploymentStage(stage), training_metrics=json.loads(training_metrics_json),
            canary_traffic_pct=canary_traffic_pct, registered_at=registered_at, promoted_at=promoted_at,
        )

    def close(self) -> None:
        self._conn.close()
