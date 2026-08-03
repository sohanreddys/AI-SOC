"""SQLite persistence: per-feature baselines (so the engine survives a
restart without forgetting months of learned behavior), a timeseries of
composite scores, and a timeseries of findings -- three tables, matching
the shape `model-monitor/model_monitor/store.py` already established for
this project (one held-open WAL connection, `CREATE TABLE IF NOT EXISTS`
schema run once at startup, no migration framework, epoch-float
timestamps, JSON-serialized nested fields in TEXT columns).

`entity_scores` and `findings` are separate append-only tables rather
than one table with a nested findings blob: `findings` needs its own
indexed timeseries (an analyst filtering "show me every credential_abuse
finding this week" shouldn't have to deserialize every score row to get
there), while `entity_scores` is the lighter-weight row a baseline-vs-
actual chart scans over.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .config import default_db_path
from .models import DetectionCategory, EntityScore, EntityType, FeatureBaseline, Finding, RiskFactor

_SCHEMA = """
CREATE TABLE IF NOT EXISTS entity_baselines (
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    feature_name TEXT NOT NULL,
    mean REAL NOT NULL,
    variance REAL NOT NULL,
    n_observations INTEGER NOT NULL,
    last_updated REAL NOT NULL,
    PRIMARY KEY (entity_type, entity_id, feature_name)
);

CREATE TABLE IF NOT EXISTS entity_scores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    total_score REAL NOT NULL,
    isolation_forest_score REAL,
    z_scores TEXT NOT NULL,
    factors TEXT NOT NULL,
    scored_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_entity_scores_lookup ON entity_scores (entity_type, entity_id, scored_at);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity_points REAL NOT NULL,
    evidence TEXT NOT NULL,
    detected_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_lookup ON findings (entity_type, entity_id, detected_at);
CREATE INDEX IF NOT EXISTS idx_findings_category ON findings (category, detected_at);
"""


class UEBAStore:
    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path is not None else default_db_path()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        with self._conn:
            self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        self._conn.close()

    # -- baselines --------------------------------------------------------

    def save_baseline(self, entity_type: EntityType, entity_id: str, feature_name: str, baseline: FeatureBaseline) -> None:
        with self._conn:
            self._conn.execute(
                """INSERT INTO entity_baselines (entity_type, entity_id, feature_name, mean, variance, n_observations, last_updated)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT (entity_type, entity_id, feature_name)
                   DO UPDATE SET mean=excluded.mean, variance=excluded.variance,
                                 n_observations=excluded.n_observations, last_updated=excluded.last_updated""",
                (entity_type.value, entity_id, feature_name, baseline.mean, baseline.variance,
                 baseline.n_observations, baseline.last_updated),
            )

    def load_baselines(self, entity_type: EntityType, entity_id: str) -> dict[str, FeatureBaseline]:
        rows = self._conn.execute(
            "SELECT feature_name, mean, variance, n_observations, last_updated FROM entity_baselines "
            "WHERE entity_type = ? AND entity_id = ?",
            (entity_type.value, entity_id),
        ).fetchall()
        return {
            feature_name: FeatureBaseline(mean=mean, variance=variance, n_observations=n_observations, last_updated=last_updated)
            for feature_name, mean, variance, n_observations, last_updated in rows
        }

    # -- scores + findings --------------------------------------------------

    def save_score(self, score: EntityScore) -> int:
        """Writes one `entity_scores` row and one `findings` row per
        finding the composite score carried -- both are derived from the
        same `EntityScore`, so callers only make one call per scored
        window rather than having to remember two."""
        with self._conn:
            cursor = self._conn.execute(
                """INSERT INTO entity_scores (entity_type, entity_id, total_score, isolation_forest_score, z_scores, factors, scored_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (score.entity_type.value, score.entity_id, score.total_score, score.isolation_forest_score,
                 json.dumps(score.z_scores), json.dumps([_factor_to_dict(f) for f in score.factors]), score.scored_at),
            )
            score_row_id = cursor.lastrowid
            for finding in score.findings:
                self._conn.execute(
                    """INSERT INTO findings (category, entity_type, entity_id, title, description, severity_points, evidence, detected_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (finding.category.value, finding.entity_type.value, finding.entity_id, finding.title,
                     finding.description, finding.severity_points, json.dumps(finding.evidence), finding.detected_at),
                )
        return score_row_id

    def recent_scores(self, entity_type: EntityType | None = None, entity_id: str | None = None, limit: int = 100) -> list[dict]:
        query = "SELECT entity_type, entity_id, total_score, isolation_forest_score, z_scores, factors, scored_at FROM entity_scores"
        clauses, params = [], []
        if entity_type is not None:
            clauses.append("entity_type = ?")
            params.append(entity_type.value)
        if entity_id is not None:
            clauses.append("entity_id = ?")
            params.append(entity_id)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY scored_at DESC LIMIT ?"
        params.append(limit)
        rows = self._conn.execute(query, params).fetchall()
        return [
            {
                "entity_type": row[0], "entity_id": row[1], "total_score": row[2],
                "isolation_forest_score": row[3], "z_scores": json.loads(row[4]),
                "factors": json.loads(row[5]), "scored_at": row[6],
            }
            for row in rows
        ]

    def recent_findings(
        self, entity_type: EntityType | None = None, entity_id: str | None = None,
        category: DetectionCategory | None = None, limit: int = 100,
    ) -> list[dict]:
        query = "SELECT category, entity_type, entity_id, title, description, severity_points, evidence, detected_at FROM findings"
        clauses, params = [], []
        if entity_type is not None:
            clauses.append("entity_type = ?")
            params.append(entity_type.value)
        if entity_id is not None:
            clauses.append("entity_id = ?")
            params.append(entity_id)
        if category is not None:
            clauses.append("category = ?")
            params.append(category.value)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY detected_at DESC LIMIT ?"
        params.append(limit)
        rows = self._conn.execute(query, params).fetchall()
        return [
            {
                "category": row[0], "entity_type": row[1], "entity_id": row[2], "title": row[3],
                "description": row[4], "severity_points": row[5], "evidence": json.loads(row[6]), "detected_at": row[7],
            }
            for row in rows
        ]

    def top_risk_entities(self, entity_type: EntityType | None = None, limit: int = 20) -> list[dict]:
        """Latest score per entity, highest total_score first -- the
        primary feed for a risk-ranked entity table."""
        query = """
            SELECT entity_type, entity_id, total_score, isolation_forest_score, scored_at
            FROM entity_scores s
            WHERE s.scored_at = (
                SELECT MAX(scored_at) FROM entity_scores s2
                WHERE s2.entity_type = s.entity_type AND s2.entity_id = s.entity_id
            )
        """
        params: list = []
        if entity_type is not None:
            query += " AND s.entity_type = ?"
            params.append(entity_type.value)
        query += " ORDER BY total_score DESC LIMIT ?"
        params.append(limit)
        rows = self._conn.execute(query, params).fetchall()
        return [
            {"entity_type": row[0], "entity_id": row[1], "total_score": row[2], "isolation_forest_score": row[3], "scored_at": row[4]}
            for row in rows
        ]


def _factor_to_dict(factor: RiskFactor) -> dict:
    return {"name": factor.name, "points": factor.points, "description": factor.description}
