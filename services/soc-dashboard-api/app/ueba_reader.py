"""Read-only view onto `ueba-engine`'s SQLite store, on the shared
volume that service already writes to.

Design decision — same reasoning as `model_monitor_reader.py`'s own
docstring: this reads `ueba-engine`'s SQLite file directly (read-only
`SELECT`s only, this API never writes to it), a deliberate minimal
duplicate of `ueba-engine/ueba_engine/store.py`'s own table layouts,
following the per-service isolation convention this project uses
everywhere else. Every method degrades to an empty result, never
raises, when the underlying file doesn't exist yet -- a fresh
deployment with no entities scored yet is a normal state, not an error.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


class UEBAReader:
    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path

    def _connect(self) -> sqlite3.Connection | None:
        if not self._db_path.exists():
            return None
        conn = sqlite3.connect(f"file:{self._db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        return conn

    def top_risk_entities(self, entity_type: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        conn = self._connect()
        if conn is None:
            return []
        try:
            query = """
                SELECT entity_type, entity_id, total_score, isolation_forest_score, scored_at
                FROM entity_scores s
                WHERE s.scored_at = (
                    SELECT MAX(scored_at) FROM entity_scores s2
                    WHERE s2.entity_type = s.entity_type AND s2.entity_id = s.entity_id
                )
            """
            params: list[Any] = []
            if entity_type is not None:
                query += " AND s.entity_type = ?"
                params.append(entity_type)
            query += " ORDER BY total_score DESC LIMIT ?"
            params.append(limit)
            cur = conn.execute(query, params)
            return [dict(row) for row in cur.fetchall()]
        finally:
            conn.close()

    def entity_score_history(self, entity_type: str, entity_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Chronological (oldest first) score history for one entity --
        the feed a "baseline vs actual" chart plots directly."""
        conn = self._connect()
        if conn is None:
            return []
        try:
            cur = conn.execute(
                "SELECT entity_type, entity_id, total_score, isolation_forest_score, z_scores, factors, scored_at "
                "FROM entity_scores WHERE entity_type = ? AND entity_id = ? ORDER BY scored_at DESC LIMIT ?",
                (entity_type, entity_id, limit),
            )
            rows = [
                {
                    "entity_type": row["entity_type"], "entity_id": row["entity_id"], "total_score": row["total_score"],
                    "isolation_forest_score": row["isolation_forest_score"], "z_scores": json.loads(row["z_scores"]),
                    "factors": json.loads(row["factors"]), "scored_at": row["scored_at"],
                }
                for row in cur.fetchall()
            ]
            return list(reversed(rows))
        finally:
            conn.close()

    def recent_findings(
        self, entity_type: str | None = None, entity_id: str | None = None,
        category: str | None = None, limit: int = 100,
    ) -> list[dict[str, Any]]:
        conn = self._connect()
        if conn is None:
            return []
        try:
            query = "SELECT category, entity_type, entity_id, title, description, severity_points, evidence, detected_at FROM findings"
            clauses, params = [], []
            if entity_type is not None:
                clauses.append("entity_type = ?")
                params.append(entity_type)
            if entity_id is not None:
                clauses.append("entity_id = ?")
                params.append(entity_id)
            if category is not None:
                clauses.append("category = ?")
                params.append(category)
            if clauses:
                query += " WHERE " + " AND ".join(clauses)
            query += " ORDER BY detected_at DESC LIMIT ?"
            params.append(limit)
            cur = conn.execute(query, params)
            return [
                {
                    "category": row["category"], "entity_type": row["entity_type"], "entity_id": row["entity_id"],
                    "title": row["title"], "description": row["description"], "severity_points": row["severity_points"],
                    "evidence": json.loads(row["evidence"]), "detected_at": row["detected_at"],
                }
                for row in cur.fetchall()
            ]
        finally:
            conn.close()
