"""OfflineFeatureStore -- the append-only historical record every
"as of a past moment" query (training-set construction, incident
retrospectives, "what did this host's behavior look like right before
the alert fired") reads from.

Design decision — append-only (`INSERT`, never `UPDATE`), one row per
materialization: the online store (Redis) always holds "the current
value," overwritten in place on every update -- correct for serving,
useless for history. This store keeps every snapshot the pipeline ever
took, so `get_as_of(entity, feature, timestamp)` can answer "what was
this feature's value at that exact moment," not just "what is it now."
Same reasoning `endpoint-telemetry-framework`'s `RotatingJSONLWriter`
and every other append-only log in this project already applies, here
applied to structured feature rows instead of JSONL events.

Design decision — point-in-time correctness is load-bearing, not a nice-
to-have: `get_as_of()` returns the *latest row with `as_of <= the
requested timestamp`* -- never a row from after it. Feeding a training
pipeline a feature value that was only true *after* the label it's
paired with is the single most common, hardest-to-detect way a feature
store silently leaks the future into a model (the label becomes
trivially "predictable" using information that wouldn't have existed
yet at inference time). Every query method in this module is written to
make that leak structurally impossible rather than relying on every
caller remembering to filter it out themselves.

Design decision — SQLite by default, Postgres via an env-provided DSN,
same convention `storage-layer/storage/config.py` already established
for this whole project: a fresh checkout works with zero setup; a real
deployment sizing for concurrent writers points
`AISOC_FEATURE_STORE_POSTGRES_DSN` at a real Postgres instead. Reim-
plemented here rather than importing `storage-layer`'s own SQL backend,
per the per-service isolation convention this project already documents
extensively (see `endpoint-telemetry-framework/FOLDER_STRUCTURE.md`).
"""

from __future__ import annotations

import logging
import sqlite3
import time
from pathlib import Path
from typing import Any

from .config import OfflineStoreSettings, load_settings
from .models import EntityType, FeatureValue

logger = logging.getLogger("feature_store.offline_store")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS feature_values (
    id {id_type},
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    feature_name TEXT NOT NULL,
    feature_version INTEGER NOT NULL,
    window_name TEXT NOT NULL,
    value DOUBLE PRECISION NOT NULL,
    event_count INTEGER NOT NULL,
    as_of DOUBLE PRECISION NOT NULL,
    computed_at DOUBLE PRECISION NOT NULL
);
"""

# Point-in-time reads filter on (entity_type, entity_id, feature_name,
# feature_version, window_name) and then take the latest as_of <= a
# cutoff -- this index makes that a single index range scan instead of
# a full table scan, which matters once this table has millions of
# historical snapshot rows.
_INDEX = """
CREATE INDEX IF NOT EXISTS idx_feature_values_lookup
ON feature_values (entity_type, entity_id, feature_name, feature_version, window_name, as_of);
"""


class OfflineFeatureStore:
    def __init__(self, settings: OfflineStoreSettings | None = None) -> None:
        self._settings = settings or load_settings().offline
        self._is_postgres = bool(self._settings.postgres_dsn)
        self._conn = self._connect()
        self._init_schema()

    def _connect(self):
        if self._is_postgres:
            import psycopg2

            return psycopg2.connect(self._settings.postgres_dsn)
        self._settings.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._settings.sqlite_path), check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_schema(self) -> None:
        id_type = "SERIAL PRIMARY KEY" if self._is_postgres else "INTEGER PRIMARY KEY AUTOINCREMENT"
        with self._conn:
            cur = self._conn.cursor()
            cur.execute(_SCHEMA.format(id_type=id_type))
            cur.execute(_INDEX)
        if not self._is_postgres:
            self._conn.commit()

    def _placeholder(self) -> str:
        return "%s" if self._is_postgres else "?"

    def write(self, value: FeatureValue) -> None:
        self.write_many([value])

    def write_many(self, values: list[FeatureValue]) -> None:
        if not values:
            return
        p = self._placeholder()
        sql = (
            f"INSERT INTO feature_values "
            f"(entity_type, entity_id, feature_name, feature_version, window_name, value, event_count, as_of, computed_at) "
            f"VALUES ({p},{p},{p},{p},{p},{p},{p},{p},{p})"
        )
        rows = [
            (
                v.entity_type.value, v.entity_id, v.feature_name, v.feature_version,
                v.window_name, v.value, v.event_count, v.as_of, v.computed_at,
            )
            for v in values
        ]
        cur = self._conn.cursor()
        cur.executemany(sql, rows)
        self._conn.commit()

    def get_as_of(
        self,
        entity_type: EntityType,
        entity_id: str,
        feature_name: str,
        feature_version: int,
        window_name: str,
        as_of: float | None = None,
    ) -> FeatureValue | None:
        """The core point-in-time query: the latest snapshot with
        `as_of <= the requested timestamp` (defaults to now, i.e. "the
        latest known value"). Returns None if no snapshot existed yet
        at that point in time -- an honest "unknown," never a
        fabricated zero.
        """
        as_of = as_of if as_of is not None else time.time()
        p = self._placeholder()
        sql = (
            f"SELECT value, event_count, as_of, computed_at FROM feature_values "
            f"WHERE entity_type={p} AND entity_id={p} AND feature_name={p} "
            f"AND feature_version={p} AND window_name={p} AND as_of<={p} "
            f"ORDER BY as_of DESC LIMIT 1"
        )
        cur = self._conn.cursor()
        cur.execute(sql, (entity_type.value, entity_id, feature_name, feature_version, window_name, as_of))
        row = cur.fetchone()
        if row is None:
            return None
        value, event_count, row_as_of, computed_at = row
        return FeatureValue(
            entity_type=entity_type, entity_id=entity_id, feature_name=feature_name,
            feature_version=feature_version, window_name=window_name,
            value=value, event_count=event_count, as_of=row_as_of, computed_at=computed_at,
        )

    def get_range(
        self,
        entity_type: EntityType,
        entity_id: str,
        feature_name: str,
        feature_version: int,
        window_name: str,
        start: float,
        end: float,
    ) -> list[FeatureValue]:
        """Every snapshot in [start, end] -- for plotting a feature's
        history or an incident retrospective, not single-point lookup."""
        p = self._placeholder()
        sql = (
            f"SELECT value, event_count, as_of, computed_at FROM feature_values "
            f"WHERE entity_type={p} AND entity_id={p} AND feature_name={p} "
            f"AND feature_version={p} AND window_name={p} AND as_of BETWEEN {p} AND {p} "
            f"ORDER BY as_of ASC"
        )
        cur = self._conn.cursor()
        cur.execute(sql, (entity_type.value, entity_id, feature_name, feature_version, window_name, start, end))
        return [
            FeatureValue(
                entity_type=entity_type, entity_id=entity_id, feature_name=feature_name,
                feature_version=feature_version, window_name=window_name,
                value=row[0], event_count=row[1], as_of=row[2], computed_at=row[3],
            )
            for row in cur.fetchall()
        ]

    def close(self) -> None:
        self._conn.close()
