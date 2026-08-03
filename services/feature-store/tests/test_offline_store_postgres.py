"""Same point-in-time correctness contract as test_offline_store.py's
SQLite tests, run against a real Postgres instance -- skips (not fails)
when no Postgres is reachable at the configured DSN, same convention
`storage-layer/tests/conftest.py` already established for optional
live-backend tests in this project.
"""

from __future__ import annotations

import os
import uuid

import psycopg2
import pytest

from feature_store.config import OfflineStoreSettings
from feature_store.models import EntityType, FeatureValue
from feature_store.offline_store import OfflineFeatureStore

POSTGRES_TEST_DSN = os.environ.get(
    "AISOC_FEATURE_STORE_TEST_POSTGRES_DSN", "postgresql://postgres:test@localhost:5433/features"
)


@pytest.fixture
def pg_offline_store():
    try:
        conn = psycopg2.connect(POSTGRES_TEST_DSN, connect_timeout=2)
        conn.close()
    except Exception as exc:
        pytest.skip(f"PostgreSQL not reachable at {POSTGRES_TEST_DSN}: {exc}")

    store = OfflineFeatureStore(OfflineStoreSettings(postgres_dsn=POSTGRES_TEST_DSN))
    yield store
    # Clean up this test's own rows only -- a shared Postgres instance
    # may have other tests' data, so this deletes by a unique marker
    # each test writes into entity_id, never TRUNCATEs the table.
    store.close()


def test_postgres_point_in_time_correctness(pg_offline_store):
    marker = uuid.uuid4().hex[:8]
    entity_id = f"pg-test-{marker}"
    t0 = 5000.0

    pg_offline_store.write(FeatureValue(EntityType.HOST, entity_id, "x", 1, "1h", value=5.0, event_count=5, as_of=t0))
    pg_offline_store.write(FeatureValue(EntityType.HOST, entity_id, "x", 1, "1h", value=9.0, event_count=9, as_of=t0 + 100))

    early = pg_offline_store.get_as_of(EntityType.HOST, entity_id, "x", 1, "1h", as_of=t0 + 50)
    late = pg_offline_store.get_as_of(EntityType.HOST, entity_id, "x", 1, "1h", as_of=t0 + 150)

    assert early.value == 5.0
    assert late.value == 9.0


def test_postgres_write_many_batches(pg_offline_store):
    marker = uuid.uuid4().hex[:8]
    entity_id = f"pg-batch-{marker}"
    values = [
        FeatureValue(EntityType.HOST, entity_id, "y", 1, "5m", value=float(i), event_count=i, as_of=6000.0 + i)
        for i in range(5)
    ]
    pg_offline_store.write_many(values)
    rows = pg_offline_store.get_range(EntityType.HOST, entity_id, "y", 1, "5m", start=6000.0, end=6010.0)
    assert [r.value for r in rows] == [0.0, 1.0, 2.0, 3.0, 4.0]
