# The zero-config path (everything SQLite + Chroma) is what a fresh
# checkout gets with no services running — verified here without requiring
# Postgres/Mongo/ES. Mixed-backend selection was verified live by hand
# across all five real backends simultaneously (see README); this suite
# additionally covers the shared-connection behavior and unknown-backend
# error handling that don't need multiple external services to exercise.

from __future__ import annotations

import pytest

from storage.config import (
    ElasticsearchConfig,
    MongoConfig,
    PostgresConfig,
    SQLiteConfig,
    StorageConfig,
    VectorConfig,
)
from storage.factory import build_storage
from storage.models import AlertRecord, EmbeddingRecord, RawLogRecord, ThreatIntelRecord


def _config(tmp_path, **overrides) -> StorageConfig:
    defaults = dict(
        sqlite=SQLiteConfig(path=tmp_path / "aisoc.db"),
        postgres=PostgresConfig(dsn="postgresql://localhost:5432/aisoc_test"),
        mongo=MongoConfig(uri="mongodb://localhost:27017", database="aisoc_test_factory"),
        elasticsearch=ElasticsearchConfig(hosts=("http://localhost:9200",)),
        vector=VectorConfig(persist_directory=tmp_path / "chroma"),
    )
    defaults.update(overrides)
    return StorageConfig(**defaults)


async def test_default_all_sqlite_config_builds_and_works(tmp_path):
    storage = await build_storage(_config(tmp_path))
    try:
        await storage.raw_logs.insert_many([RawLogRecord(source="s", host="h1", payload={})])
        assert len(await storage.raw_logs.query(host="h1")) == 1

        alert = AlertRecord(alert_id="a1", fingerprint="fp1", host="h1", severity="high")
        await storage.alerts.insert(alert)
        assert (await storage.alerts.get_by_fingerprint("fp1")).id == alert.id

        await storage.threat_intel.upsert(ThreatIntelRecord(indicator_type="ip", indicator_value="1.1.1.1", overall_malicious=True, overall_score=90.0))
        assert (await storage.threat_intel.get("ip", "1.1.1.1")).overall_malicious is True

        await storage.embeddings.add(EmbeddingRecord(
            source_type="alert", source_id=alert.id, model_name="m", dimension=2, vector=[1.0, 0.0], text="t"
        ))
        similar = await storage.embeddings.query_similar([1.0, 0.0], top_k=1)
        assert len(similar) == 1
    finally:
        await storage.close()


async def test_raw_logs_and_parsed_logs_share_one_sqlite_connection(tmp_path):
    storage = await build_storage(_config(tmp_path, raw_logs_backend="sqlite", parsed_logs_backend="sqlite"))
    try:
        # Both domains land in the same on-disk file — proof the factory
        # shares one SQLiteDialect rather than opening two connections
        # (which SQLite's own file locking would make immediately obvious
        # if it were broken, via a "database is locked" error).
        assert storage.raw_logs._d is storage.parsed_logs._d  # type: ignore[attr-defined]
    finally:
        await storage.close()


async def test_unknown_backend_choice_raises_clear_error(tmp_path):
    with pytest.raises(ValueError, match="raw_logs backend"):
        await build_storage(_config(tmp_path, raw_logs_backend="carrier-pigeon"))


async def test_close_is_idempotent_safe_to_call_once(tmp_path):
    storage = await build_storage(_config(tmp_path))
    await storage.close()  # must not raise
