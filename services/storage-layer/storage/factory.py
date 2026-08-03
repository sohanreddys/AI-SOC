# The single entry point the rest of AI-SOC is meant to import: build a
# `Storage` once at process startup, get back six repositories, never
# touch a specific backend's client library directly. Which concrete
# backend answers each domain is entirely a config decision (see
# config.py's `*_backend` fields) — swapping raw_logs from SQLite to
# Elasticsearch is an environment variable, not a code change, because
# every backend for a domain implements that domain's ABC from
# backends/base.py identically.
#
# Connections are created lazily and shared: if raw_logs and parsed_logs
# are both configured for `sqlite`, they share one SQLiteDialect (one
# connection) rather than opening two. Schema/index setup happens once,
# right after a connection is first created, so `build_storage()` returns
# a `Storage` that's immediately ready to use — no separate "run migrations"
# step for a fresh environment.

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Awaitable, Callable

from .backends.base import (
    AlertRepository,
    EmbeddingRepository,
    ParsedLogRepository,
    RawLogRepository,
    SummaryRepository,
    ThreatIntelRepository,
)
from .backends.elasticsearch_backend import ParsedLogElasticsearchRepository, RawLogElasticsearchRepository
from .backends.mongo_backend import AlertMongoRepository, SummaryMongoRepository, ThreatIntelMongoRepository
from .backends.sql.dialect import PostgresDialect, SQLDialect, SQLiteDialect
from .backends.sql.repositories import (
    AlertSQLRepository,
    ParsedLogSQLRepository,
    RawLogSQLRepository,
    SummarySQLRepository,
    ThreatIntelSQLRepository,
)
from .backends.vector_backend import VectorChromaRepository
from .config import StorageConfig, load_config


@dataclass(slots=True)
class Storage:
    raw_logs: RawLogRepository
    parsed_logs: ParsedLogRepository
    alerts: AlertRepository
    summaries: SummaryRepository
    threat_intel: ThreatIntelRepository
    embeddings: EmbeddingRepository
    _closers: list[Callable[[], Awaitable[None]]] = field(default_factory=list, repr=False)

    async def close(self) -> None:
        for closer in self._closers:
            await closer()


class _ConnectionCache:
    """Lazily builds and shares one connection per backend technology,
    regardless of how many domains are configured to use it."""

    def __init__(self, config: StorageConfig) -> None:
        self._config = config
        self._sqlite: SQLDialect | None = None
        self._postgres: SQLDialect | None = None
        self._mongo_db = None
        self._es_client = None
        self.closers: list[Callable[[], Awaitable[None]]] = []

    async def sqlite(self) -> SQLDialect:
        if self._sqlite is None:
            self._sqlite = SQLiteDialect(self._config.sqlite.path)
            self.closers.append(self._sqlite.close)
        return self._sqlite

    async def postgres(self) -> SQLDialect:
        if self._postgres is None:
            self._postgres = await PostgresDialect.connect(self._config.postgres.dsn)
            self.closers.append(self._postgres.close)
        return self._postgres

    async def mongo(self):
        if self._mongo_db is None:
            from motor.motor_asyncio import AsyncIOMotorClient

            client = AsyncIOMotorClient(self._config.mongo.uri)
            self._mongo_db = client[self._config.mongo.database]

            async def _close() -> None:
                client.close()

            self.closers.append(_close)
        return self._mongo_db

    async def elasticsearch(self):
        if self._es_client is None:
            from elasticsearch import AsyncElasticsearch

            self._es_client = AsyncElasticsearch(hosts=list(self._config.elasticsearch.hosts))
            self.closers.append(self._es_client.close)
        return self._es_client


async def _build_raw_logs(backend: str, cache: _ConnectionCache) -> RawLogRepository:
    if backend in ("sqlite", "postgres"):
        dialect = await (cache.sqlite() if backend == "sqlite" else cache.postgres())
        repo = RawLogSQLRepository(dialect)
        await dialect.ensure_schema(repo.ddl())
        return repo
    if backend == "elasticsearch":
        client = await cache.elasticsearch()
        repo = RawLogElasticsearchRepository(client)
        await repo.ensure_index_template()
        return repo
    raise ValueError(f"unsupported raw_logs backend: {backend!r}")


async def _build_parsed_logs(backend: str, cache: _ConnectionCache) -> ParsedLogRepository:
    if backend in ("sqlite", "postgres"):
        dialect = await (cache.sqlite() if backend == "sqlite" else cache.postgres())
        repo = ParsedLogSQLRepository(dialect)
        await dialect.ensure_schema(repo.ddl())
        return repo
    if backend == "elasticsearch":
        client = await cache.elasticsearch()
        repo = ParsedLogElasticsearchRepository(client)
        await repo.ensure_index_template()
        return repo
    raise ValueError(f"unsupported parsed_logs backend: {backend!r}")


async def _build_alerts(backend: str, cache: _ConnectionCache) -> AlertRepository:
    if backend in ("sqlite", "postgres"):
        dialect = await (cache.sqlite() if backend == "sqlite" else cache.postgres())
        repo = AlertSQLRepository(dialect)
        await dialect.ensure_schema(repo.ddl())
        return repo
    if backend == "mongodb":
        db = await cache.mongo()
        repo = AlertMongoRepository(db)
        await repo.ensure_indexes()
        return repo
    raise ValueError(f"unsupported alerts backend: {backend!r}")


async def _build_summaries(backend: str, cache: _ConnectionCache) -> SummaryRepository:
    if backend in ("sqlite", "postgres"):
        dialect = await (cache.sqlite() if backend == "sqlite" else cache.postgres())
        repo = SummarySQLRepository(dialect)
        await dialect.ensure_schema(repo.ddl())
        return repo
    if backend == "mongodb":
        db = await cache.mongo()
        repo = SummaryMongoRepository(db)
        await repo.ensure_indexes()
        return repo
    raise ValueError(f"unsupported summaries backend: {backend!r}")


async def _build_threat_intel(backend: str, cache: _ConnectionCache) -> ThreatIntelRepository:
    if backend in ("sqlite", "postgres"):
        dialect = await (cache.sqlite() if backend == "sqlite" else cache.postgres())
        repo = ThreatIntelSQLRepository(dialect)
        await dialect.ensure_schema(repo.ddl())
        return repo
    if backend == "mongodb":
        db = await cache.mongo()
        repo = ThreatIntelMongoRepository(db)
        await repo.ensure_indexes()
        return repo
    raise ValueError(f"unsupported threat_intel backend: {backend!r}")


async def build_storage(config: StorageConfig | None = None) -> Storage:
    config = config or load_config()
    cache = _ConnectionCache(config)

    raw_logs = await _build_raw_logs(config.raw_logs_backend, cache)
    parsed_logs = await _build_parsed_logs(config.parsed_logs_backend, cache)
    alerts = await _build_alerts(config.alerts_backend, cache)
    summaries = await _build_summaries(config.summaries_backend, cache)
    threat_intel = await _build_threat_intel(config.threat_intel_backend, cache)
    embeddings = VectorChromaRepository.persistent(config.vector.persist_directory)

    return Storage(
        raw_logs=raw_logs,
        parsed_logs=parsed_logs,
        alerts=alerts,
        summaries=summaries,
        threat_intel=threat_intel,
        embeddings=embeddings,
        _closers=cache.closers,
    )
