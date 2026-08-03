# Every fixture here talks to a real backend — a real SQLite file, a real
# local PostgreSQL/MongoDB/Elasticsearch instance (started via Homebrew
# for this project's development, see README), and a real embedded
# Chroma store. Nothing in this suite mocks a database client. Fixtures
# that need a running external service skip (not fail) when that service
# isn't reachable, so this suite degrades gracefully on a machine that
# only has SQLite/Chroma available — the same "config-driven, not
# hard-required" stance the storage layer itself takes.

from __future__ import annotations

import uuid

import pytest
import pytest_asyncio

POSTGRES_TEST_DSN = "postgresql://localhost:5432/aisoc_test"
MONGO_TEST_URI = "mongodb://localhost:27017"
MONGO_TEST_DB = "aisoc_test"
ES_TEST_HOSTS = ["http://localhost:9200"]


def unique_suffix() -> str:
    return uuid.uuid4().hex[:8]


@pytest_asyncio.fixture
async def sqlite_dialect(tmp_path):
    from storage.backends.sql.dialect import SQLiteDialect

    dialect = SQLiteDialect(tmp_path / "test.db")
    yield dialect
    await dialect.close()


@pytest_asyncio.fixture
async def postgres_dialect():
    from storage.backends.sql.dialect import PostgresDialect

    try:
        dialect = await PostgresDialect.connect(POSTGRES_TEST_DSN)
    except Exception as exc:
        pytest.skip(f"PostgreSQL not reachable at {POSTGRES_TEST_DSN}: {exc}")
        return
    await dialect.execute("DROP TABLE IF EXISTS raw_logs, parsed_logs, alerts, summaries, threat_intel CASCADE")
    yield dialect
    await dialect.close()


@pytest_asyncio.fixture(params=["sqlite", "postgres"])
async def sql_dialect(request, tmp_path):
    """Parametrized so every test using this fixture runs once against
    SQLite and once against PostgreSQL — proving the shared repository
    code (repositories.py) genuinely behaves identically on both, not
    just that each backend works in isolation."""
    if request.param == "sqlite":
        from storage.backends.sql.dialect import SQLiteDialect

        dialect = SQLiteDialect(tmp_path / "test.db")
        yield dialect
        await dialect.close()
    else:
        from storage.backends.sql.dialect import PostgresDialect

        try:
            dialect = await PostgresDialect.connect(POSTGRES_TEST_DSN)
        except Exception as exc:
            pytest.skip(f"PostgreSQL not reachable at {POSTGRES_TEST_DSN}: {exc}")
            return
        await dialect.execute("DROP TABLE IF EXISTS raw_logs, parsed_logs, alerts, summaries, threat_intel CASCADE")
        yield dialect
        await dialect.close()


@pytest_asyncio.fixture
async def mongo_db():
    try:
        from motor.motor_asyncio import AsyncIOMotorClient

        client = AsyncIOMotorClient(MONGO_TEST_URI, serverSelectionTimeoutMS=2000)
        await client.admin.command("ping")
    except Exception as exc:
        pytest.skip(f"MongoDB not reachable at {MONGO_TEST_URI}: {exc}")
        return
    db = client[MONGO_TEST_DB]
    yield db
    await client.drop_database(MONGO_TEST_DB)
    client.close()


@pytest_asyncio.fixture
async def es_client():
    try:
        from elasticsearch import AsyncElasticsearch

        client = AsyncElasticsearch(hosts=ES_TEST_HOSTS, request_timeout=3)
        await client.info()
    except Exception as exc:
        pytest.skip(f"Elasticsearch not reachable at {ES_TEST_HOSTS}: {exc}")
        return
    yield client
    await client.close()
