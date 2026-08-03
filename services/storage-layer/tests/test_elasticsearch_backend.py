# Each test uses its own uniquely-suffixed alias (raw_logs-test-<random>)
# so parallel/repeated runs never collide, and cleans up the concrete
# monthly indices + index template it created — this project's ES
# convention (see elasticsearch_backend.py) names concrete indices
# `<alias>-<YYYY.MM>`, so cleanup targets `<alias>-*`.

from __future__ import annotations

from storage.backends.elasticsearch_backend import ParsedLogElasticsearchRepository, RawLogElasticsearchRepository
from storage.models import ParsedLogRecord, RawLogRecord

from .conftest import unique_suffix


async def test_raw_log_index_query_and_get(es_client):
    repo = RawLogElasticsearchRepository(es_client)
    repo.alias = f"raw-test-{unique_suffix()}"
    try:
        await repo.ensure_index_template()
        record = RawLogRecord(source="unified_log", host="es-h1", payload={"nested": {"a": [1, 2, 3]}})
        await repo.insert_many([record])

        by_host = await repo.query(host="es-h1")
        assert len(by_host) == 1
        assert by_host[0].payload == {"nested": {"a": [1, 2, 3]}}

        fetched = await repo.get(record.id)
        assert fetched is not None and fetched.id == record.id
        assert await repo.get("does-not-exist") is None
    finally:
        await es_client.indices.delete(index=f"{repo.alias}-*", ignore_unavailable=True)
        await es_client.indices.delete_index_template(name=f"{repo.alias}-template", ignore=[404])


async def test_raw_log_query_filters_by_source_and_range(es_client):
    repo = RawLogElasticsearchRepository(es_client)
    repo.alias = f"raw-test-{unique_suffix()}"
    try:
        await repo.ensure_index_template()
        await repo.insert_many(
            [
                RawLogRecord(source="a", host="h1", timestamp="2026-01-01T00:00:00+00:00", payload={}),
                RawLogRecord(source="b", host="h1", timestamp="2026-06-01T00:00:00+00:00", payload={}),
            ]
        )
        by_source = await repo.query(source="a")
        assert len(by_source) == 1 and by_source[0].source == "a"

        in_range = await repo.query(start="2026-05-01T00:00:00+00:00", end="2026-12-31T00:00:00+00:00")
        assert len(in_range) == 1 and in_range[0].source == "b"
    finally:
        await es_client.indices.delete(index=f"{repo.alias}-*", ignore_unavailable=True)
        await es_client.indices.delete_index_template(name=f"{repo.alias}-template", ignore=[404])


async def test_parsed_log_severity_and_mitre_mapping(es_client):
    repo = ParsedLogElasticsearchRepository(es_client)
    repo.alias = f"parsed-test-{unique_suffix()}"
    try:
        await repo.ensure_index_template()
        record = ParsedLogRecord(
            event_id="e1", host="es-h1", severity="critical", event_type="process_start",
            mitre_mapping=[{"id": "T1059", "tactic": "execution"}], risk_score=92.5,
            description="suspicious process launched",
        )
        await repo.insert_many([record])

        critical = await repo.query(severity="critical")
        assert len(critical) == 1
        assert critical[0].mitre_mapping == [{"id": "T1059", "tactic": "execution"}]
        assert critical[0].risk_score == 92.5
    finally:
        await es_client.indices.delete(index=f"{repo.alias}-*", ignore_unavailable=True)
        await es_client.indices.delete_index_template(name=f"{repo.alias}-template", ignore=[404])


async def test_time_based_index_naming_spans_two_indices(es_client):
    repo = RawLogElasticsearchRepository(es_client)
    repo.alias = f"raw-test-{unique_suffix()}"
    try:
        await repo.ensure_index_template()
        await repo.insert_many(
            [
                RawLogRecord(source="s", host="h1", timestamp="2026-01-15T00:00:00+00:00", payload={}),
                RawLogRecord(source="s", host="h1", timestamp="2026-07-15T00:00:00+00:00", payload={}),
            ]
        )
        indices = await es_client.indices.get(index=f"{repo.alias}-*")
        assert f"{repo.alias}-2026.01" in indices
        assert f"{repo.alias}-2026.07" in indices

        # Querying the alias wildcard transparently spans both concrete indices.
        results = await repo.query(host="h1")
        assert len(results) == 2
    finally:
        await es_client.indices.delete(index=f"{repo.alias}-*", ignore_unavailable=True)
        await es_client.indices.delete_index_template(name=f"{repo.alias}-template", ignore=[404])
