# Every test here runs twice (once per `sql_dialect` param) — once
# against a real temp-file SQLite database, once against a real local
# PostgreSQL database — using the exact same repository classes. That's
# the actual claim being verified: not "SQLite works" and separately
# "Postgres works," but that one shared implementation is correct against
# both.

from __future__ import annotations

from storage.backends.sql.repositories import (
    AlertSQLRepository,
    ParsedLogSQLRepository,
    RawLogSQLRepository,
    SummarySQLRepository,
    ThreatIntelSQLRepository,
)
from storage.models import AlertRecord, ParsedLogRecord, RawLogRecord, SummaryRecord, ThreatIntelRecord


async def test_raw_log_insert_and_query_by_host(sql_dialect):
    repo = RawLogSQLRepository(sql_dialect)
    await sql_dialect.ensure_schema(repo.ddl())

    await repo.insert_many(
        [
            RawLogRecord(source="unified_log", host="h1", payload={"pid": 1, "nested": {"a": [1, 2]}}),
            RawLogRecord(source="unified_log", host="h2", payload={"pid": 2}),
        ]
    )

    results = await repo.query(host="h1")
    assert len(results) == 1
    assert results[0].payload == {"pid": 1, "nested": {"a": [1, 2]}}


async def test_raw_log_query_filters_by_source_and_time_range(sql_dialect):
    repo = RawLogSQLRepository(sql_dialect)
    await sql_dialect.ensure_schema(repo.ddl())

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


async def test_raw_log_get_by_id(sql_dialect):
    repo = RawLogSQLRepository(sql_dialect)
    await sql_dialect.ensure_schema(repo.ddl())
    record = RawLogRecord(source="a", host="h1", payload={"k": "v"})
    await repo.insert_many([record])

    fetched = await repo.get(record.id)
    assert fetched is not None
    assert fetched.id == record.id

    assert await repo.get("does-not-exist") is None


async def test_parsed_log_query_by_severity_and_event_type(sql_dialect):
    repo = ParsedLogSQLRepository(sql_dialect)
    await sql_dialect.ensure_schema(repo.ddl())

    await repo.insert_many(
        [
            ParsedLogRecord(event_id="e1", host="h1", severity="critical", event_type="process_start", risk_score=90.0, mitre_mapping=[{"id": "T1059"}]),
            ParsedLogRecord(event_id="e2", host="h1", severity="low", event_type="file_write", risk_score=5.0),
        ]
    )

    critical = await repo.query(severity="critical")
    assert len(critical) == 1
    assert critical[0].event_id == "e1"
    assert critical[0].mitre_mapping == [{"id": "T1059"}]

    by_type = await repo.query(event_type="file_write")
    assert len(by_type) == 1 and by_type[0].event_id == "e2"


async def test_parsed_log_preserves_process_json_field(sql_dialect):
    repo = ParsedLogSQLRepository(sql_dialect)
    await sql_dialect.ensure_schema(repo.ddl())
    record = ParsedLogRecord(event_id="e1", host="h1", process={"pid": 42, "name": "curl"})
    await repo.insert_many([record])

    fetched = await repo.get(record.id)
    assert fetched.process == {"pid": 42, "name": "curl"}


async def test_alert_insert_get_and_fingerprint_lookup(sql_dialect):
    repo = AlertSQLRepository(sql_dialect)
    await sql_dialect.ensure_schema(repo.ddl())

    alert = AlertRecord(
        alert_id="a1", fingerprint="fp-1", host="h1", severity="critical",
        mitre_mapping=[{"id": "T1003"}], evidence=[{"event_id": "e1", "summary": "x"}],
    )
    await repo.insert(alert)

    by_id = await repo.get(alert.id)
    assert by_id.alert_id == "a1"
    assert by_id.evidence == [{"event_id": "e1", "summary": "x"}]

    by_fp = await repo.get_by_fingerprint("fp-1")
    assert by_fp.id == alert.id

    assert await repo.get_by_fingerprint("no-such-fp") is None


async def test_alert_update_status(sql_dialect):
    repo = AlertSQLRepository(sql_dialect)
    await sql_dialect.ensure_schema(repo.ddl())
    alert = AlertRecord(alert_id="a1", fingerprint="fp-1", host="h1", severity="high")
    await repo.insert(alert)

    updated = await repo.update_status(alert.id, "acknowledged")
    assert updated is True
    assert (await repo.get(alert.id)).status == "acknowledged"

    assert await repo.update_status("nonexistent-id", "resolved") is False


async def test_alert_query_filters_combine(sql_dialect):
    repo = AlertSQLRepository(sql_dialect)
    await sql_dialect.ensure_schema(repo.ddl())
    await repo.insert(AlertRecord(alert_id="a1", fingerprint="f1", host="h1", severity="critical", status="new"))
    await repo.insert(AlertRecord(alert_id="a2", fingerprint="f2", host="h1", severity="low", status="new"))
    await repo.insert(AlertRecord(alert_id="a3", fingerprint="f3", host="h2", severity="critical", status="resolved"))

    results = await repo.query(host="h1", severity="critical")
    assert len(results) == 1 and results[0].alert_id == "a1"


async def test_summary_insert_and_query_by_cluster(sql_dialect):
    repo = SummarySQLRepository(sql_dialect)
    await sql_dialect.ensure_schema(repo.ddl())

    await repo.insert(
        SummaryRecord(
            report_id="r1", summary_type="incident_summary", incident_cluster_id="c1",
            related_alert_ids=["a1", "a2"], content={"headline": "reverse shell incident", "nested": {"x": 1}},
        )
    )
    await repo.insert(SummaryRecord(report_id="r2", summary_type="soc_comment", incident_cluster_id="c2", content={"text": "y"}))

    by_cluster = await repo.query(incident_cluster_id="c1")
    assert len(by_cluster) == 1
    assert by_cluster[0].related_alert_ids == ["a1", "a2"]
    assert by_cluster[0].content["headline"] == "reverse shell incident"

    by_type = await repo.query(summary_type="soc_comment")
    assert len(by_type) == 1 and by_type[0].report_id == "r2"


async def test_threat_intel_upsert_replaces_existing_record(sql_dialect):
    repo = ThreatIntelSQLRepository(sql_dialect)
    await sql_dialect.ensure_schema(repo.ddl())

    await repo.upsert(ThreatIntelRecord(indicator_type="ip", indicator_value="1.2.3.4", overall_malicious=True, overall_score=90.0, verdicts=[{"p": "abuseipdb"}]))
    await repo.upsert(ThreatIntelRecord(indicator_type="ip", indicator_value="1.2.3.4", overall_malicious=False, overall_score=0.0, verdicts=[]))

    record = await repo.get("ip", "1.2.3.4")
    assert record.overall_malicious is False
    assert record.overall_score == 0.0

    all_records = await repo.query()
    assert len(all_records) == 1  # upsert replaced, did not duplicate


async def test_threat_intel_query_malicious_only(sql_dialect):
    repo = ThreatIntelSQLRepository(sql_dialect)
    await sql_dialect.ensure_schema(repo.ddl())
    await repo.upsert(ThreatIntelRecord(indicator_type="ip", indicator_value="1.1.1.1", overall_malicious=True, overall_score=80.0))
    await repo.upsert(ThreatIntelRecord(indicator_type="ip", indicator_value="2.2.2.2", overall_malicious=False, overall_score=0.0))

    malicious = await repo.query(malicious_only=True)
    assert len(malicious) == 1
    assert malicious[0].indicator_value == "1.1.1.1"


async def test_query_limit_is_respected(sql_dialect):
    repo = RawLogSQLRepository(sql_dialect)
    await sql_dialect.ensure_schema(repo.ddl())
    await repo.insert_many([RawLogRecord(source="s", host="h1", payload={}) for _ in range(5)])

    results = await repo.query(host="h1", limit=2)
    assert len(results) == 2
