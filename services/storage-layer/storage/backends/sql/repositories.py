# One repository class per domain, parameterized by a SQLDialect — the
# same class runs against SQLite or PostgreSQL, so this file (not
# dialect.py) is where the actual schema lives: DDL, indexes, and every
# query. See dialect.py's docstring for why this split makes "shared
# schema across two SQL backends" possible without duplicating either the
# schema or the query logic.
#
# Scale notes (see README for the full discussion):
#   - raw_logs / parsed_logs are the highest-volume tables. Indexes are on
#     (host, timestamp) and (source/severity/event_type, timestamp) —
#     matching this project's actual query patterns (soc-dashboard-api's
#     time-range-per-host lookups), not a generic "index everything."
#   - alerts.fingerprint has its own index for O(log n) dedup lookups —
#     the same fingerprint alert-engine's Deduplicator computes in memory,
#     now queryable durably across restarts.
#   - threat_intel has a UNIQUE(indicator_type, indicator_value)
#     constraint and upserts on it — this table is a durable cache,
#     mirroring threat-intel-engine's in-memory TTLCache but surviving a
#     process restart.
#   - PostgreSQL deployments at real scale should convert raw_logs/
#     parsed_logs to native declarative partitioning (PARTITION BY RANGE
#     (timestamp), one partition per month) once a single table exceeds
#     tens of millions of rows — noted here rather than built, since it's
#     an operational migration a running system performs once, not
#     something a fresh schema needs from day one.

from __future__ import annotations

from typing import Sequence

from ...models import (
    AlertRecord,
    ParsedLogRecord,
    RawLogRecord,
    SummaryRecord,
    ThreatIntelRecord,
)
from ..base import (
    AlertRepository,
    ParsedLogRepository,
    RawLogRepository,
    SummaryRepository,
    ThreatIntelRepository,
)
from .dialect import SQLDialect


class RawLogSQLRepository(RawLogRepository):
    def __init__(self, dialect: SQLDialect) -> None:
        self._d = dialect

    def ddl(self) -> list[str]:
        return [
            f"""CREATE TABLE IF NOT EXISTS raw_logs (
                id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                host TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                payload {self._d.json_type} NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS idx_raw_logs_host_ts ON raw_logs (host, timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_raw_logs_source_ts ON raw_logs (source, timestamp)",
        ]

    async def insert_many(self, records: Sequence[RawLogRecord]) -> None:
        if not records:
            return
        p, jp = self._d.placeholder, self._d.json_placeholder
        query = f"INSERT INTO raw_logs (id, source, host, timestamp, ingested_at, payload) VALUES ({p(1)}, {p(2)}, {p(3)}, {p(4)}, {p(5)}, {jp(6)})"
        params = [
            (r.id, r.source, r.host, r.timestamp, r.ingested_at, self._d.dump_json(dict(r.payload)))
            for r in records
        ]
        await self._d.executemany(query, params)

    async def get(self, record_id: str) -> RawLogRecord | None:
        row = await self._d.fetch_one(f"SELECT * FROM raw_logs WHERE id = {self._d.placeholder(1)}", (record_id,))
        return self._to_record(row) if row else None

    async def query(
        self,
        host: str | None = None,
        source: str | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 100,
    ) -> list[RawLogRecord]:
        where, params = _build_where(self._d, [("host", host), ("source", source)], ("timestamp", start, end))
        idx = len(params) + 1
        query = f"SELECT * FROM raw_logs {where} ORDER BY timestamp DESC LIMIT {self._d.placeholder(idx)}"
        params.append(limit)
        rows = await self._d.fetch_all(query, tuple(params))
        return [self._to_record(row) for row in rows]

    def _to_record(self, row: dict) -> RawLogRecord:
        return RawLogRecord(
            id=row["id"],
            source=row["source"],
            host=row["host"],
            timestamp=row["timestamp"],
            ingested_at=row["ingested_at"],
            payload=self._d.load_json(row["payload"]),
        )


class ParsedLogSQLRepository(ParsedLogRepository):
    def __init__(self, dialect: SQLDialect) -> None:
        self._d = dialect

    def ddl(self) -> list[str]:
        return [
            f"""CREATE TABLE IF NOT EXISTS parsed_logs (
                id TEXT PRIMARY KEY,
                event_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                host TEXT NOT NULL,
                "user" TEXT,
                process {self._d.json_type},
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source TEXT NOT NULL,
                description TEXT NOT NULL,
                raw_log {self._d.json_type} NOT NULL,
                mitre_mapping {self._d.json_type} NOT NULL,
                risk_score DOUBLE PRECISION NOT NULL,
                ingested_at TEXT NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS idx_parsed_logs_host_ts ON parsed_logs (host, timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_parsed_logs_severity_ts ON parsed_logs (severity, timestamp)",
            "CREATE INDEX IF NOT EXISTS idx_parsed_logs_type_ts ON parsed_logs (event_type, timestamp)",
        ]

    async def insert_many(self, records: Sequence[ParsedLogRecord]) -> None:
        if not records:
            return
        p, jp = self._d.placeholder, self._d.json_placeholder
        query = (
            f'INSERT INTO parsed_logs (id, event_id, timestamp, host, "user", process, event_type, severity, '
            f"source, description, raw_log, mitre_mapping, risk_score, ingested_at) "
            f"VALUES ({p(1)}, {p(2)}, {p(3)}, {p(4)}, {p(5)}, {jp(6)}, {p(7)}, {p(8)}, {p(9)}, {p(10)}, {jp(11)}, {jp(12)}, {p(13)}, {p(14)})"
        )
        params = [
            (
                r.id, r.event_id, r.timestamp, r.host, r.user,
                self._d.dump_json(dict(r.process)) if r.process is not None else None,
                r.event_type, r.severity, r.source, r.description,
                self._d.dump_json(dict(r.raw_log)), self._d.dump_json(list(r.mitre_mapping)),
                r.risk_score, r.ingested_at,
            )
            for r in records
        ]
        await self._d.executemany(query, params)

    async def get(self, record_id: str) -> ParsedLogRecord | None:
        row = await self._d.fetch_one(f"SELECT * FROM parsed_logs WHERE id = {self._d.placeholder(1)}", (record_id,))
        return self._to_record(row) if row else None

    async def query(
        self,
        host: str | None = None,
        severity: str | None = None,
        event_type: str | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 100,
    ) -> list[ParsedLogRecord]:
        where, params = _build_where(
            self._d, [("host", host), ("severity", severity), ("event_type", event_type)], ("timestamp", start, end)
        )
        idx = len(params) + 1
        query = f"SELECT * FROM parsed_logs {where} ORDER BY timestamp DESC LIMIT {self._d.placeholder(idx)}"
        params.append(limit)
        rows = await self._d.fetch_all(query, tuple(params))
        return [self._to_record(row) for row in rows]

    def _to_record(self, row: dict) -> ParsedLogRecord:
        return ParsedLogRecord(
            id=row["id"], event_id=row["event_id"], timestamp=row["timestamp"], host=row["host"],
            user=row["user"], process=self._d.load_json(row["process"]), event_type=row["event_type"],
            severity=row["severity"], source=row["source"], description=row["description"],
            raw_log=self._d.load_json(row["raw_log"]) or {}, mitre_mapping=self._d.load_json(row["mitre_mapping"]) or [],
            risk_score=row["risk_score"], ingested_at=row["ingested_at"],
        )


class AlertSQLRepository(AlertRepository):
    def __init__(self, dialect: SQLDialect) -> None:
        self._d = dialect

    def ddl(self) -> list[str]:
        return [
            f"""CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                alert_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                source TEXT NOT NULL,
                severity TEXT NOT NULL,
                host TEXT NOT NULL,
                category TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                risk_score DOUBLE PRECISION NOT NULL,
                mitre_mapping {self._d.json_type} NOT NULL,
                evidence {self._d.json_type} NOT NULL,
                false_positive_probability DOUBLE PRECISION,
                ai_summary TEXT,
                status TEXT NOT NULL,
                ingested_at TEXT NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS idx_alerts_host_occurred ON alerts (host, occurred_at)",
            "CREATE INDEX IF NOT EXISTS idx_alerts_severity_occurred ON alerts (severity, occurred_at)",
            "CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (status)",
            "CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON alerts (fingerprint)",
        ]

    async def insert(self, record: AlertRecord) -> None:
        p, jp = self._d.placeholder, self._d.json_placeholder
        query = (
            f"INSERT INTO alerts (id, alert_id, fingerprint, source, severity, host, category, rule_id, title, "
            f"description, occurred_at, risk_score, mitre_mapping, evidence, false_positive_probability, "
            f"ai_summary, status, ingested_at) VALUES ({p(1)}, {p(2)}, {p(3)}, {p(4)}, {p(5)}, {p(6)}, {p(7)}, "
            f"{p(8)}, {p(9)}, {p(10)}, {p(11)}, {p(12)}, {jp(13)}, {jp(14)}, {p(15)}, {p(16)}, {p(17)}, {p(18)})"
        )
        r = record
        await self._d.execute(
            query,
            (
                r.id, r.alert_id, r.fingerprint, r.source, r.severity, r.host, r.category, r.rule_id, r.title,
                r.description, r.occurred_at, r.risk_score, self._d.dump_json(list(r.mitre_mapping)),
                self._d.dump_json(list(r.evidence)), r.false_positive_probability, r.ai_summary, r.status,
                r.ingested_at,
            ),
        )

    async def get(self, record_id: str) -> AlertRecord | None:
        row = await self._d.fetch_one(f"SELECT * FROM alerts WHERE id = {self._d.placeholder(1)}", (record_id,))
        return self._to_record(row) if row else None

    async def get_by_fingerprint(self, fingerprint: str) -> AlertRecord | None:
        query = f"SELECT * FROM alerts WHERE fingerprint = {self._d.placeholder(1)} ORDER BY occurred_at DESC LIMIT 1"
        row = await self._d.fetch_one(query, (fingerprint,))
        return self._to_record(row) if row else None

    async def update_status(self, record_id: str, status: str) -> bool:
        p = self._d.placeholder
        before = await self.get(record_id)
        if before is None:
            return False
        await self._d.execute(f"UPDATE alerts SET status = {p(1)} WHERE id = {p(2)}", (status, record_id))
        return True

    async def query(
        self,
        host: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[AlertRecord]:
        where, params = _build_where(self._d, [("host", host), ("severity", severity), ("status", status)])
        idx = len(params) + 1
        query = f"SELECT * FROM alerts {where} ORDER BY occurred_at DESC LIMIT {self._d.placeholder(idx)}"
        params.append(limit)
        rows = await self._d.fetch_all(query, tuple(params))
        return [self._to_record(row) for row in rows]

    def _to_record(self, row: dict) -> AlertRecord:
        return AlertRecord(
            id=row["id"], alert_id=row["alert_id"], fingerprint=row["fingerprint"], source=row["source"],
            severity=row["severity"], host=row["host"], category=row["category"], rule_id=row["rule_id"],
            title=row["title"], description=row["description"], occurred_at=row["occurred_at"],
            risk_score=row["risk_score"], mitre_mapping=self._d.load_json(row["mitre_mapping"]) or [],
            evidence=self._d.load_json(row["evidence"]) or [], false_positive_probability=row["false_positive_probability"],
            ai_summary=row["ai_summary"], status=row["status"], ingested_at=row["ingested_at"],
        )


class SummarySQLRepository(SummaryRepository):
    def __init__(self, dialect: SQLDialect) -> None:
        self._d = dialect

    def ddl(self) -> list[str]:
        return [
            f"""CREATE TABLE IF NOT EXISTS summaries (
                id TEXT PRIMARY KEY,
                report_id TEXT NOT NULL,
                summary_type TEXT NOT NULL,
                incident_cluster_id TEXT,
                related_alert_ids {self._d.json_type} NOT NULL,
                content {self._d.json_type} NOT NULL,
                model_used TEXT NOT NULL,
                generated_at TEXT NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS idx_summaries_cluster ON summaries (incident_cluster_id)",
            "CREATE INDEX IF NOT EXISTS idx_summaries_type_gen ON summaries (summary_type, generated_at)",
        ]

    async def insert(self, record: SummaryRecord) -> None:
        p, jp = self._d.placeholder, self._d.json_placeholder
        query = (
            f"INSERT INTO summaries (id, report_id, summary_type, incident_cluster_id, related_alert_ids, "
            f"content, model_used, generated_at) VALUES ({p(1)}, {p(2)}, {p(3)}, {p(4)}, {jp(5)}, {jp(6)}, {p(7)}, {p(8)})"
        )
        r = record
        await self._d.execute(
            query,
            (
                r.id, r.report_id, r.summary_type, r.incident_cluster_id,
                self._d.dump_json(list(r.related_alert_ids)), self._d.dump_json(dict(r.content)),
                r.model_used, r.generated_at,
            ),
        )

    async def get(self, record_id: str) -> SummaryRecord | None:
        row = await self._d.fetch_one(f"SELECT * FROM summaries WHERE id = {self._d.placeholder(1)}", (record_id,))
        return self._to_record(row) if row else None

    async def query(
        self,
        incident_cluster_id: str | None = None,
        summary_type: str | None = None,
        limit: int = 100,
    ) -> list[SummaryRecord]:
        where, params = _build_where(
            self._d, [("incident_cluster_id", incident_cluster_id), ("summary_type", summary_type)]
        )
        idx = len(params) + 1
        query = f"SELECT * FROM summaries {where} ORDER BY generated_at DESC LIMIT {self._d.placeholder(idx)}"
        params.append(limit)
        rows = await self._d.fetch_all(query, tuple(params))
        return [self._to_record(row) for row in rows]

    def _to_record(self, row: dict) -> SummaryRecord:
        return SummaryRecord(
            id=row["id"], report_id=row["report_id"], summary_type=row["summary_type"],
            incident_cluster_id=row["incident_cluster_id"], related_alert_ids=self._d.load_json(row["related_alert_ids"]) or [],
            content=self._d.load_json(row["content"]) or {}, model_used=row["model_used"], generated_at=row["generated_at"],
        )


class ThreatIntelSQLRepository(ThreatIntelRepository):
    def __init__(self, dialect: SQLDialect) -> None:
        self._d = dialect

    def ddl(self) -> list[str]:
        return [
            f"""CREATE TABLE IF NOT EXISTS threat_intel (
                id TEXT PRIMARY KEY,
                indicator_type TEXT NOT NULL,
                indicator_value TEXT NOT NULL,
                overall_malicious BOOLEAN NOT NULL,
                overall_score DOUBLE PRECISION NOT NULL,
                verdicts {self._d.json_type} NOT NULL,
                enriched_at TEXT NOT NULL,
                UNIQUE (indicator_type, indicator_value)
            )""",
            "CREATE INDEX IF NOT EXISTS idx_threat_intel_malicious ON threat_intel (overall_malicious, enriched_at)",
        ]

    async def upsert(self, record: ThreatIntelRecord) -> None:
        p, jp = self._d.placeholder, self._d.json_placeholder
        query = (
            f"INSERT INTO threat_intel (id, indicator_type, indicator_value, overall_malicious, overall_score, "
            f"verdicts, enriched_at) VALUES ({p(1)}, {p(2)}, {p(3)}, {p(4)}, {p(5)}, {jp(6)}, {p(7)}) "
            f"ON CONFLICT (indicator_type, indicator_value) DO UPDATE SET "
            f"overall_malicious = excluded.overall_malicious, overall_score = excluded.overall_score, "
            f"verdicts = excluded.verdicts, enriched_at = excluded.enriched_at"
        )
        r = record
        await self._d.execute(
            query,
            (r.id, r.indicator_type, r.indicator_value, r.overall_malicious, r.overall_score,
             self._d.dump_json(list(r.verdicts)), r.enriched_at),
        )

    async def get(self, indicator_type: str, indicator_value: str) -> ThreatIntelRecord | None:
        p = self._d.placeholder
        query = f"SELECT * FROM threat_intel WHERE indicator_type = {p(1)} AND indicator_value = {p(2)}"
        row = await self._d.fetch_one(query, (indicator_type, indicator_value))
        return self._to_record(row) if row else None

    async def query(self, malicious_only: bool = False, limit: int = 100) -> list[ThreatIntelRecord]:
        p = self._d.placeholder
        where = f"WHERE overall_malicious = {p(1)}" if malicious_only else ""
        params: list = [True] if malicious_only else []
        idx = len(params) + 1
        query = f"SELECT * FROM threat_intel {where} ORDER BY enriched_at DESC LIMIT {p(idx)}"
        params.append(limit)
        rows = await self._d.fetch_all(query, tuple(params))
        return [self._to_record(row) for row in rows]

    def _to_record(self, row: dict) -> ThreatIntelRecord:
        return ThreatIntelRecord(
            id=row["id"], indicator_type=row["indicator_type"], indicator_value=row["indicator_value"],
            overall_malicious=bool(row["overall_malicious"]), overall_score=row["overall_score"],
            verdicts=self._d.load_json(row["verdicts"]) or [], enriched_at=row["enriched_at"],
        )


def _build_where(
    dialect: SQLDialect,
    equalities: list[tuple[str, str | None]],
    range_field: tuple[str, str | None, str | None] | None = None,
) -> tuple[str, list]:
    conditions: list[str] = []
    params: list = []
    idx = 1
    for column, value in equalities:
        if value is not None:
            conditions.append(f"{column} = {dialect.placeholder(idx)}")
            params.append(value)
            idx += 1
    if range_field is not None:
        column, start, end = range_field
        if start is not None:
            conditions.append(f"{column} >= {dialect.placeholder(idx)}")
            params.append(start)
            idx += 1
        if end is not None:
            conditions.append(f"{column} <= {dialect.placeholder(idx)}")
            params.append(end)
            idx += 1
    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    return where, params
