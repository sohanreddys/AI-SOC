# Elasticsearch backs raw_logs and parsed_logs specifically — the two
# highest-volume, search-and-aggregate-heavy domains, which is
# Elasticsearch's actual purpose-built use case (this project doesn't
# index alerts/summaries/threat-intel into ES; those stay relational or
# document-shaped — see README for the full per-domain rationale).
#
# Index-per-month with a shared alias (`raw_logs-2026.07`, `raw_logs-
# 2026.08`, ... all aliased under `raw_logs`) is the standard ES
# time-series pattern: queries hit the `raw_logs-*` wildcard (or the
# alias) so callers never need to know which concrete index a document
# landed in, while old months can be closed, force-merged, or deleted
# independently for retention — the operational lever a single giant
# index doesn't give you. A production deployment would attach an ILM
# (Index Lifecycle Management) policy to roll indices over by size as
# well as by calendar month and to automate that retention; this project
# implements the naming scheme ILM depends on but not ILM policy
# management itself, which is a cluster-level operational concern outside
# this repository's scope.
#
# `payload` (raw_logs) and `raw_log`/`mitre_mapping` (parsed_logs) are
# mapped as Elasticsearch's `flattened` type, not `object` — `object`
# mapping means every distinct JSON key across every collector source
# becomes its own mapped field forever (mapping explosion, a well-known
# way to kill an ES cluster at scale, since this project's raw payloads
# vary key-by-key per collector). `flattened` indexes the whole nested
# structure as searchable keyword terms under one field, sidestepping
# that entirely — the standard fix for exactly this shape of data.

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from elasticsearch import AsyncElasticsearch

from ..models import ParsedLogRecord, RawLogRecord
from .base import ParsedLogRepository, RawLogRepository


def _month_suffix(timestamp: str) -> str:
    try:
        dt = datetime.fromisoformat(timestamp)
    except ValueError:
        dt = datetime.now(timezone.utc)
    return dt.strftime("%Y.%m")


class RawLogElasticsearchRepository(RawLogRepository):
    alias = "raw_logs"

    def __init__(self, client: AsyncElasticsearch) -> None:
        self._client = client

    async def ensure_index_template(self) -> None:
        await self._client.indices.put_index_template(
            name=f"{self.alias}-template",
            body={
                "index_patterns": [f"{self.alias}-*"],
                "template": {
                    "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                    "mappings": {
                        "properties": {
                            "id": {"type": "keyword"},
                            "source": {"type": "keyword"},
                            "host": {"type": "keyword"},
                            "timestamp": {"type": "date"},
                            "ingested_at": {"type": "date"},
                            "payload": {"type": "flattened"},
                        }
                    },
                },
            },
        )

    def _index_for(self, timestamp: str) -> str:
        return f"{self.alias}-{_month_suffix(timestamp)}"

    async def insert_many(self, records: list[RawLogRecord]) -> None:
        if not records:
            return
        body: list[dict[str, Any]] = []
        for r in records:
            body.append({"index": {"_index": self._index_for(r.timestamp), "_id": r.id}})
            body.append(
                {
                    "id": r.id, "source": r.source, "host": r.host,
                    "timestamp": r.timestamp, "ingested_at": r.ingested_at, "payload": dict(r.payload),
                }
            )
        # refresh="true" makes the bulk visible to search immediately, which
        # this project's tests (and any read-your-own-write caller) rely on.
        # A high-throughput production writer should NOT force a refresh per
        # bulk call — that serializes indexing against Lucene segment
        # refreshes and caps throughput; it should rely on the index's
        # default refresh_interval (1s) instead. Documented here rather than
        # silently traded away in either direction.
        await self._client.bulk(body=body, refresh="true")

    async def get(self, record_id: str) -> RawLogRecord | None:
        result = await self._client.search(
            index=f"{self.alias}-*", body={"query": {"term": {"id": record_id}}, "size": 1}
        )
        hits = result["hits"]["hits"]
        return self._to_record(hits[0]["_source"]) if hits else None

    async def query(
        self,
        host: str | None = None,
        source: str | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 100,
    ) -> list[RawLogRecord]:
        must = _term_clauses(host=host, source=source)
        must.extend(_range_clause("timestamp", start, end))
        query = {"bool": {"must": must}} if must else {"match_all": {}}
        result = await self._client.search(
            index=f"{self.alias}-*",
            body={"query": query, "sort": [{"timestamp": "desc"}], "size": limit},
        )
        return [self._to_record(hit["_source"]) for hit in result["hits"]["hits"]]

    def _to_record(self, source: dict[str, Any]) -> RawLogRecord:
        return RawLogRecord(
            id=source["id"], source=source["source"], host=source["host"],
            timestamp=source["timestamp"], ingested_at=source["ingested_at"], payload=source.get("payload", {}),
        )


class ParsedLogElasticsearchRepository(ParsedLogRepository):
    alias = "parsed_logs"

    def __init__(self, client: AsyncElasticsearch) -> None:
        self._client = client

    async def ensure_index_template(self) -> None:
        await self._client.indices.put_index_template(
            name=f"{self.alias}-template",
            body={
                "index_patterns": [f"{self.alias}-*"],
                "template": {
                    "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                    "mappings": {
                        "properties": {
                            "id": {"type": "keyword"},
                            "event_id": {"type": "keyword"},
                            "timestamp": {"type": "date"},
                            "host": {"type": "keyword"},
                            "user": {"type": "keyword"},
                            "process": {"type": "flattened"},
                            "event_type": {"type": "keyword"},
                            "severity": {"type": "keyword"},
                            "source": {"type": "keyword"},
                            "description": {"type": "text"},  # full-text searchable, unlike the keyword fields above
                            "raw_log": {"type": "flattened"},
                            "mitre_mapping": {"type": "flattened"},
                            "risk_score": {"type": "float"},
                            "ingested_at": {"type": "date"},
                        }
                    },
                },
            },
        )

    def _index_for(self, timestamp: str) -> str:
        return f"{self.alias}-{_month_suffix(timestamp)}"

    async def insert_many(self, records: list[ParsedLogRecord]) -> None:
        if not records:
            return
        body: list[dict[str, Any]] = []
        for r in records:
            body.append({"index": {"_index": self._index_for(r.timestamp), "_id": r.id}})
            body.append(
                {
                    "id": r.id, "event_id": r.event_id, "timestamp": r.timestamp, "host": r.host,
                    "user": r.user, "process": dict(r.process) if r.process else None,
                    "event_type": r.event_type, "severity": r.severity, "source": r.source,
                    "description": r.description, "raw_log": dict(r.raw_log),
                    "mitre_mapping": list(r.mitre_mapping), "risk_score": r.risk_score,
                    "ingested_at": r.ingested_at,
                }
            )
        await self._client.bulk(body=body, refresh="true")

    async def get(self, record_id: str) -> ParsedLogRecord | None:
        result = await self._client.search(
            index=f"{self.alias}-*", body={"query": {"term": {"id": record_id}}, "size": 1}
        )
        hits = result["hits"]["hits"]
        return self._to_record(hits[0]["_source"]) if hits else None

    async def query(
        self,
        host: str | None = None,
        severity: str | None = None,
        event_type: str | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 100,
    ) -> list[ParsedLogRecord]:
        must = _term_clauses(host=host, severity=severity, event_type=event_type)
        must.extend(_range_clause("timestamp", start, end))
        query = {"bool": {"must": must}} if must else {"match_all": {}}
        result = await self._client.search(
            index=f"{self.alias}-*",
            body={"query": query, "sort": [{"timestamp": "desc"}], "size": limit},
        )
        return [self._to_record(hit["_source"]) for hit in result["hits"]["hits"]]

    def _to_record(self, source: dict[str, Any]) -> ParsedLogRecord:
        return ParsedLogRecord(
            id=source["id"], event_id=source["event_id"], timestamp=source["timestamp"], host=source["host"],
            user=source.get("user"), process=source.get("process"), event_type=source["event_type"],
            severity=source["severity"], source=source["source"], description=source["description"],
            raw_log=source.get("raw_log", {}), mitre_mapping=source.get("mitre_mapping", []),
            risk_score=source["risk_score"], ingested_at=source["ingested_at"],
        )


def _term_clauses(**fields: str | None) -> list[dict[str, Any]]:
    return [{"term": {name: value}} for name, value in fields.items() if value is not None]


def _range_clause(field: str, start: str | None, end: str | None) -> list[dict[str, Any]]:
    range_body: dict[str, str] = {}
    if start is not None:
        range_body["gte"] = start
    if end is not None:
        range_body["lte"] = end
    return [{"range": {field: range_body}}] if range_body else []
