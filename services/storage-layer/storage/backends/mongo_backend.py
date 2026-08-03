# MongoDB backs the three domains whose records are naturally
# nested/variable-shaped documents rather than flat rows: an Alert's
# mitre_mapping and evidence arrays, a Summary's content (schema varies by
# summary_type — incident summary vs. executive report vs. SOC comment
# look nothing alike), and ThreatIntel's verdicts array (one sub-document
# per provider). Storing these in SQL works (see repositories.py's JSON
# columns) but Mongo's document model is the more natural fit and scales
# better for documents whose nested shape genuinely varies record to
# record, which is exactly Summary's situation.
#
# Every collection uses this project's own `id` (a UUID string) as the
# lookup key, not Mongo's `_id` — `_id` is left as Mongo's own ObjectId,
# untouched, so application code never has to serialize/deserialize
# ObjectId. Indexes are created once at startup (`ensure_indexes`),
# matching the same query patterns as the SQL layer's indexes: compound
# (host, occurred_at) / (severity, occurred_at) for alerts, a unique
# compound (indicator_type, indicator_value) for threat_intel's
# upsert-as-cache behavior.

from __future__ import annotations

from typing import Any

from motor.motor_asyncio import AsyncIOMotorDatabase

from ..models import AlertRecord, SummaryRecord, ThreatIntelRecord
from .base import AlertRepository, SummaryRepository, ThreatIntelRepository


class AlertMongoRepository(AlertRepository):
    def __init__(self, db: AsyncIOMotorDatabase) -> None:
        self._collection = db["alerts"]

    async def ensure_indexes(self) -> None:
        await self._collection.create_index("id", unique=True)
        await self._collection.create_index([("host", 1), ("occurred_at", -1)])
        await self._collection.create_index([("severity", 1), ("occurred_at", -1)])
        await self._collection.create_index("status")
        await self._collection.create_index("fingerprint")

    async def insert(self, record: AlertRecord) -> None:
        await self._collection.insert_one(_alert_to_doc(record))

    async def get(self, record_id: str) -> AlertRecord | None:
        doc = await self._collection.find_one({"id": record_id})
        return _doc_to_alert(doc) if doc else None

    async def get_by_fingerprint(self, fingerprint: str) -> AlertRecord | None:
        doc = await self._collection.find_one({"fingerprint": fingerprint}, sort=[("occurred_at", -1)])
        return _doc_to_alert(doc) if doc else None

    async def update_status(self, record_id: str, status: str) -> bool:
        result = await self._collection.update_one({"id": record_id}, {"$set": {"status": status}})
        return result.matched_count > 0

    async def query(
        self,
        host: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[AlertRecord]:
        query = _non_null(host=host, severity=severity, status=status)
        cursor = self._collection.find(query).sort("occurred_at", -1).limit(limit)
        return [_doc_to_alert(doc) async for doc in cursor]


class SummaryMongoRepository(SummaryRepository):
    def __init__(self, db: AsyncIOMotorDatabase) -> None:
        self._collection = db["summaries"]

    async def ensure_indexes(self) -> None:
        await self._collection.create_index("id", unique=True)
        await self._collection.create_index("incident_cluster_id")
        await self._collection.create_index([("summary_type", 1), ("generated_at", -1)])

    async def insert(self, record: SummaryRecord) -> None:
        await self._collection.insert_one(_summary_to_doc(record))

    async def get(self, record_id: str) -> SummaryRecord | None:
        doc = await self._collection.find_one({"id": record_id})
        return _doc_to_summary(doc) if doc else None

    async def query(
        self,
        incident_cluster_id: str | None = None,
        summary_type: str | None = None,
        limit: int = 100,
    ) -> list[SummaryRecord]:
        query = _non_null(incident_cluster_id=incident_cluster_id, summary_type=summary_type)
        cursor = self._collection.find(query).sort("generated_at", -1).limit(limit)
        return [_doc_to_summary(doc) async for doc in cursor]


class ThreatIntelMongoRepository(ThreatIntelRepository):
    def __init__(self, db: AsyncIOMotorDatabase) -> None:
        self._collection = db["threat_intel"]

    async def ensure_indexes(self) -> None:
        await self._collection.create_index([("indicator_type", 1), ("indicator_value", 1)], unique=True)
        await self._collection.create_index([("overall_malicious", 1), ("enriched_at", -1)])

    async def upsert(self, record: ThreatIntelRecord) -> None:
        doc = _threat_intel_to_doc(record)
        await self._collection.replace_one(
            {"indicator_type": record.indicator_type, "indicator_value": record.indicator_value},
            doc,
            upsert=True,
        )

    async def get(self, indicator_type: str, indicator_value: str) -> ThreatIntelRecord | None:
        doc = await self._collection.find_one({"indicator_type": indicator_type, "indicator_value": indicator_value})
        return _doc_to_threat_intel(doc) if doc else None

    async def query(self, malicious_only: bool = False, limit: int = 100) -> list[ThreatIntelRecord]:
        query = {"overall_malicious": True} if malicious_only else {}
        cursor = self._collection.find(query).sort("enriched_at", -1).limit(limit)
        return [_doc_to_threat_intel(doc) async for doc in cursor]


def _non_null(**fields: Any) -> dict[str, Any]:
    return {k: v for k, v in fields.items() if v is not None}


def _alert_to_doc(r: AlertRecord) -> dict[str, Any]:
    return {
        "id": r.id, "alert_id": r.alert_id, "fingerprint": r.fingerprint, "source": r.source,
        "severity": r.severity, "host": r.host, "category": r.category, "rule_id": r.rule_id,
        "title": r.title, "description": r.description, "occurred_at": r.occurred_at,
        "risk_score": r.risk_score, "mitre_mapping": list(r.mitre_mapping), "evidence": list(r.evidence),
        "false_positive_probability": r.false_positive_probability, "ai_summary": r.ai_summary,
        "status": r.status, "ingested_at": r.ingested_at,
    }


def _doc_to_alert(doc: dict[str, Any]) -> AlertRecord:
    return AlertRecord(
        id=doc["id"], alert_id=doc["alert_id"], fingerprint=doc["fingerprint"], source=doc["source"],
        severity=doc["severity"], host=doc["host"], category=doc["category"], rule_id=doc["rule_id"],
        title=doc["title"], description=doc["description"], occurred_at=doc["occurred_at"],
        risk_score=doc["risk_score"], mitre_mapping=doc["mitre_mapping"], evidence=doc["evidence"],
        false_positive_probability=doc["false_positive_probability"], ai_summary=doc["ai_summary"],
        status=doc["status"], ingested_at=doc["ingested_at"],
    )


def _summary_to_doc(r: SummaryRecord) -> dict[str, Any]:
    return {
        "id": r.id, "report_id": r.report_id, "summary_type": r.summary_type,
        "incident_cluster_id": r.incident_cluster_id, "related_alert_ids": list(r.related_alert_ids),
        "content": dict(r.content), "model_used": r.model_used, "generated_at": r.generated_at,
    }


def _doc_to_summary(doc: dict[str, Any]) -> SummaryRecord:
    return SummaryRecord(
        id=doc["id"], report_id=doc["report_id"], summary_type=doc["summary_type"],
        incident_cluster_id=doc["incident_cluster_id"], related_alert_ids=doc["related_alert_ids"],
        content=doc["content"], model_used=doc["model_used"], generated_at=doc["generated_at"],
    )


def _threat_intel_to_doc(r: ThreatIntelRecord) -> dict[str, Any]:
    return {
        "id": r.id, "indicator_type": r.indicator_type, "indicator_value": r.indicator_value,
        "overall_malicious": r.overall_malicious, "overall_score": r.overall_score,
        "verdicts": list(r.verdicts), "enriched_at": r.enriched_at,
    }


def _doc_to_threat_intel(doc: dict[str, Any]) -> ThreatIntelRecord:
    return ThreatIntelRecord(
        id=doc["id"], indicator_type=doc["indicator_type"], indicator_value=doc["indicator_value"],
        overall_malicious=doc["overall_malicious"], overall_score=doc["overall_score"],
        verdicts=doc["verdicts"], enriched_at=doc["enriched_at"],
    )
