# Six domains, one dataclass each, matching the shapes every earlier phase
# in this project already produces (Phase 2's raw capture, Phase 3's
# UnifiedEvent, Phase 4/9's Detection/Alert, Phase 5's embeddings, Phase
# 6's analyst reports, Phase 12's enrichment results) — this storage layer
# is a durable sink for output that already exists, not a new shape those
# services need to be rewritten to produce. Every record carries its own
# `id` (caller-supplied or generated) so upserts are well-defined across
# every backend, including ones (Mongo, Elasticsearch) that don't have
# auto-increment integer primary keys the way SQL does.

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence


def new_id() -> str:
    return str(uuid.uuid4())


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True, slots=True)
class RawLogRecord:
    """One line of Phase 2 collector output, stored verbatim."""

    id: str = field(default_factory=new_id)
    source: str = ""  # which collector: unified_log, process_monitor, ...
    host: str = ""
    timestamp: str = field(default_factory=now_iso)  # when the event occurred
    ingested_at: str = field(default_factory=now_iso)  # when this record was stored
    payload: Mapping[str, Any] = field(default_factory=dict)  # original captured record, verbatim


@dataclass(frozen=True, slots=True)
class ParsedLogRecord:
    """A Phase 3 UnifiedEvent — normalized, MITRE-mapped, risk-scored."""

    id: str = field(default_factory=new_id)
    event_id: str = ""
    timestamp: str = field(default_factory=now_iso)
    host: str = ""
    user: str | None = None
    process: Mapping[str, Any] | None = None
    event_type: str = ""
    severity: str = "info"
    source: str = ""
    description: str = ""
    raw_log: Mapping[str, Any] = field(default_factory=dict)
    mitre_mapping: Sequence[Mapping[str, Any]] = field(default_factory=tuple)
    risk_score: float = 0.0
    ingested_at: str = field(default_factory=now_iso)


@dataclass(frozen=True, slots=True)
class AlertRecord:
    """A Phase 4 Detection / Phase 9 Alert, with the lifecycle status
    field alert-engine's ack/suppress model implies but never persisted."""

    id: str = field(default_factory=new_id)
    alert_id: str = ""
    fingerprint: str = ""  # host+category+severity, for dedup lookups — see alert-engine's dedup.py
    source: str = ""
    severity: str = "info"
    host: str = ""
    category: str = ""
    rule_id: str = ""
    title: str = ""
    description: str = ""
    occurred_at: str = field(default_factory=now_iso)
    risk_score: float = 0.0
    mitre_mapping: Sequence[Mapping[str, Any]] = field(default_factory=tuple)
    evidence: Sequence[Mapping[str, Any]] = field(default_factory=tuple)
    false_positive_probability: float | None = None
    ai_summary: str | None = None
    status: str = "new"  # new | acknowledged | suppressed | resolved
    ingested_at: str = field(default_factory=now_iso)


@dataclass(frozen=True, slots=True)
class EmbeddingRecord:
    """A Phase 5 embedding vector, addressable back to its source record."""

    id: str = field(default_factory=new_id)
    source_type: str = ""  # "parsed_log" | "alert" | "summary" — what this vector represents
    source_id: str = ""  # id of the record in its own domain's store
    model_name: str = ""
    dimension: int = 0
    vector: Sequence[float] = field(default_factory=tuple)
    text: str = ""  # the text that was embedded, kept for debugging/re-embedding
    metadata: Mapping[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=now_iso)


@dataclass(frozen=True, slots=True)
class SummaryRecord:
    """A Phase 6 LLM output — incident summary, root cause analysis,
    executive report, analyst report, or SOC comment."""

    id: str = field(default_factory=new_id)
    report_id: str = ""
    summary_type: str = "incident_summary"
    incident_cluster_id: str | None = None
    related_alert_ids: Sequence[str] = field(default_factory=tuple)
    content: Mapping[str, Any] = field(default_factory=dict)  # the structured LLM output, schema varies by summary_type
    model_used: str = ""
    generated_at: str = field(default_factory=now_iso)


@dataclass(frozen=True, slots=True)
class ThreatIntelRecord:
    """A Phase 12 enrichment result. (indicator_type, indicator_value) is
    the natural upsert key — repeated enrichment of the same indicator
    replaces the prior record rather than accumulating duplicates."""

    id: str = field(default_factory=new_id)
    indicator_type: str = ""  # ip | domain | url | hash
    indicator_value: str = ""
    overall_malicious: bool = False
    overall_score: float = 0.0
    verdicts: Sequence[Mapping[str, Any]] = field(default_factory=tuple)
    enriched_at: str = field(default_factory=now_iso)
