# Deliberately source-agnostic: this pipeline transports whatever JSON
# objects Phases 2-6 already write to their JSONL outputs, without importing
# any of those services' schemas (same service-independence principle used
# throughout the project — see soc-dashboard-api's data_store.py). Severity/
# host/timestamp are extracted best-effort from whichever key each source
# happens to use, purely so generic consumers (metrics, alerting) can act on
# them without knowing every upstream schema. The full original record is
# always preserved in `payload` for consumers that need more.

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Mapping

_ID_KEYS = ("event_id", "detection_id", "id", "finding_id", "report_id")
_SEVERITY_KEYS = ("severity",)
_HOST_KEYS = ("host", "hostname")
_TIMESTAMP_KEYS = ("timestamp", "@timestamp", "time", "generated_at")

_VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})


def _first_present(raw: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = raw.get(key)
        if value:
            return value
    return None


@dataclass(frozen=True, slots=True)
class Event:
    event_id: str
    source: str
    topic: str
    severity: str
    host: str | None
    occurred_at: str
    ingested_at: str
    payload: Mapping[str, Any]

    @classmethod
    def from_raw(cls, source: str, topic: str, raw: Mapping[str, Any]) -> "Event":
        event_id = str(_first_present(raw, _ID_KEYS) or uuid.uuid4())
        severity = str(_first_present(raw, _SEVERITY_KEYS) or "info").lower()
        if severity not in _VALID_SEVERITIES:
            severity = "info"
        host = _first_present(raw, _HOST_KEYS)
        occurred_at = str(_first_present(raw, _TIMESTAMP_KEYS) or _now_iso())
        return cls(
            event_id=event_id,
            source=source,
            topic=topic,
            severity=severity,
            host=str(host) if host else None,
            occurred_at=occurred_at,
            ingested_at=_now_iso(),
            payload=MappingProxyType(dict(raw)),
        )

    def to_ws_message(self) -> dict[str, Any]:
        return {
            "type": "pipeline_event",
            "event_id": self.event_id,
            "source": self.source,
            "topic": self.topic,
            "severity": self.severity,
            "host": self.host,
            "occurred_at": self.occurred_at,
            "ingested_at": self.ingested_at,
            "payload": dict(self.payload),
        }


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(slots=True)
class BusStats:
    published: int = 0
    dropped: int = 0
    per_subscriber_delivered: dict[str, int] = field(default_factory=dict)
    per_subscriber_dropped: dict[str, int] = field(default_factory=dict)
