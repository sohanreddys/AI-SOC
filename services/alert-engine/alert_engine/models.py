# Source-agnostic, same rationale as event-pipeline/pipeline/models.py: this
# engine consumes whatever JSON records Phase 4 (detections) or Phase 6
# (analyst reports) already write, without importing either service's
# schema — best-effort field extraction, full original record kept in
# `payload` for channels that want more context.

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Mapping

_ID_KEYS = ("alert_id", "detection_id", "id", "finding_id", "report_id")
_SEVERITY_KEYS = ("severity",)
_HOST_KEYS = ("host", "hostname")
_CATEGORY_KEYS = ("category", "rule_id", "topic")
_TITLE_KEYS = ("title", "description", "rule_id")
_DESCRIPTION_KEYS = ("description", "title")
_TIMESTAMP_KEYS = ("timestamp", "@timestamp", "occurred_at", "generated_at")

_VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _first_present(raw: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = raw.get(key)
        if value:
            return value
    return None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: str
    source: str
    severity: str
    host: str | None
    category: str
    title: str
    description: str
    occurred_at: str
    received_at: str
    payload: Mapping[str, Any]

    @classmethod
    def from_raw(cls, source: str, raw: Mapping[str, Any]) -> "Alert":
        severity = str(_first_present(raw, _SEVERITY_KEYS) or "info").lower()
        if severity not in _VALID_SEVERITIES:
            severity = "info"
        return cls(
            alert_id=str(_first_present(raw, _ID_KEYS) or uuid.uuid4()),
            source=source,
            severity=severity,
            host=str(_first_present(raw, _HOST_KEYS) or "") or None,
            category=str(_first_present(raw, _CATEGORY_KEYS) or "uncategorized"),
            title=str(_first_present(raw, _TITLE_KEYS) or "Untitled alert"),
            description=str(_first_present(raw, _DESCRIPTION_KEYS) or ""),
            occurred_at=str(_first_present(raw, _TIMESTAMP_KEYS) or _now_iso()),
            received_at=_now_iso(),
            payload=MappingProxyType(dict(raw)),
        )

    @property
    def fingerprint(self) -> str:
        # Deliberately excludes alert_id/timestamp: two detections of "the
        # same problem" (same host, same rule/category, same severity) share
        # a fingerprint even though every upstream event has a unique id —
        # that's what makes deduplication possible at all.
        basis = f"{self.host or ''}|{self.category}|{self.severity}"
        return hashlib.sha256(basis.encode()).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    channel: str
    success: bool
    detail: str
    attempted_at: str = field(default_factory=_now_iso)


@dataclass(slots=True)
class AlertGroup:
    group_id: str
    key: str
    alerts: list[Alert] = field(default_factory=list)
    occurrence_count: int = 0
    first_seen: str = ""
    last_seen: str = ""

    def add(self, alert: Alert, occurrences: int = 1) -> None:
        if not self.alerts:
            self.first_seen = alert.received_at
        self.alerts.append(alert)
        self.occurrence_count += occurrences
        self.last_seen = alert.received_at

    @property
    def max_severity(self) -> str:
        present = {a.severity for a in self.alerts}
        for sev in SEVERITY_ORDER:
            if sev in present:
                return sev
        return "info"

    @property
    def count(self) -> int:
        return len(self.alerts)
