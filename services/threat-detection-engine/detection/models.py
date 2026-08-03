"""Detection schema and the ten threat categories this engine covers.

Design decision — `ThreatCategory` is a closed enum, not a free-text string:
every rule and behavior detector declares which of the ten categories it
belongs to at import time. A typo in a category name ("data_exfiltraton")
would otherwise silently create an eleventh, unintended category that never
shows up in any dashboard filter grouped by the real ten. An enum makes that
a startup-time `AttributeError`, not a silent gap discovered during an
incident review.

Design decision — `Detection.evidence` carries the contributing event(s) as
lightweight references (`event_id` + a one-line summary), not the full
`UnifiedEvent` payloads: an analyst pivoting from a detection needs to go
look at the original events anyway (in `logs/normalized/`), and duplicating
full event bodies into every detection would bloat storage for data that's
already sitting one file away. This mirrors the Phase 0 architecture's
`incident_alerts` join table — a detection *references* events, it doesn't
own them.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


class ThreatCategory(str, Enum):
    PORT_SCANNING = "port_scanning"
    PERSISTENCE = "persistence"
    CREDENTIAL_ATTACK = "credential_attack"
    DATA_EXFILTRATION = "data_exfiltration"
    SUSPICIOUS_DOWNLOAD = "suspicious_download"
    MALWARE_BEHAVIOR = "malware_behavior"
    REVERSE_SHELL = "reverse_shell"
    DNS_TUNNELING = "dns_tunneling"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVEMENT = "lateral_movement"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def from_rank(cls, rank: int) -> "Severity":
        rank = max(0, min(rank, len(_RANK_TO_SEVERITY) - 1))
        return _RANK_TO_SEVERITY[rank]


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
_RANK_TO_SEVERITY = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


@dataclass(frozen=True)
class MitreTechnique:
    technique_id: str
    technique_name: str
    tactic: str
    confidence: str  # "low" | "medium" | "high"

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class Evidence:
    event_id: str
    timestamp: str
    summary: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class Detection:
    timestamp: str
    host: str
    user: str | None
    process: dict[str, Any] | None
    category: str
    engine: str  # "rule" | "behavior"
    rule_id: str
    title: str
    description: str
    severity: str
    risk_score: int
    mitre_mapping: list[dict[str, str]]
    evidence: list[dict[str, str]]
    detection_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    generated_at: float = field(default_factory=time.time)

    def to_json(self) -> str:
        return json.dumps(asdict(self), default=str, separators=(",", ":"))
