"""The one schema every source collapses into.

This is the contract for Phase 3. Every field the assignment asked for is
here, in this order, and nothing downstream (a detection rule, an incident
correlator, an analyst's dashboard query) should ever need to know that
`process` came from `psutil` on one event and from a regex over an
EndpointSecurity-less `log stream` line on another.

Design decision — `Severity` is its own small total-order type, not just a
string: `BaseNormalizer.classify_severity()` needs to compare severities
("is this MITRE match more severe than what the collector already said?"),
and comparing strings alphabetically gives nonsense ("critical" < "high"
alphabetically, which is backwards). A rank field on the enum makes that
comparison a one-line `>` instead of a hand-rolled lookup table sprinkled
through the codebase.

Design decision — `process` and `mitre_mapping` are structured (a dict, a
list of dicts), not flattened strings: a SOC analyst's next question after
seeing a process-related event is almost always "which process, which PID,
which parent" — collapsing that into one opaque string would just make the
consumer re-parse it. Same logic for MITRE: a single event can legitimately
match more than one technique (e.g. a LaunchAgent write is both Persistence
and, depending on content, Execution), so this is a list, not a scalar.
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
    def from_value(cls, value: str | None) -> "Severity":
        try:
            return cls(value)
        except ValueError:
            return cls.INFO


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class MitreTechnique:
    technique_id: str
    technique_name: str
    tactic: str
    confidence: str  # "low" | "medium" | "high" — how sure this single stateless rule is

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class ProcessInfo:
    name: str | None = None
    pid: int | None = None
    ppid: int | None = None
    exe: str | None = None
    cmdline: list[str] | None = None

    def to_dict(self) -> dict[str, Any] | None:
        d = {k: v for k, v in asdict(self).items() if v is not None}
        return d or None


@dataclass
class UnifiedEvent:
    timestamp: str
    host: str
    user: str | None
    process: dict[str, Any] | None
    event_type: str
    severity: str
    source: str
    description: str
    raw_log: str
    mitre_mapping: list[dict[str, str]]
    risk_score: int
    # Carried from the collector for traceability across pipeline stages —
    # not one of the requested fields, but dropping the id here would make
    # it impossible for an incident correlator to ever reference "the event
    # that caused this alert," which every downstream stage needs.
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    normalized_at: float = field(default_factory=time.time)

    def to_json(self) -> str:
        return json.dumps(asdict(self), default=str, separators=(",", ":"))
