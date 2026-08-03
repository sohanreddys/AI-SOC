"""The parser architecture. This is the file that makes it "scalable."

Design decision — a template-method base class, not eight independent
functions: `normalize()` here is concrete and final in spirit — it owns
every cross-cutting concern (pulling `event_id`/`timestamp`/`host` from the
envelope, calling the MITRE mapper, calling the risk scorer, assembling the
`UnifiedEvent`). Each subclass implements exactly four small, source-specific
hook methods: `extract_user`, `extract_process`, `build_description`, and
`map_mitre`. That split is what makes adding a ninth or tenth log source a
bounded, mechanical change — a new subclass with four short methods plus one
registry entry — instead of a change that risks touching (and re-testing)
severity classification, risk scoring, or JSON serialization, none of which
have anything to do with the new source.

Design decision — severity is not re-invented here, it's *escalated*: the
collection engine (Phase 2) already assigns a first-pass severity at
capture time (e.g. `auth_log.py` already flags failed logins as HIGH). This
layer defers to that by default and only raises it — never lowers it — when
a high-confidence MITRE match disagrees with a collector that called
something routine. Silently downgrading a collector's severity call would
throw away signal the collector had better context to make; only ratcheting
upward is the safe direction for a security pipeline.

Design decision — normalize() cannot raise for a well-formed input: every
hook is called inside `normalize()`'s own try/except per hook category so a
single malformed field (e.g. `cmdline` unexpectedly a string instead of a
list in `for_process`) degrades that one hook's output to a safe default
instead of losing the whole event. Losing a security event to a formatting
bug is a worse outcome than shipping it with an empty `mitre_mapping`.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import Any

from .mitre import MitreMapper
from .models import MitreTechnique, Severity, UnifiedEvent, utc_now_iso
from .risk import RiskScorer

logger = logging.getLogger("normalizer.base")


class BaseNormalizer(ABC):
    #: canonical value written into UnifiedEvent.source — one of the 7
    #: categories the assignment named (plus "system" covering crash
    #: reports, documented in crash_report.py).
    category: str

    def __init__(self, mitre: MitreMapper | None = None, risk: RiskScorer | None = None):
        self.mitre = mitre or MitreMapper()
        self.risk = risk or RiskScorer()

    # ------------------------------------------------------------------ #
    # Concrete pipeline — subclasses never override this.
    # ------------------------------------------------------------------ #
    def normalize(self, raw_event: dict[str, Any]) -> UnifiedEvent:
        data = raw_event.get("data") or {}

        user = self._safe(self.extract_user, raw_event, data, default=None)
        process = self._safe(self.extract_process, raw_event, data, default=None)
        description = self._safe(
            self.build_description, raw_event, data, default=f"{self.category} event"
        )
        mitre_mapping = self._safe(self.map_mitre, raw_event, data, default=[])

        severity = self._classify_severity(raw_event, mitre_mapping)
        timestamp = raw_event.get("timestamp_utc") or utc_now_iso()
        risk_score = self.risk.score(severity, mitre_mapping, timestamp)

        raw_log = raw_event.get("raw")
        if not raw_log:
            import json

            raw_log = json.dumps(data, default=str)

        return UnifiedEvent(
            event_id=raw_event.get("event_id") or _fallback_id(),
            timestamp=timestamp,
            host=raw_event.get("host_id") or "unknown",
            user=user,
            process=process,
            event_type=raw_event.get("event_type", "unknown"),
            severity=severity.value,
            source=self.category,
            description=description,
            raw_log=raw_log,
            mitre_mapping=[t.to_dict() for t in mitre_mapping],
            risk_score=risk_score,
        )

    def _classify_severity(
        self, raw_event: dict[str, Any], mitre_mapping: list[MitreTechnique]
    ) -> Severity:
        base = Severity.from_value(raw_event.get("severity"))
        if any(t.confidence == "high" for t in mitre_mapping) and base.rank < Severity.HIGH.rank:
            return Severity.HIGH
        if any(t.confidence == "medium" for t in mitre_mapping) and base.rank < Severity.MEDIUM.rank:
            return Severity.MEDIUM
        return base

    def _safe(self, hook, raw_event, data, *, default):
        try:
            return hook(raw_event, data)
        except Exception:
            logger.exception("%s.%s raised on event_type=%s", type(self).__name__, hook.__name__, raw_event.get("event_type"))
            return default

    # ------------------------------------------------------------------ #
    # Hooks — every subclass implements these four.
    # ------------------------------------------------------------------ #
    @abstractmethod
    def extract_user(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str | None: ...

    @abstractmethod
    def extract_process(self, raw_event: dict[str, Any], data: dict[str, Any]) -> dict[str, Any] | None: ...

    @abstractmethod
    def build_description(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str: ...

    @abstractmethod
    def map_mitre(self, raw_event: dict[str, Any], data: dict[str, Any]) -> list[MitreTechnique]: ...


class GenericNormalizer(BaseNormalizer):
    """Fallback for any `source` value not in the registry.

    Why this exists at all: a collector added later (or a raw event
    replayed from an unexpected origin) with a `source` string this engine
    has never seen must still become a valid UnifiedEvent, not a dropped
    line or a crashed process. It carries through whatever host/severity/
    description it can find and never claims a MITRE mapping it has no
    basis for.
    """

    category = "unknown"

    def extract_user(self, raw_event, data):
        return data.get("user") or data.get("username")

    def extract_process(self, raw_event, data):
        return None

    def build_description(self, raw_event, data):
        return f"Unrecognized source '{raw_event.get('source', 'unknown')}': {raw_event.get('event_type', 'event')}"

    def map_mitre(self, raw_event, data):
        return []


def _fallback_id() -> str:
    import uuid

    return str(uuid.uuid4())
