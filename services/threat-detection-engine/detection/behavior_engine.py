"""Stateful, multi-event correlation — the half a per-event rule structurally cannot do.

Design decision — this is the component both Phase 3's `mitre.py` and this
engine's own `rule_engine.py` explicitly deferred to: neither a normalizer
nor a stateless rule can see "five auth failures in ninety seconds" or "a
persistence write followed by a network connection" — each only ever sees
one event. `BehaviorDetector` exists specifically to hold state (a sliding
window keyed by host/user/process) across calls, which is also exactly why
it's a class with instance state rather than another `(event) -> bool`
function like `rule_engine.Rule`.

Design decision — one reusable base class (`BehaviorDetector`), six thin
subclasses: every correlation here reduces to the same shape — pick a key
to group by, pick a value to accumulate per event, decide whether the
accumulated window crosses a threshold. `BehaviorDetector.observe()` owns
the window bookkeeping (append, prune expired entries, cooldown) once;
each subclass in `behaviors/` implements exactly `extract_key`,
`extract_value`, and `check`. Same "four hooks, one template method"
pattern as Phase 3's `BaseNormalizer` and this engine's own `Rule` —
consistent across the whole pipeline on purpose, so a maintainer who's
read one of these files already knows the shape of the other two.

Design decision — cooldown per key, separate from the window itself: once a
port scan crosses the 15-port threshold, every event after that within the
same window would otherwise refire the same finding (16 ports, 17 ports,
18 ports, all still "true"). `cooldown_seconds` suppresses re-firing for
the same key for a period after a match — the finding already exists; what
matters next is whether it's still happening *later*, not every single
event in between.

Design decision — `housekeep()` bounds memory explicitly, called
periodically by `BehaviorEngine` rather than on every event: a 24/7 service
will eventually see thousands of distinct hosts/users/pids over its
lifetime. Without pruning, `_windows` grows forever even though the vast
majority of keys go cold (that process exited, that user session ended).
Checking on every single event would mean scanning the whole key space
constantly for no benefit; checking every N events amortizes that cost
while still bounding worst-case memory growth.
"""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .mitre import techniques_for
from .models import Detection, Evidence, Severity, ThreatCategory
from .risk import RiskScorer
from .severity import SeverityClassifier
from .structured import extract_structured

logger = logging.getLogger("detection.behavior_engine")

_HOUSEKEEP_EVERY_N_EVENTS = 500


def event_epoch(event: dict[str, Any]) -> float:
    ts = event.get("timestamp")
    if not ts:
        return time.time()
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return time.time()


@dataclass
class WindowEntry:
    at: float
    event: dict[str, Any]
    value: Any


@dataclass
class BehaviorMatch:
    description: str
    evidence_events: list[dict[str, Any]]


class BehaviorDetector(ABC):
    behavior_id: str
    title: str
    category: ThreatCategory
    base_severity: Severity
    window_seconds: float
    cooldown_seconds: float = 120.0

    def __init__(self) -> None:
        self._windows: dict[str, deque[WindowEntry]] = defaultdict(deque)
        self._last_fired: dict[str, float] = {}

    def observe(self, event: dict[str, Any], structured: dict[str, Any]) -> BehaviorMatch | None:
        key = self.extract_key(event, structured)
        if key is None:
            return None

        now = event_epoch(event)
        window = self._windows[key]
        window.append(WindowEntry(at=now, event=event, value=self.extract_value(event, structured)))
        self._prune(window, now)

        if self._in_cooldown(key, now):
            return None

        match = self.check(key, list(window))
        if match is not None:
            self._last_fired[key] = now
        return match

    def housekeep(self, now: float) -> None:
        stale_keys = [
            key
            for key, window in self._windows.items()
            if not window or (now - window[-1].at) > self.window_seconds * 2
        ]
        for key in stale_keys:
            self._windows.pop(key, None)
            self._last_fired.pop(key, None)

    def _prune(self, window: deque[WindowEntry], now: float) -> None:
        cutoff = now - self.window_seconds
        while window and window[0].at < cutoff:
            window.popleft()

    def _in_cooldown(self, key: str, now: float) -> bool:
        last = self._last_fired.get(key)
        return last is not None and (now - last) < self.cooldown_seconds

    @abstractmethod
    def extract_key(self, event: dict[str, Any], structured: dict[str, Any]) -> str | None: ...

    @abstractmethod
    def extract_value(self, event: dict[str, Any], structured: dict[str, Any]) -> Any: ...

    @abstractmethod
    def check(self, key: str, entries: list[WindowEntry]) -> BehaviorMatch | None: ...


class BehaviorEngine:
    def __init__(
        self,
        detectors: list[BehaviorDetector],
        risk_scorer: RiskScorer | None = None,
        severity_classifier: SeverityClassifier | None = None,
    ):
        self.detectors = detectors
        self.risk = risk_scorer or RiskScorer()
        self.severity = severity_classifier or SeverityClassifier()
        self._events_since_housekeep = 0

    def evaluate(self, event: dict[str, Any]) -> list[Detection]:
        structured = extract_structured(event)
        detections: list[Detection] = []
        for detector in self.detectors:
            try:
                match = detector.observe(event, structured)
            except Exception:
                logger.exception(
                    "behavior detector %s raised on event_type=%s", detector.behavior_id, event.get("event_type")
                )
                continue
            if match is not None:
                detections.append(self._build_detection(detector, event, match))

        self._events_since_housekeep += 1
        if self._events_since_housekeep >= _HOUSEKEEP_EVERY_N_EVENTS:
            now = event_epoch(event)
            for detector in self.detectors:
                detector.housekeep(now)
            self._events_since_housekeep = 0

        return detections

    def _build_detection(self, detector: BehaviorDetector, event: dict[str, Any], match: BehaviorMatch) -> Detection:
        techniques = techniques_for(detector.category)
        risk_score = self.risk.score(
            detector.base_severity, techniques, engine="behavior", evidence_count=len(match.evidence_events)
        )
        severity = self.severity.classify(risk_score, detector.category)

        evidence = [
            Evidence(
                event_id=e.get("event_id", ""),
                timestamp=e.get("timestamp", ""),
                summary=e.get("description", ""),
            ).to_dict()
            for e in match.evidence_events
        ]

        return Detection(
            timestamp=event.get("timestamp", ""),
            host=event.get("host", "unknown"),
            user=event.get("user"),
            process=event.get("process"),
            category=detector.category.value,
            engine="behavior",
            rule_id=detector.behavior_id,
            title=detector.title,
            description=match.description,
            severity=severity.value,
            risk_score=risk_score,
            mitre_mapping=[t.to_dict() for t in techniques],
            evidence=evidence,
        )
