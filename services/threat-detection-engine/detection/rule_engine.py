"""Stateless, single-event pattern matching — the Sigma-style half of this engine.

Design decision — a `Rule` is data (a dataclass holding two small callables),
not a class hierarchy: Sigma itself (the detection-as-code format the Phase 0
architecture already commits to — see `data/sigma-rules/` in the original
folder structure) represents a rule as a declarative document, not code. A
`Rule` here is the closest fit in plain Python without inventing a YAML DSL
for a project this size: `matcher(event, structured) -> bool` is the
condition, `describe(event, structured) -> str` is the human-readable
finding text. Every rule module (`rules/persistence.py`, etc.) exports a
flat `RULES: list[Rule]`, and `rules/__init__.py` concatenates them — adding
an eleventh detection is one function plus one list entry, not a change to
this file.

Design decision — a base_severity travels with each rule (not each match):
the engine still needs *some* starting severity to feed `risk.py` before a
risk_score exists (see `risk.py`'s docstring on why deriving severity from
risk_score, and risk_score from severity, would be circular). A rule
declares "a LaunchAgents write is inherently MEDIUM-and-up," and the actual
final severity — after MITRE confidence and evidence are folded in — is
computed downstream by `SeverityClassifier`, which can and does raise it.

Design decision — one rule's exception never stops the others: `evaluate()`
wraps each `matcher()` call individually. A regex bug in one rule module
must not blind the other seventeen detectors to the same event — this is
the same per-unit isolation philosophy as the collection engine's
per-collector supervisor and Phase 3's per-hook `_safe()` wrapper.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Callable

from .mitre import techniques_for
from .models import Detection, Evidence, Severity, ThreatCategory
from .risk import RiskScorer
from .severity import SeverityClassifier
from .structured import extract_structured

logger = logging.getLogger("detection.rule_engine")

EventMatcher = Callable[[dict[str, Any], dict[str, Any]], bool]
EventDescriber = Callable[[dict[str, Any], dict[str, Any]], str]


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    category: ThreatCategory
    base_severity: Severity
    matcher: EventMatcher
    describe: EventDescriber


class RuleEngine:
    def __init__(
        self,
        rules: list[Rule],
        risk_scorer: RiskScorer | None = None,
        severity_classifier: SeverityClassifier | None = None,
    ):
        self.rules = rules
        self.risk = risk_scorer or RiskScorer()
        self.severity = severity_classifier or SeverityClassifier()

    def evaluate(self, event: dict[str, Any]) -> list[Detection]:
        structured = extract_structured(event)
        detections: list[Detection] = []
        for rule in self.rules:
            try:
                matched = rule.matcher(event, structured)
            except Exception:
                logger.exception("rule %s raised while matching event_type=%s", rule.rule_id, event.get("event_type"))
                continue
            if matched:
                detections.append(self._build_detection(rule, event, structured))
        return detections

    def _build_detection(self, rule: Rule, event: dict[str, Any], structured: dict[str, Any]) -> Detection:
        techniques = techniques_for(rule.category)
        risk_score = self.risk.score(rule.base_severity, techniques, engine="rule", evidence_count=1)
        severity = self.severity.classify(risk_score, rule.category)

        try:
            description = rule.describe(event, structured)
        except Exception:
            logger.exception("rule %s raised while describing event_type=%s", rule.rule_id, event.get("event_type"))
            description = rule.title

        evidence = [
            Evidence(
                event_id=event.get("event_id", ""),
                timestamp=event.get("timestamp", ""),
                summary=event.get("description", ""),
            ).to_dict()
        ]

        return Detection(
            timestamp=event.get("timestamp", ""),
            host=event.get("host", "unknown"),
            user=event.get("user"),
            process=event.get("process"),
            category=rule.category.value,
            engine="rule",
            rule_id=rule.rule_id,
            title=rule.title,
            description=description,
            severity=severity.value,
            risk_score=risk_score,
            mitre_mapping=[t.to_dict() for t in techniques],
            evidence=evidence,
        )
