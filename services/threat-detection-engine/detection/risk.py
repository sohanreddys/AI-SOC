"""Detection-level risk scoring.

Design decision — this is a second, distinct scoring pass from Phase 3's
`risk_score`, not a passthrough of it: Phase 3 scores one raw event in
isolation, before it's known whether that event is part of a real attack
pattern. This engine scores a *detection* — something a rule or a behavior
correlator has already decided is meaningful — so it factors in evidence
this engine has that Phase 3 never could: how many corroborating events
support the finding, and whether it came from single-event pattern matching
or multi-event behavioral correlation.

Design decision — behavior detections get a flat bonus over rule detections
at equal severity: a behavior detector firing means multiple independent
signals lined up (five auth failures, not one; a persistence write *and* a
network beacon from the same process, not either alone). That is
structurally stronger evidence than one pattern match, and the score should
say so before a human ever reads the description.

Design decision — evidence-count bonus is capped and sub-linear
(`min(len(evidence) * 2, 15)`), not unbounded: a behavior detector that
accumulated 200 corroborating events during a long window is not 200x more
suspicious than one with 5 — past a point, more evidence confirms the same
finding rather than making it categorically worse. Same "bounded, not
summed" reasoning as Phase 3's MITRE confidence cap.
"""

from __future__ import annotations

from .models import MitreTechnique, Severity

_BASE_SCORE = {
    Severity.INFO: 5,
    Severity.LOW: 20,
    Severity.MEDIUM: 45,
    Severity.HIGH: 70,
    Severity.CRITICAL: 90,
}

_CONFIDENCE_BONUS = {"low": 5, "medium": 12, "high": 20}
_MAX_MITRE_BONUS = 25
_BEHAVIOR_ENGINE_BONUS = 10
_EVIDENCE_BONUS_PER_ITEM = 2
_MAX_EVIDENCE_BONUS = 15


class RiskScorer:
    def score(
        self,
        severity: Severity,
        techniques: list[MitreTechnique],
        *,
        engine: str,
        evidence_count: int,
    ) -> int:
        total = _BASE_SCORE[severity]

        mitre_bonus = sum(_CONFIDENCE_BONUS.get(t.confidence, 0) for t in techniques)
        total += min(mitre_bonus, _MAX_MITRE_BONUS)

        if engine == "behavior":
            total += _BEHAVIOR_ENGINE_BONUS

        evidence_bonus = max(0, evidence_count - 1) * _EVIDENCE_BONUS_PER_ITEM
        total += min(evidence_bonus, _MAX_EVIDENCE_BONUS)

        return max(0, min(100, round(total)))
