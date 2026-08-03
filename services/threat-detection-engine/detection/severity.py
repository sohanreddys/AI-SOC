"""Turns a risk_score into a Severity, with category-specific floors.

Design decision — severity is derived from `risk_score` by threshold, not
assigned independently by each rule/behavior: if every one of the ~18
detectors in this engine hand-picked its own severity, two detectors for
the same category could disagree for no principled reason, and tuning
"how sensitive is HIGH" would mean editing eighteen files instead of one
threshold table.

Design decision — a per-category severity *floor*, applied after the
threshold lookup: this is what stops a technically-low-scoring reverse
shell from ever being labeled "low." A rule or behavior can under-produce a
risk_score for reasons that have nothing to do with how dangerous the
underlying technique is (e.g. a reverse-shell rule fires on exactly one
event, so it gets no evidence-count bonus from risk.py) — but a live
reverse shell is never actually a low-priority finding. The floor table
encodes that analyst judgment once, centrally, instead of forcing every
reverse-shell rule to artificially inflate its own inputs to compensate.
"""

from __future__ import annotations

from .models import Severity, ThreatCategory

_THRESHOLDS: list[tuple[int, Severity]] = [
    (85, Severity.CRITICAL),
    (65, Severity.HIGH),
    (40, Severity.MEDIUM),
    (15, Severity.LOW),
    (0, Severity.INFO),
]

# Categories where even a minimal, single-signal match is never "routine."
_SEVERITY_FLOOR: dict[ThreatCategory, Severity] = {
    ThreatCategory.REVERSE_SHELL: Severity.HIGH,
    ThreatCategory.CREDENTIAL_ATTACK: Severity.MEDIUM,
    ThreatCategory.LATERAL_MOVEMENT: Severity.HIGH,
    ThreatCategory.DATA_EXFILTRATION: Severity.MEDIUM,
    ThreatCategory.PRIVILEGE_ESCALATION: Severity.MEDIUM,
}


class SeverityClassifier:
    def classify(self, risk_score: int, category: ThreatCategory) -> Severity:
        threshold_severity = next(sev for floor, sev in _THRESHOLDS if risk_score >= floor)
        floor = _SEVERITY_FLOOR.get(category)
        if floor is not None and floor.rank > threshold_severity.rank:
            return floor
        return threshold_severity
