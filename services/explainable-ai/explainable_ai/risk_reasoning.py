"""Decomposes a detection's `risk_score` back into the exact factors
`threat-detection-engine/detection/risk.py`'s real `RiskScorer.score()`
computed it from -- not an approximation or a re-derived heuristic, the
literal same constants and formula, reimplemented here (per-service
isolation convention) so "why is the risk 82" has a real, verifiable
answer instead of restating the number.

The formula (unchanged from that module, see its own docstring for the
full reasoning behind each constant):
`base(severity) + min(sum(mitre_confidence_bonus), 25) + (10 if behavior
engine else 0) + min((evidence_count - 1) * 2, 15)`, clamped to [0, 100].
"""

from __future__ import annotations

from .models import RiskFactor, RiskReasoning

_BASE_SCORE = {"info": 5, "low": 20, "medium": 45, "high": 70, "critical": 90}
_CONFIDENCE_BONUS = {"low": 5, "medium": 12, "high": 20}
_MAX_MITRE_BONUS = 25
_BEHAVIOR_ENGINE_BONUS = 10
_EVIDENCE_BONUS_PER_ITEM = 2
_MAX_EVIDENCE_BONUS = 15


def explain_risk_score(
    total_risk_score: int,
    severity: str,
    mitre_mapping: list[dict],
    engine: str,
    evidence_count: int,
) -> RiskReasoning:
    factors: list[RiskFactor] = []

    base = _BASE_SCORE.get(severity, 0)
    factors.append(
        RiskFactor(
            name="Base severity",
            contribution_points=base,
            description=f"'{severity}' severity detections start at {base} points.",
        )
    )

    raw_mitre_bonus = sum(_CONFIDENCE_BONUS.get(t.get("confidence", ""), 0) for t in mitre_mapping)
    mitre_bonus = min(raw_mitre_bonus, _MAX_MITRE_BONUS)
    if mitre_mapping:
        capped_note = " (capped)" if raw_mitre_bonus > _MAX_MITRE_BONUS else ""
        factors.append(
            RiskFactor(
                name="MITRE ATT&CK confidence",
                contribution_points=mitre_bonus,
                description=(
                    f"{len(mitre_mapping)} mapped technique(s) contributed {raw_mitre_bonus} points"
                    f"{capped_note}, capped at {_MAX_MITRE_BONUS}."
                ),
            )
        )

    if engine == "behavior":
        factors.append(
            RiskFactor(
                name="Multi-event behavioral correlation",
                contribution_points=_BEHAVIOR_ENGINE_BONUS,
                description=(
                    f"This finding came from correlating multiple independent signals, not a single "
                    f"pattern match — structurally stronger evidence, worth {_BEHAVIOR_ENGINE_BONUS} points."
                ),
            )
        )

    raw_evidence_bonus = max(0, evidence_count - 1) * _EVIDENCE_BONUS_PER_ITEM
    evidence_bonus = min(raw_evidence_bonus, _MAX_EVIDENCE_BONUS)
    if evidence_count > 1:
        capped_note = " (capped)" if raw_evidence_bonus > _MAX_EVIDENCE_BONUS else ""
        factors.append(
            RiskFactor(
                name="Corroborating evidence",
                contribution_points=evidence_bonus,
                description=(
                    f"{evidence_count} supporting events contributed {evidence_bonus} points{capped_note} "
                    f"(2 points each beyond the first, capped at {_MAX_EVIDENCE_BONUS})."
                ),
            )
        )

    return RiskReasoning(total_risk_score=total_risk_score, factors=factors)
