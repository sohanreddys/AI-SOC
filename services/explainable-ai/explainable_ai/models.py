"""Every type this service produces, assembled by `pipeline.py` into one
`AlertExplanation` -- the seven things the brief requires every alert to
explain, each as its own typed section rather than one opaque text blob,
so the API/frontend can render (or omit) each independently."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class FeatureContribution:
    feature_name: str
    value: float
    #: Signed SHAP value (or global importance when no SHAP explainer is
    #: available for this model -- see shap_explainer.py's fallback).
    contribution: float
    direction: str  # "increased_risk" | "decreased_risk"


@dataclass(slots=True)
class DecisionPathStep:
    feature_name: str
    threshold: float
    actual_value: float
    #: Which branch the actual value took at this split.
    direction: str  # "<=" | ">"
    node_samples: int


@dataclass(slots=True)
class HistoricalComparison:
    feature_name: str
    current_value: float
    baseline_mean: float
    baseline_std: float
    z_score: float
    #: Plain-English framing of z_score, e.g. "3.2x above this host's
    #: typical value" -- what a SOC analyst actually reads, the z-score
    #: is what a chart plots.
    deviation_label: str
    n_historical_samples: int


@dataclass(slots=True)
class MitreExplanation:
    technique_id: str
    technique_name: str
    tactic: str
    confidence: str
    narrative: str


@dataclass(slots=True)
class RiskFactor:
    name: str
    contribution_points: float  # how many of the total risk_score points this factor accounts for
    description: str


@dataclass(slots=True)
class RiskReasoning:
    total_risk_score: int
    factors: list[RiskFactor]


@dataclass(slots=True)
class RemediationStep:
    priority: int  # 1 = do first
    action: str
    rationale: str


@dataclass(slots=True)
class AlertExplanation:
    detection_id: str
    generated_at: float
    #: "Why it was triggered" -- one plain-English sentence naming the
    #: rule/behavior/model that fired, before any of the deeper sections.
    trigger_reason: str
    model_name: str | None  # None when this detection came from a rule/behavior engine, not a classical model
    model_confidence: float | None
    feature_contributions: list[FeatureContribution]
    decision_path: list[DecisionPathStep]
    historical_comparisons: list[HistoricalComparison]
    behavioral_deviation_summary: str
    mitre_explanations: list[MitreExplanation]
    risk_reasoning: RiskReasoning
    remediation: list[RemediationStep]
    analyst_summary: str
    executive_summary: str
    #: True when analyst_summary/executive_summary came from a real LLM
    #: call; False when they're the deterministic template fallback (no
    #: API key configured, or the call failed) -- see llm_explainer.py.
    #: Surfaced to the frontend so it never claims an LLM wrote something
    #: a template actually generated.
    llm_generated: bool
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        from dataclasses import asdict

        return asdict(self)


def new_explanation(detection_id: str, trigger_reason: str) -> AlertExplanation:
    return AlertExplanation(
        detection_id=detection_id,
        generated_at=time.time(),
        trigger_reason=trigger_reason,
        model_name=None,
        model_confidence=None,
        feature_contributions=[],
        decision_path=[],
        historical_comparisons=[],
        behavioral_deviation_summary="",
        mitre_explanations=[],
        risk_reasoning=RiskReasoning(total_risk_score=0, factors=[]),
        remediation=[],
        analyst_summary="",
        executive_summary="",
        llm_generated=False,
    )
