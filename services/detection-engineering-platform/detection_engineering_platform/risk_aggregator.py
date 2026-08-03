"""Risk aggregation: scores one `Detection` on its own merits, then
combines multiple detections for the *same entity* within a correlation
window into one composite score -- the "Risk aggregation" capability,
distinct from what each rule already reports on its own.

Per-detection scoring reuses the same explainable-factor formula shape
`threat-detection-engine/detection/risk.py` established (base-by-severity
+ a capped MITRE-confidence bonus), reimplemented here per this project's
per-service isolation convention, plus one addition specific to this
platform's rule taxonomy: a bonus for stateful rule types (THRESHOLD/
CORRELATION/SEQUENCE/TEMPORAL/BEHAVIORAL), since a multi-event pattern is
structurally stronger evidence than one stateless field match -- the same
"behavior engine bonus" reasoning that module's own formula uses for its
two-engine split.

Design decision — aggregation takes the *strongest single detection's*
score as the base, not a sum: summing N detections' scores would let five
low-severity rules firing together outscore one genuinely critical
detection, which inverts what a SOC analyst actually wants triaged first.
What aggregation *adds* on top is a capped bonus for how many *distinct*
rules corroborated that same entity within the window -- real additional
signal (five independent detections agreeing is stronger evidence than
one), without letting quantity alone inflate past what the strongest
individual finding already established.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .models import Detection, Level, RuleType

_BASE_SCORE = {
    Level.INFORMATIONAL: 5, Level.LOW: 20, Level.MEDIUM: 45, Level.HIGH: 70, Level.CRITICAL: 90,
}
_MITRE_CONFIDENCE_BONUS = {"low": 5, "medium": 12, "high": 20}
_MAX_MITRE_BONUS = 25
_STATEFUL_TYPE_BONUS = 10.0
_CO_OCCURRENCE_BONUS_PER_EXTRA_RULE = 8.0
_MAX_CO_OCCURRENCE_BONUS = 24.0

_STATELESS_TYPES = frozenset({RuleType.SIGMA, RuleType.CUSTOM})


@dataclass(frozen=True)
class RiskFactor:
    name: str
    points: float
    description: str


@dataclass(frozen=True)
class ScoredDetection:
    detection: Detection
    total_score: float
    factors: tuple[RiskFactor, ...]


@dataclass(frozen=True)
class AggregatedRisk:
    entity: dict[str, str]
    total_risk_score: int
    factors: tuple[RiskFactor, ...]
    contributing_rule_ids: tuple[str, ...]
    detection_ids: tuple[str, ...]
    window_start: float
    window_end: float


def score_detection(detection: Detection) -> ScoredDetection:
    base = _BASE_SCORE.get(detection.level, 0)
    factors = [RiskFactor("Base level", base, f"'{detection.level.value}' level detections start at {base} points.")]

    if detection.mitre_mapping:
        raw_bonus = sum(_MITRE_CONFIDENCE_BONUS.get(m.get("confidence", ""), 0) for m in detection.mitre_mapping)
        mitre_bonus = min(raw_bonus, _MAX_MITRE_BONUS)
        capped_note = " (capped)" if raw_bonus > _MAX_MITRE_BONUS else ""
        factors.append(
            RiskFactor(
                "MITRE ATT&CK confidence", mitre_bonus,
                f"{len(detection.mitre_mapping)} mapped technique(s) contributed {raw_bonus} points{capped_note}, capped at {_MAX_MITRE_BONUS}.",
            )
        )

    if detection.rule_type not in _STATELESS_TYPES:
        factors.append(
            RiskFactor(
                "Multi-event correlation", _STATEFUL_TYPE_BONUS,
                f"{detection.rule_type.value} rules require a pattern across multiple events, not a single field match -- structurally stronger evidence.",
            )
        )

    total = min(100.0, sum(f.points for f in factors))
    return ScoredDetection(detection=detection, total_score=total, factors=tuple(factors))


def aggregate_risk(detections: list[Detection], *, correlation_window_seconds: float = 900.0) -> list[AggregatedRisk]:
    """Groups detections by entity, clusters each entity's detections into
    time-adjacent bursts (any two detections within
    `correlation_window_seconds` of each other belong to the same
    cluster), and scores each cluster once."""
    by_entity: dict[tuple[tuple[str, str], ...], list[Detection]] = defaultdict(list)
    for d in detections:
        if not d.entity:
            continue
        by_entity[tuple(sorted(d.entity.items()))].append(d)

    results: list[AggregatedRisk] = []
    for entity_key, group in by_entity.items():
        group.sort(key=lambda d: d.timestamp)
        for cluster in _cluster_by_time(group, correlation_window_seconds):
            results.append(_score_cluster(dict(entity_key), cluster))
    return results


def _cluster_by_time(detections: list[Detection], window_seconds: float) -> list[list[Detection]]:
    clusters: list[list[Detection]] = []
    current = [detections[0]]
    for d in detections[1:]:
        if d.timestamp - current[-1].timestamp <= window_seconds:
            current.append(d)
        else:
            clusters.append(current)
            current = [d]
    clusters.append(current)
    return clusters


def _score_cluster(entity: dict[str, str], cluster: list[Detection]) -> AggregatedRisk:
    scored = [score_detection(d) for d in cluster]
    strongest = max(scored, key=lambda s: s.total_score)
    distinct_rule_ids = list(dict.fromkeys(d.rule_id for d in cluster))  # preserves first-seen order

    factors = [
        RiskFactor(
            "Strongest individual detection", strongest.total_score,
            f"Highest-scoring detection in this cluster: {strongest.detection.rule_id} ({strongest.detection.title}).",
        )
    ]
    co_occurrence_bonus = 0.0
    if len(distinct_rule_ids) > 1:
        raw_bonus = (len(distinct_rule_ids) - 1) * _CO_OCCURRENCE_BONUS_PER_EXTRA_RULE
        co_occurrence_bonus = min(raw_bonus, _MAX_CO_OCCURRENCE_BONUS)
        capped_note = " (capped)" if raw_bonus > _MAX_CO_OCCURRENCE_BONUS else ""
        factors.append(
            RiskFactor(
                "Multi-rule co-occurrence", co_occurrence_bonus,
                f"{len(distinct_rule_ids)} distinct rules fired for this entity within the correlation window, "
                f"contributing {raw_bonus:.0f} points{capped_note}, capped at {_MAX_CO_OCCURRENCE_BONUS:.0f}.",
            )
        )

    total_score = min(100.0, strongest.total_score + co_occurrence_bonus)
    return AggregatedRisk(
        entity=entity,
        total_risk_score=int(round(total_score)),
        factors=tuple(factors),
        contributing_rule_ids=tuple(distinct_rule_ids),
        detection_ids=tuple(d.detection_id for d in cluster),
        window_start=cluster[0].timestamp,
        window_end=cluster[-1].timestamp,
    )
