from __future__ import annotations

from detection_engineering_platform.models import Detection, Level, RuleType
from detection_engineering_platform.risk_aggregator import aggregate_risk, score_detection


def _detection(rule_id, rule_type, level, entity, timestamp, mitre=()):
    return Detection(
        rule_id=rule_id, rule_version=1, rule_type=rule_type, title=rule_id, level=level,
        entity=entity, matched_event_ids=("e1",), evidence_summary="...", mitre_mapping=mitre, timestamp=timestamp,
    )


def test_score_detection_base_level_only():
    d = _detection("R1", RuleType.SIGMA, Level.MEDIUM, {"host": "h1"}, 0.0)
    scored = score_detection(d)
    assert scored.total_score == 45


def test_score_detection_mitre_bonus_capped():
    mitre = ({"confidence": "high"}, {"confidence": "high"})  # 20+20=40 raw, capped at 25
    d = _detection("R1", RuleType.SIGMA, Level.HIGH, {"host": "h1"}, 0.0, mitre=mitre)
    scored = score_detection(d)
    assert scored.total_score == 95  # 70 base + 25 capped


def test_score_detection_stateful_bonus_applies_only_to_stateful_types():
    stateless = _detection("R1", RuleType.SIGMA, Level.HIGH, {"host": "h1"}, 0.0)
    stateful = _detection("R2", RuleType.THRESHOLD, Level.HIGH, {"host": "h1"}, 0.0)
    assert score_detection(stateful).total_score == score_detection(stateless).total_score + 10


def test_aggregate_risk_clusters_by_entity():
    d1 = _detection("R1", RuleType.SIGMA, Level.HIGH, {"host": "h1"}, 1000.0)
    d2 = _detection("R2", RuleType.BEHAVIORAL, Level.CRITICAL, {"host": "h1"}, 1050.0)
    d3 = _detection("R3", RuleType.THRESHOLD, Level.MEDIUM, {"host": "h1"}, 1100.0)
    d4 = _detection("R4", RuleType.SIGMA, Level.LOW, {"host": "h2"}, 1100.0)

    results = aggregate_risk([d1, d2, d3, d4], correlation_window_seconds=900)
    by_host = {r.entity["host"]: r for r in results}
    assert set(by_host) == {"h1", "h2"}
    assert set(by_host["h1"].contributing_rule_ids) == {"R1", "R2", "R3"}
    assert by_host["h2"].contributing_rule_ids == ("R4",)


def test_aggregate_risk_takes_strongest_detection_as_base_not_sum():
    d1 = _detection("R1", RuleType.SIGMA, Level.LOW, {"host": "h1"}, 0.0)  # 20
    d2 = _detection("R2", RuleType.SIGMA, Level.CRITICAL, {"host": "h1"}, 10.0)  # 90
    results = aggregate_risk([d1, d2], correlation_window_seconds=900)
    assert len(results) == 1
    # base is the strongest single score (90), not 20+90=110
    assert results[0].total_risk_score >= 90


def test_aggregate_risk_co_occurrence_bonus_capped_at_100():
    detections = [_detection(f"R{i}", RuleType.SIGMA, Level.CRITICAL, {"host": "h1"}, float(i * 10)) for i in range(5)]
    results = aggregate_risk(detections, correlation_window_seconds=900)
    assert results[0].total_risk_score <= 100


def test_aggregate_risk_splits_clusters_outside_correlation_window():
    d1 = _detection("R1", RuleType.SIGMA, Level.HIGH, {"host": "h1"}, 0.0)
    d2 = _detection("R2", RuleType.SIGMA, Level.HIGH, {"host": "h1"}, 5000.0)
    results = aggregate_risk([d1, d2], correlation_window_seconds=900)
    assert len(results) == 2


def test_aggregate_risk_ignores_detections_without_entity():
    d1 = _detection("R1", RuleType.SIGMA, Level.HIGH, {}, 0.0)
    results = aggregate_risk([d1], correlation_window_seconds=900)
    assert results == []
