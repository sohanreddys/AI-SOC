from normalizer.models import MitreTechnique, Severity
from normalizer.risk import RiskScorer


def test_base_score_by_severity_is_monotonic():
    scorer = RiskScorer()
    scores = [scorer.score(sev, [], "2026-07-28T12:00:00.000000Z") for sev in Severity]
    assert scores == sorted(scores)


def test_mitre_confidence_increases_score():
    scorer = RiskScorer()
    base = scorer.score(Severity.LOW, [], "2026-07-28T12:00:00.000000Z")
    with_hit = scorer.score(
        Severity.LOW,
        [MitreTechnique("T1110", "Brute Force", "Credential Access", "high")],
        "2026-07-28T12:00:00.000000Z",
    )
    assert with_hit > base


def test_mitre_bonus_is_capped_not_summed_unboundedly():
    scorer = RiskScorer()
    many_low_hits = [
        MitreTechnique(f"T{i}", "x", "y", "low") for i in range(20)
    ]
    score = scorer.score(Severity.INFO, many_low_hits, "2026-07-28T12:00:00.000000Z")
    # 20 * 5 = 100 uncapped; base(info)=5 + capped(30) = 35, must stay far below 100+
    assert score <= 5 + 30


def test_score_is_always_within_bounds():
    scorer = RiskScorer()
    hits = [MitreTechnique("T1", "x", "y", "high")] * 10
    score = scorer.score(Severity.CRITICAL, hits, "2026-07-28T23:30:00.000000Z")
    assert 0 <= score <= 100


def test_off_hours_bonus_applied_at_night_utc():
    scorer = RiskScorer()
    day = scorer.score(Severity.LOW, [], "2026-07-28T12:00:00.000000Z")
    night = scorer.score(Severity.LOW, [], "2026-07-28T02:00:00.000000Z")
    assert night == day + 5


def test_missing_or_malformed_timestamp_does_not_crash():
    scorer = RiskScorer()
    assert scorer.score(Severity.INFO, [], None) >= 0
    assert scorer.score(Severity.INFO, [], "not-a-timestamp") >= 0
