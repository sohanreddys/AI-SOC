from detection.mitre import techniques_for
from detection.models import MitreTechnique, Severity, ThreatCategory
from detection.risk import RiskScorer
from detection.severity import SeverityClassifier


def test_risk_score_increases_with_evidence_count():
    scorer = RiskScorer()
    one = scorer.score(Severity.MEDIUM, [], engine="behavior", evidence_count=1)
    many = scorer.score(Severity.MEDIUM, [], engine="behavior", evidence_count=10)
    assert many > one


def test_risk_evidence_bonus_is_capped():
    scorer = RiskScorer()
    ten = scorer.score(Severity.INFO, [], engine="rule", evidence_count=10)
    hundred = scorer.score(Severity.INFO, [], engine="rule", evidence_count=100)
    assert hundred == ten  # both past the cap


def test_behavior_engine_scores_higher_than_rule_engine_at_equal_inputs():
    scorer = RiskScorer()
    rule_score = scorer.score(Severity.MEDIUM, [], engine="rule", evidence_count=1)
    behavior_score = scorer.score(Severity.MEDIUM, [], engine="behavior", evidence_count=1)
    assert behavior_score > rule_score


def test_risk_score_bounded_0_to_100():
    scorer = RiskScorer()
    hits = [MitreTechnique("T1", "x", "y", "high")] * 5
    score = scorer.score(Severity.CRITICAL, hits, engine="behavior", evidence_count=50)
    assert 0 <= score <= 100


def test_severity_thresholds_are_monotonic_in_risk_score():
    classifier = SeverityClassifier()
    scores = [0, 20, 45, 70, 90]
    severities = [classifier.classify(s, ThreatCategory.PORT_SCANNING) for s in scores]
    ranks = [s.rank for s in severities]
    assert ranks == sorted(ranks)


def test_severity_floor_raises_low_scoring_reverse_shell_to_high():
    classifier = SeverityClassifier()
    severity = classifier.classify(10, ThreatCategory.REVERSE_SHELL)
    assert severity == Severity.HIGH


def test_severity_floor_never_lowers_an_already_higher_score():
    classifier = SeverityClassifier()
    severity = classifier.classify(95, ThreatCategory.REVERSE_SHELL)
    assert severity == Severity.CRITICAL


def test_every_category_has_at_least_one_mitre_technique():
    for category in ThreatCategory:
        techniques = techniques_for(category)
        assert techniques, f"{category} has no MITRE mapping"
        for t in techniques:
            assert t.confidence in {"low", "medium", "high"}
