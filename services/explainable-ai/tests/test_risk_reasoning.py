from __future__ import annotations

from explainable_ai.risk_reasoning import explain_risk_score


def test_base_severity_only():
    reasoning = explain_risk_score(total_risk_score=45, severity="medium", mitre_mapping=[], engine="rule", evidence_count=1)
    assert reasoning.total_risk_score == 45
    assert len(reasoning.factors) == 1
    assert reasoning.factors[0].name == "Base severity"
    assert reasoning.factors[0].contribution_points == 45


def test_mitre_bonus_capped_at_25():
    mitre_mapping = [{"confidence": "high"}, {"confidence": "high"}]  # 20 + 20 = 40 raw
    reasoning = explain_risk_score(total_risk_score=95, severity="high", mitre_mapping=mitre_mapping, engine="rule", evidence_count=1)
    mitre_factor = next(f for f in reasoning.factors if f.name == "MITRE ATT&CK confidence")
    assert mitre_factor.contribution_points == 25
    assert "capped" in mitre_factor.description


def test_behavior_engine_bonus_present_only_for_behavior_engine():
    behavior = explain_risk_score(total_risk_score=80, severity="high", mitre_mapping=[], engine="behavior", evidence_count=1)
    rule = explain_risk_score(total_risk_score=70, severity="high", mitre_mapping=[], engine="rule", evidence_count=1)
    assert any(f.name == "Multi-event behavioral correlation" for f in behavior.factors)
    assert not any(f.name == "Multi-event behavioral correlation" for f in rule.factors)
    behavior_factor = next(f for f in behavior.factors if f.name == "Multi-event behavioral correlation")
    assert behavior_factor.contribution_points == 10


def test_evidence_bonus_capped_at_15():
    reasoning = explain_risk_score(total_risk_score=100, severity="critical", mitre_mapping=[], engine="rule", evidence_count=20)
    evidence_factor = next(f for f in reasoning.factors if f.name == "Corroborating evidence")
    assert evidence_factor.contribution_points == 15
    assert "capped" in evidence_factor.description


def test_evidence_bonus_absent_when_single_evidence_item():
    reasoning = explain_risk_score(total_risk_score=20, severity="low", mitre_mapping=[], engine="rule", evidence_count=1)
    assert not any(f.name == "Corroborating evidence" for f in reasoning.factors)


def test_full_formula_matches_capped_real_case():
    # 70 (high) + min(20+20, 25)=25 + 10 (behavior) + min((5-1)*2, 15)=8 = 133 -> clamped to 100 by the real engine upstream
    mitre_mapping = [{"confidence": "high"}, {"confidence": "high"}]
    reasoning = explain_risk_score(total_risk_score=100, severity="high", mitre_mapping=mitre_mapping, engine="behavior", evidence_count=5)
    factor_sum = sum(f.contribution_points for f in reasoning.factors)
    assert factor_sum == 70 + 25 + 10 + 8


def test_unknown_severity_defaults_to_zero_base():
    reasoning = explain_risk_score(total_risk_score=0, severity="unknown", mitre_mapping=[], engine="rule", evidence_count=1)
    assert reasoning.factors[0].contribution_points == 0
