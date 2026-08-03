import pytest

from soar_engine.conditions import evaluate_condition, evaluate_trigger
from soar_engine.models import TriggerCondition

DETECTION = {
    "category": "reverse_shell", "severity": "critical", "host": "wksta-1", "user": "bob",
    "risk_score": 92, "engine": "behavior", "rule_id": "r1", "title": "t",
    "mitre_mapping": [{"technique_id": "T1059", "technique_name": "Command and Scripting Interpreter", "tactic": "execution", "confidence": "high"}],
}


def test_severity_rank_comparison():
    assert evaluate_condition(DETECTION, TriggerCondition("severity", ">=", "high")) is True
    assert evaluate_condition(DETECTION, TriggerCondition("severity", ">=", "critical")) is True
    assert evaluate_condition(DETECTION, TriggerCondition("severity", "<", "high")) is False


def test_category_equality_and_membership():
    assert evaluate_condition(DETECTION, TriggerCondition("category", "==", "reverse_shell")) is True
    assert evaluate_condition(DETECTION, TriggerCondition("category", "in", ["reverse_shell", "persistence"])) is True


def test_numeric_comparison():
    assert evaluate_condition(DETECTION, TriggerCondition("risk_score", ">=", 80)) is True
    assert evaluate_condition(DETECTION, TriggerCondition("risk_score", "<", 50)) is False


def test_mitre_technique_nested_field():
    assert evaluate_condition(DETECTION, TriggerCondition("mitre_technique", "contains", "T1059")) is True
    assert evaluate_condition(DETECTION, TriggerCondition("mitre_technique", "contains", "T1003")) is False


def test_all_vs_any_combinator():
    conds = (TriggerCondition("severity", ">=", "critical"), TriggerCondition("category", "==", "persistence"))
    assert evaluate_trigger(DETECTION, conds, "all") is False
    assert evaluate_trigger(DETECTION, conds, "any") is True


def test_empty_conditions_never_match():
    assert evaluate_trigger(DETECTION, (), "all") is False


def test_unsupported_operator_raises():
    with pytest.raises(ValueError):
        evaluate_condition(DETECTION, TriggerCondition("severity", "bogus_op", "x"))
