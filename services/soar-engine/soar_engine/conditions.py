"""Matches a playbook's trigger conditions against a real `Detection`
record -- the same JSON shape `threat-detection-engine/detection/
models.py`'s `Detection.to_json()` actually writes to
`logs/detections/detections.jsonl` (confirmed by reading that module
directly, not invented): `category`, `severity`, `host`, `user`,
`risk_score`, `engine`, `rule_id`, `mitre_mapping` (a list of
`{technique_id, technique_name, tactic, confidence}`).

Design decision — severity comparisons use a locally-defined rank
table, not an import of `threat-detection-engine`'s `Severity` enum:
this project's per-service isolation convention (confirmed across
every prior phase) is that each service reimplements the small piece
of a sibling's schema it depends on rather than importing across
service boundaries. The rank order (`info < low < medium < high <
critical`) is copied verbatim from the original.

Design decision — one non-obvious field name, `mitre_technique`, isn't
a literal `Detection` attribute: it means "does any entry in
`mitre_mapping` have this `technique_id`" -- the field a playbook
author actually wants to condition on (e.g. "trigger on T1059") is one
level deeper than the list itself, so the evaluator special-cases this
one field rather than requiring a full dotted-path/JMESPath-style query
language for what is, in practice, the only nested lookup any playbook
needs.
"""

from __future__ import annotations

from typing import Any

from .models import TriggerCondition

SEVERITY_RANK: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_DIRECT_FIELDS = {"category", "severity", "host", "user", "risk_score", "engine", "rule_id", "title"}

_OPERATORS = {"==", "!=", ">", ">=", "<", "<=", "in", "not_in", "contains"}


def _resolve(detection: dict[str, Any], field_name: str) -> Any:
    if field_name == "mitre_technique":
        return [m.get("technique_id") for m in (detection.get("mitre_mapping") or [])]
    if field_name in _DIRECT_FIELDS:
        return detection.get(field_name)
    return detection.get(field_name)


def _compare(actual: Any, operator: str, expected: Any) -> bool:
    if operator not in _OPERATORS:
        raise ValueError(f"unsupported trigger operator: {operator!r}")

    if operator in (">", ">=", "<", "<=") and isinstance(actual, str) and actual in SEVERITY_RANK:
        actual_rank = SEVERITY_RANK.get(actual)
        expected_rank = SEVERITY_RANK.get(expected, expected)
        if actual_rank is None:
            return False
        if operator == ">":
            return actual_rank > expected_rank
        if operator == ">=":
            return actual_rank >= expected_rank
        if operator == "<":
            return actual_rank < expected_rank
        return actual_rank <= expected_rank

    if operator == "==":
        return actual == expected
    if operator == "!=":
        return actual != expected
    if operator == "in":
        return actual in expected
    if operator == "not_in":
        return actual not in expected
    if operator == "contains":
        return isinstance(actual, (list, tuple, set)) and expected in actual
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        if operator == ">":
            return actual > expected
        if operator == ">=":
            return actual >= expected
        if operator == "<":
            return actual < expected
        if operator == "<=":
            return actual <= expected
    raise ValueError(f"operator {operator!r} not applicable to value {actual!r}")


def evaluate_condition(detection: dict[str, Any], condition: TriggerCondition) -> bool:
    actual = _resolve(detection, condition.field)
    return _compare(actual, condition.operator, condition.value)


def evaluate_trigger(detection: dict[str, Any], conditions: tuple[TriggerCondition, ...], trigger_match: str) -> bool:
    """`trigger_match` is `"all"` (every condition must match) or
    `"any"` (at least one). An empty condition tuple never matches --
    a playbook with no real trigger should not fire on every
    detection by accident."""
    if not conditions:
        return False
    results = [evaluate_condition(detection, c) for c in conditions]
    return all(results) if trigger_match == "all" else any(results)
