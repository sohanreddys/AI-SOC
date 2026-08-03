from __future__ import annotations

import pytest

from detection_engineering_platform.custom_parser import CustomParseError, parse_custom_rule
from detection_engineering_platform.models import RuleStatus, RuleType


def test_custom_stateless_rule():
    rule = parse_custom_rule(
        """
id: CUSTOM-1
title: x
type: custom
level: high
condition:
  event_type: process_start
  process.name: [nc, ncat]
"""
    )
    assert rule.rule_type == RuleType.CUSTOM
    assert rule.is_stateless()
    assert "condition" in rule.selections


def test_custom_requires_non_empty_condition():
    with pytest.raises(CustomParseError):
        parse_custom_rule("id: X\ntitle: x\ntype: custom\ncondition: {}\n")


def test_threshold_schema():
    rule = parse_custom_rule(
        """
id: THRESH-1
title: x
type: threshold
level: high
group_by: [host, user]
window_seconds: 90
count: 5
condition: {event_type: login_failed}
"""
    )
    assert rule.rule_type == RuleType.THRESHOLD
    assert rule.spec["group_by"] == ("host", "user")
    assert rule.spec["window_seconds"] == 90.0
    assert rule.spec["count"] == 5


def test_threshold_requires_positive_window_and_count():
    base = "id: X\ntitle: x\ntype: threshold\ngroup_by: [host]\ncondition: {event_type: x}\n"
    with pytest.raises(CustomParseError):
        parse_custom_rule(base + "window_seconds: -1\ncount: 5\n")
    with pytest.raises(CustomParseError):
        parse_custom_rule(base + "window_seconds: 60\ncount: 0\n")


def test_threshold_requires_group_by():
    with pytest.raises(CustomParseError):
        parse_custom_rule("id: X\ntitle: x\ntype: threshold\nwindow_seconds: 60\ncount: 5\ncondition: {event_type: x}\n")


def test_correlation_schema():
    rule = parse_custom_rule(
        """
id: CORR-1
title: x
type: correlation
level: high
group_by: [host]
window_seconds: 300
require: all
patterns:
  - name: a
    condition: {event_type: x}
  - name: b
    condition: {event_type: y}
"""
    )
    assert rule.rule_type == RuleType.CORRELATION
    assert [n for n, _ in rule.spec["patterns"]] == ["a", "b"]
    assert rule.spec["require"] == "all"


def test_correlation_requires_at_least_two_patterns():
    with pytest.raises(CustomParseError):
        parse_custom_rule(
            "id: X\ntitle: x\ntype: correlation\ngroup_by: [host]\nwindow_seconds: 60\n"
            "patterns:\n  - name: a\n    condition: {event_type: x}\n"
        )


def test_sequence_schema():
    rule = parse_custom_rule(
        """
id: SEQ-1
title: x
type: sequence
level: critical
group_by: [host]
window_seconds: 600
steps:
  - name: a
    condition: {event_type: x}
  - name: b
    condition: {event_type: y}
"""
    )
    assert rule.rule_type == RuleType.SEQUENCE
    assert [n for n, _ in rule.spec["steps"]] == ["a", "b"]


def test_sequence_requires_at_least_two_steps():
    with pytest.raises(CustomParseError):
        parse_custom_rule(
            "id: X\ntitle: x\ntype: sequence\ngroup_by: [host]\nwindow_seconds: 60\n"
            "steps:\n  - name: a\n    condition: {event_type: x}\n"
        )


def test_temporal_time_window_schema():
    rule = parse_custom_rule(
        """
id: TEMP-1
title: x
type: temporal
mode: time_window
level: medium
group_by: [host]
condition: {event_type: privilege_escalation}
off_hours: {start_hour: 22, end_hour: 6}
"""
    )
    assert rule.spec["mode"] == "time_window"
    assert rule.spec["start_hour"] == 22
    assert rule.spec["end_hour"] == 6


def test_temporal_baseline_deviation_schema():
    rule = parse_custom_rule(
        """
id: TEMP-2
title: x
type: temporal
mode: baseline_deviation
level: medium
group_by: [host]
condition: {event_type: process_start}
window_seconds: 60
baseline_window_seconds: 1200
z_score_threshold: 3.0
"""
    )
    assert rule.spec["mode"] == "baseline_deviation"
    assert rule.spec["z_score_threshold"] == 3.0


def test_temporal_requires_valid_mode():
    with pytest.raises(CustomParseError):
        parse_custom_rule(
            "id: X\ntitle: x\ntype: temporal\nmode: bogus\ngroup_by: [host]\ncondition: {event_type: x}\n"
        )


def test_temporal_time_window_requires_off_hours():
    with pytest.raises(CustomParseError):
        parse_custom_rule(
            "id: X\ntitle: x\ntype: temporal\nmode: time_window\ngroup_by: [host]\ncondition: {event_type: x}\n"
        )


def test_behavioral_schema():
    rule = parse_custom_rule(
        """
id: BEHAV-1
title: x
type: behavioral
level: critical
group_by: [host]
window_seconds: 900
metrics:
  - name: a
    condition: {event_type: x}
  - name: b
    condition: {event_type: y}
rule: 'a >= 1 and b >= 5'
"""
    )
    assert rule.rule_type == RuleType.BEHAVIORAL
    assert rule.spec["expression"] == "a >= 1 and b >= 5"
    assert [n for n, _ in rule.spec["metrics"]] == ["a", "b"]


def test_behavioral_requires_valid_metric_names():
    with pytest.raises(CustomParseError):
        parse_custom_rule(
            "id: X\ntitle: x\ntype: behavioral\ngroup_by: [host]\nwindow_seconds: 60\n"
            "metrics:\n  - name: '1bad'\n    condition: {event_type: x}\nrule: '1bad >= 1'\n"
        )


def test_behavioral_requires_non_empty_expression():
    with pytest.raises(CustomParseError):
        parse_custom_rule(
            "id: X\ntitle: x\ntype: behavioral\ngroup_by: [host]\nwindow_seconds: 60\n"
            "metrics:\n  - name: a\n    condition: {event_type: x}\nrule: ''\n"
        )


def test_disabled_status_parsed():
    rule = parse_custom_rule(
        "id: X\ntitle: x\ntype: custom\nstatus: disabled\ncondition: {event_type: x}\n"
    )
    assert rule.status == RuleStatus.DISABLED


def test_missing_id_raises():
    with pytest.raises(CustomParseError):
        parse_custom_rule("title: x\ntype: custom\ncondition: {event_type: x}\n")


def test_unknown_type_raises():
    with pytest.raises(CustomParseError):
        parse_custom_rule("id: X\ntitle: x\ntype: bogus\ncondition: {event_type: x}\n")


def test_mitre_mapping_parsed():
    rule = parse_custom_rule(
        "id: X\ntitle: x\ntype: custom\ncondition: {event_type: x}\n"
        "mitre:\n  - {technique_id: T1110, technique_name: Brute Force, tactic: Credential Access, confidence: high}\n"
    )
    assert rule.mitre_mapping[0]["technique_id"] == "T1110"
