from __future__ import annotations

import pytest

from detection_engineering_platform.condition_eval import evaluate_condition
from detection_engineering_platform.models import Level, RuleStatus, RuleType
from detection_engineering_platform.sigma_parser import SigmaParseError, parse_sigma_rule

_REVSHELL_YAML = """
title: Reverse shell via netcat
id: REVSHELL-SIGMA-001
status: stable
level: high
description: test
author: test
tags: [attack.execution, attack.t1059.004]
logsource:
  category: process_creation
detection:
  selection:
    process.name: [nc, ncat]
    process.cmdline|contains: '-e'
  filter:
    process.cmdline|contains: 'legit-wrapper'
  condition: selection and not filter
falsepositives:
  - Legitimate netcat usage
"""


def test_parses_basic_fields():
    rule = parse_sigma_rule(_REVSHELL_YAML)
    assert rule.rule_id == "REVSHELL-SIGMA-001"
    assert rule.rule_type == RuleType.SIGMA
    assert rule.level == Level.HIGH
    assert rule.status == RuleStatus.ENABLED
    assert rule.false_positives == ("Legitimate netcat usage",)


def test_mitre_tags_extracted():
    rule = parse_sigma_rule(_REVSHELL_YAML)
    assert len(rule.mitre_mapping) == 1
    assert rule.mitre_mapping[0]["technique_id"] == "T1059.004"
    assert rule.mitre_mapping[0]["tactic"] == "Execution"


def test_condition_and_not_semantics():
    rule = parse_sigma_rule(_REVSHELL_YAML)
    match_event = {"process": {"name": "nc", "cmdline": ["nc", "-e", "/bin/sh"]}}
    filtered_event = {"process": {"name": "nc", "cmdline": ["nc", "-e", "legit-wrapper"]}}
    nomatch_event = {"process": {"name": "bash", "cmdline": ["bash"]}}
    assert evaluate_condition(match_event, rule.condition, rule.selections)
    assert not evaluate_condition(filtered_event, rule.condition, rule.selections)
    assert not evaluate_condition(nomatch_event, rule.condition, rule.selections)


def test_deprecated_status_maps_to_disabled():
    yaml_src = _REVSHELL_YAML.replace("status: stable", "status: deprecated")
    rule = parse_sigma_rule(yaml_src)
    assert rule.status == RuleStatus.DISABLED


def test_missing_id_and_title_raises():
    with pytest.raises(SigmaParseError):
        parse_sigma_rule("detection:\n  selection: {a: 1}\n  condition: selection\n")


def test_missing_detection_block_raises():
    with pytest.raises(SigmaParseError):
        parse_sigma_rule("title: x\nid: X-1\n")


def test_invalid_yaml_raises():
    with pytest.raises(SigmaParseError):
        parse_sigma_rule("{not: valid: yaml: [")


def test_correlation_extension_rejected():
    with pytest.raises(SigmaParseError):
        parse_sigma_rule("title: x\nid: X-1\ncorrelation: {type: event_count}\ndetection: {selection: {a: 1}, condition: selection}\n")


def test_unsupported_modifier_rejected():
    src = "title: x\nid: X-1\ndetection:\n  selection:\n    field|base64: abc\n  condition: selection\n"
    with pytest.raises(SigmaParseError):
        parse_sigma_rule(src)


def test_undefined_selection_reference_rejected():
    src = "title: x\nid: X-1\ndetection:\n  selection: {a: 1}\n  condition: selection and undefined\n"
    with pytest.raises(SigmaParseError):
        parse_sigma_rule(src)


def test_of_pattern_matching_no_selections_rejected():
    src = "title: x\nid: X-1\ndetection:\n  selection: {a: 1}\n  condition: 1 of nomatch_*\n"
    with pytest.raises(SigmaParseError):
        parse_sigma_rule(src)


def test_list_of_maps_selection_compiles_to_or():
    src = """
title: x
id: X-1
detection:
  selection:
    - {a: 1}
    - {b: 2}
  condition: selection
"""
    rule = parse_sigma_rule(src)
    assert evaluate_condition({"a": "1"}, rule.condition, rule.selections)
    assert evaluate_condition({"b": "2"}, rule.condition, rule.selections)
    assert not evaluate_condition({"a": "9", "b": "9"}, rule.condition, rule.selections)


def test_n_of_selection_pattern():
    src = """
title: x
id: X-1
detection:
  sel_a: {a: 1}
  sel_b: {b: 2}
  sel_c: {c: 3}
  condition: 2 of sel_*
"""
    rule = parse_sigma_rule(src)
    assert evaluate_condition({"a": "1", "b": "2"}, rule.condition, rule.selections)
    assert not evaluate_condition({"a": "1"}, rule.condition, rule.selections)


def test_all_of_them():
    src = """
title: x
id: X-1
detection:
  sel_a: {a: 1}
  sel_b: {b: 2}
  condition: all of them
"""
    rule = parse_sigma_rule(src)
    assert evaluate_condition({"a": "1", "b": "2"}, rule.condition, rule.selections)
    assert not evaluate_condition({"a": "1", "b": "9"}, rule.condition, rule.selections)


def test_parenthesized_grouping():
    src = """
title: x
id: X-1
detection:
  sel_a: {a: 1}
  sel_b: {b: 2}
  sel_c: {c: 3}
  condition: sel_a and (sel_b or sel_c)
"""
    rule = parse_sigma_rule(src)
    assert evaluate_condition({"a": "1", "b": "2"}, rule.condition, rule.selections)
    assert evaluate_condition({"a": "1", "c": "3"}, rule.condition, rule.selections)
    assert not evaluate_condition({"a": "1"}, rule.condition, rule.selections)
    assert not evaluate_condition({"b": "2", "c": "3"}, rule.condition, rule.selections)


def test_unknown_level_defaults_to_medium():
    src = "title: x\nid: X-1\nlevel: bogus\ndetection: {selection: {a: 1}, condition: selection}\n"
    rule = parse_sigma_rule(src)
    assert rule.level == Level.MEDIUM
