from __future__ import annotations

from detection_engineering_platform.validator import detect_format, validate_rule_source


def test_detect_format_sigma():
    assert detect_format("detection: {selection: {a: 1}, condition: selection}\n") == "sigma"


def test_detect_format_custom():
    assert detect_format("type: custom\ncondition: {a: 1}\n") == "custom"


def test_detect_format_unknown():
    assert detect_format("foo: bar\n") == "unknown"
    assert detect_format("not: [valid: yaml:") == "unknown"


def test_valid_sigma_rule_has_no_errors():
    src = """
title: x
id: X-1
level: high
tags: [attack.execution, attack.t1059.004]
detection:
  selection: {a: 1}
  condition: selection
"""
    result = validate_rule_source(src)
    assert result.is_valid
    assert result.errors == ()


def test_unused_selection_warns():
    src = """
title: x
id: X-1
level: high
detection:
  selection: {a: 1}
  unused: {b: 2}
  condition: selection
"""
    result = validate_rule_source(src)
    assert result.is_valid
    assert any("unused" in w.message for w in result.warnings)


def test_no_mitre_mapping_warns():
    src = "title: x\nid: X-1\nlevel: high\ndetection: {selection: {a: 1}, condition: selection}\n"
    result = validate_rule_source(src)
    assert any("MITRE" in w.message for w in result.warnings)


def test_bad_technique_id_warns():
    src = """
id: X-1
title: x
type: custom
level: high
condition: {event_type: x}
mitre:
  - {technique_id: NOT-A-TECHNIQUE, technique_name: bogus, tactic: x, confidence: high}
"""
    result = validate_rule_source(src)
    assert any("doesn't look like a valid ATT&CK id" in w.message for w in result.warnings)


def test_unrecognized_level_warns():
    src = "title: x\nid: X-1\nlevel: super-duper-high\ndetection: {selection: {a: 1}, condition: selection}\n"
    result = validate_rule_source(src)
    assert any("level" in w.message for w in result.warnings)


def test_behavioral_undefined_metric_reference_is_error():
    src = """
id: X
title: x
type: behavioral
level: high
group_by: [host]
window_seconds: 60
metrics:
  - name: a
    condition: {event_type: x}
rule: 'a >= 1 and b >= 2'
"""
    result = validate_rule_source(src)
    assert not result.is_valid
    assert any("undefined metric" in e.message for e in result.errors)


def test_behavioral_unused_metric_warns():
    src = """
id: X
title: x
type: behavioral
level: high
group_by: [host]
window_seconds: 60
metrics:
  - name: a
    condition: {event_type: x}
  - name: b
    condition: {event_type: y}
rule: 'a >= 1'
"""
    result = validate_rule_source(src)
    assert result.is_valid
    assert any("'b'" in w.message for w in result.warnings)


def test_temporal_time_window_bad_hours_is_error():
    src = """
id: X
title: x
type: temporal
mode: time_window
level: high
group_by: [host]
condition: {event_type: x}
off_hours: {start_hour: 25, end_hour: 6}
"""
    result = validate_rule_source(src)
    assert not result.is_valid


def test_sequence_duplicate_step_names_warns():
    src = """
id: X
title: x
type: sequence
level: high
group_by: [host]
window_seconds: 60
steps:
  - name: dup
    condition: {event_type: x}
  - name: dup
    condition: {event_type: y}
"""
    result = validate_rule_source(src)
    assert any("not unique" in w.message for w in result.warnings)


def test_correlation_require_exceeding_pattern_count_is_error():
    src = """
id: X
title: x
type: correlation
level: high
group_by: [host]
window_seconds: 60
require: 5
patterns:
  - name: a
    condition: {event_type: x}
  - name: b
    condition: {event_type: y}
"""
    result = validate_rule_source(src)
    assert not result.is_valid


def test_malformed_source_is_a_single_error_not_a_crash():
    result = validate_rule_source("not: [valid: yaml:")
    assert not result.is_valid
    assert result.rule is None
    assert len(result.errors) == 1
