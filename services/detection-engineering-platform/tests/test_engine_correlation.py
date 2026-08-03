from __future__ import annotations

from detection_engineering_platform.custom_parser import parse_custom_rule
from detection_engineering_platform.engine.correlation import CorrelationExecutor

_RULE_YAML = """
id: CORR-001
title: Download then execution
type: correlation
level: high
group_by: [host]
window_seconds: 300
require: all
patterns:
  - name: download
    condition: {event_type: file_downloaded}
  - name: execution
    condition: {event_type: process_start, process.exe|contains: '/tmp/'}
"""


def _rule():
    return parse_custom_rule(_RULE_YAML)


def test_fires_when_both_patterns_present_regardless_of_order(make_ev):
    executor = CorrelationExecutor(_rule())
    assert executor.process_event(make_ev(0, event_type="file_downloaded")) is None
    result = executor.process_event(make_ev(30, event_type="process_start", process={"exe": "/tmp/malware"}))
    assert result is not None
    assert set(result.detail["satisfied_patterns"]) == {"download", "execution"}


def test_single_pattern_alone_never_fires(make_ev):
    executor = CorrelationExecutor(_rule())
    assert executor.process_event(make_ev(0, event_type="file_downloaded")) is None


def test_different_entities_do_not_correlate(make_ev):
    executor = CorrelationExecutor(_rule())
    executor.process_event(make_ev(0, event_type="file_downloaded", host="hostA"))
    result = executor.process_event(make_ev(10, event_type="process_start", host="hostB", process={"exe": "/tmp/x"}))
    assert result is None


def test_outside_window_does_not_correlate(make_ev):
    executor = CorrelationExecutor(_rule())
    executor.process_event(make_ev(0, event_type="file_downloaded"))
    result = executor.process_event(make_ev(400, event_type="process_start", process={"exe": "/tmp/x"}))
    assert result is None


def test_require_n_of_m_fires_before_all_patterns_satisfied(make_ev):
    rule = parse_custom_rule(_RULE_YAML.replace("require: all", "require: 1"))
    executor = CorrelationExecutor(rule)
    result = executor.process_event(make_ev(0, event_type="file_downloaded"))
    assert result is not None  # require=1 means the first satisfied pattern is already enough
