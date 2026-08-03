from __future__ import annotations

from detection_engineering_platform.custom_parser import parse_custom_rule
from detection_engineering_platform.engine.threshold import ThresholdExecutor

_RULE_YAML = """
id: THRESH-001
title: Repeated failed logins
type: threshold
level: high
group_by: [host, user]
window_seconds: 90
count: 5
condition:
  event_type: login_failed
"""


def _rule():
    return parse_custom_rule(_RULE_YAML)


def test_fires_exactly_on_the_nth_event(make_ev):
    executor = ThresholdExecutor(_rule())
    results = [executor.process_event(make_ev(i * 10, event_type="login_failed", user="bob")) for i in range(6)]
    assert results[:4] == [None, None, None, None]
    assert results[4] is not None
    assert "threshold 5" in results[4].evidence_summary


def test_cooldown_suppresses_immediate_refire(make_ev):
    executor = ThresholdExecutor(_rule())
    for i in range(5):
        executor.process_event(make_ev(i * 10, event_type="login_failed", user="bob"))
    result = executor.process_event(make_ev(60, event_type="login_failed", user="bob"))
    assert result is None


def test_distinct_group_keys_tracked_independently(make_ev):
    executor = ThresholdExecutor(_rule())
    for i in range(4):
        executor.process_event(make_ev(i * 10, event_type="login_failed", user="bob"))
    result = executor.process_event(make_ev(40, event_type="login_failed", user="alice"))
    assert result is None


def test_non_matching_event_type_never_counts(make_ev):
    executor = ThresholdExecutor(_rule())
    results = [executor.process_event(make_ev(i * 10, event_type="login_success", user="bob")) for i in range(10)]
    assert all(r is None for r in results)


def test_events_outside_window_are_pruned(make_ev):
    executor = ThresholdExecutor(_rule())
    for i in range(4):
        executor.process_event(make_ev(i * 200, event_type="login_failed", user="bob"))  # 200s apart, window=90s
    result = executor.process_event(make_ev(800, event_type="login_failed", user="bob"))
    assert result is None
