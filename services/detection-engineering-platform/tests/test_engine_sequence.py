from __future__ import annotations

from detection_engineering_platform.custom_parser import parse_custom_rule
from detection_engineering_platform.engine.sequence import SequenceExecutor

_RULE_YAML = """
id: SEQ-001
title: Download then execute then persist
type: sequence
level: critical
group_by: [host]
window_seconds: 600
steps:
  - name: download
    condition: {event_type: file_downloaded}
  - name: execute
    condition: {event_type: process_start}
  - name: persist
    condition: {event_type: file_created, description|contains: LaunchAgents}
"""


def _rule():
    return parse_custom_rule(_RULE_YAML)


def test_correct_order_fires(make_ev):
    executor = _executor()
    r1 = executor.process_event(make_ev(0, event_type="file_downloaded"))
    r2 = executor.process_event(make_ev(10, event_type="process_start"))
    r3 = executor.process_event(make_ev(20, event_type="file_created", description="wrote to LaunchAgents"))
    assert r1 is None and r2 is None
    assert r3 is not None
    assert r3.detail["steps"] == ["download", "execute", "persist"]


def test_wrong_order_never_fires(make_ev):
    executor = _executor()
    results = [
        executor.process_event(make_ev(0, event_type="process_start")),
        executor.process_event(make_ev(10, event_type="file_downloaded")),
        executor.process_event(make_ev(20, event_type="file_created", description="LaunchAgents")),
    ]
    assert all(r is None for r in results)


def test_persist_before_execute_never_fires(make_ev):
    executor = _executor()
    results = [
        executor.process_event(make_ev(0, event_type="file_downloaded")),
        executor.process_event(make_ev(10, event_type="file_created", description="LaunchAgents")),
        executor.process_event(make_ev(20, event_type="process_start")),
    ]
    assert all(r is None for r in results)


def test_incomplete_sequence_never_fires(make_ev):
    executor = _executor()
    results = [
        executor.process_event(make_ev(0, event_type="file_downloaded")),
        executor.process_event(make_ev(10, event_type="process_start")),
    ]
    assert all(r is None for r in results)


def test_outside_window_never_fires(make_ev):
    executor = _executor()
    results = [
        executor.process_event(make_ev(0, event_type="file_downloaded")),
        executor.process_event(make_ev(700, event_type="process_start")),
        executor.process_event(make_ev(710, event_type="file_created", description="LaunchAgents")),
    ]
    assert all(r is None for r in results)


def test_completion_clears_state_for_that_key(make_ev):
    executor = _executor()
    executor.process_event(make_ev(0, event_type="file_downloaded"))
    executor.process_event(make_ev(10, event_type="process_start"))
    executor.process_event(make_ev(20, event_type="file_created", description="LaunchAgents"))
    assert executor._attempts[("h1",)] == []


def _executor():
    return SequenceExecutor(_rule())
