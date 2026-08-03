from __future__ import annotations

from detection_engineering_platform.custom_parser import parse_custom_rule
from detection_engineering_platform.engine.behavioral import BehavioralExecutor

_RULE_YAML = """
id: BEHAV-001
title: Persistence plus beaconing
type: behavioral
level: critical
group_by: [host]
window_seconds: 900
metrics:
  - name: persistence_writes
    condition: {event_type: file_created, description|contains: LaunchAgents}
  - name: network_connections
    condition: {event_type: connection_open}
rule: 'persistence_writes >= 1 and network_connections >= 5'
"""


def _executor():
    return BehavioralExecutor(parse_custom_rule(_RULE_YAML))


def test_fires_once_both_metric_thresholds_crossed(make_ev):
    executor = _executor()
    executor.process_event(make_ev(0, event_type="file_created", description="wrote to LaunchAgents"))
    results = [executor.process_event(make_ev(10 + i * 10, event_type="connection_open")) for i in range(5)]
    assert results[:4] == [None, None, None, None]
    assert results[4] is not None
    assert results[4].detail["metrics"] == {"persistence_writes": 1.0, "network_connections": 5.0}


def test_connections_alone_never_fire(make_ev):
    executor = _executor()
    results = [executor.process_event(make_ev(i * 10, event_type="connection_open")) for i in range(10)]
    assert all(r is None for r in results)


def test_persistence_alone_never_fires(make_ev):
    executor = _executor()
    result = executor.process_event(make_ev(0, event_type="file_created", description="wrote to LaunchAgents"))
    assert result is None


def test_unrelated_events_never_contribute(make_ev):
    executor = _executor()
    results = [executor.process_event(make_ev(i * 10, event_type="login_success")) for i in range(10)]
    assert all(r is None for r in results)


def test_metrics_pruned_outside_window(make_ev):
    executor = _executor()
    executor.process_event(make_ev(0, event_type="file_created", description="wrote to LaunchAgents"))
    for i in range(5):
        executor.process_event(make_ev(1000 + i * 10, event_type="connection_open"))  # window=900s, so the persistence write ages out
    assert executor.process_event(make_ev(1050, event_type="connection_open")) is None
