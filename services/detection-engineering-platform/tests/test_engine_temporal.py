from __future__ import annotations

import datetime

from detection_engineering_platform.custom_parser import parse_custom_rule
from detection_engineering_platform.engine.temporal import TemporalExecutor

_TIME_WINDOW_YAML = """
id: TEMP-001
title: Off-hours privileged access
type: temporal
mode: time_window
level: medium
group_by: [host]
condition: {event_type: privilege_escalation}
off_hours: {start_hour: 22, end_hour: 6}
"""

_BASELINE_YAML = """
id: TEMP-002
title: Spike in process executions vs baseline
type: temporal
mode: baseline_deviation
level: high
group_by: [host]
condition: {event_type: process_start}
window_seconds: 60
baseline_window_seconds: 1200
z_score_threshold: 3.0
"""


def _event_at_hour(hour, event_type="privilege_escalation"):
    ts = datetime.datetime(2026, 8, 1, hour, 0, 0).isoformat() + "Z"
    return {"event_id": "e1", "host": "h1", "event_type": event_type, "timestamp": ts}


def test_time_window_fires_in_off_hours_range():
    executor = TemporalExecutor(parse_custom_rule(_TIME_WINDOW_YAML))
    assert executor.process_event(_event_at_hour(23)) is not None


def test_time_window_wraps_past_midnight():
    executor = TemporalExecutor(parse_custom_rule(_TIME_WINDOW_YAML))
    assert executor.process_event(_event_at_hour(2)) is not None


def test_time_window_business_hours_do_not_fire():
    executor = TemporalExecutor(parse_custom_rule(_TIME_WINDOW_YAML))
    assert executor.process_event(_event_at_hour(14)) is None


def test_time_window_non_matching_condition_never_fires():
    executor = TemporalExecutor(parse_custom_rule(_TIME_WINDOW_YAML))
    assert executor.process_event(_event_at_hour(23, event_type="login")) is None


def _seconds_event(base, seconds_offset, host="h1"):
    return {
        "event_id": f"e{seconds_offset}", "host": host, "event_type": "process_start",
        "timestamp": (base + datetime.timedelta(seconds=seconds_offset)).isoformat() + "Z",
    }


def test_baseline_deviation_steady_traffic_never_fires():
    executor = TemporalExecutor(parse_custom_rule(_BASELINE_YAML))
    base = datetime.datetime(2026, 8, 1, 0, 0, 0)
    fired = [executor.process_event(_seconds_event(base, t)) for t in range(0, 1000, 30)]
    assert all(r is None for r in fired)


def test_baseline_deviation_detects_a_real_spike():
    executor = TemporalExecutor(parse_custom_rule(_BASELINE_YAML))
    base = datetime.datetime(2026, 8, 1, 0, 0, 0)
    for t in range(0, 1000, 30):
        executor.process_event(_seconds_event(base, t))
    spike_results = [executor.process_event(_seconds_event(base, 1000 + j)) for j in range(20)]
    assert any(r is not None for r in spike_results)


def test_baseline_deviation_zero_variance_baseline_still_flags_any_deviation():
    # A perfectly uniform baseline has zero stdev -- dividing by it is
    # undefined, and the fallback must not silently treat that as "no
    # deviation" (see engine/temporal.py's own docstring on why `inf` is
    # used here instead of a naive 0.0 default).
    executor = TemporalExecutor(parse_custom_rule(_BASELINE_YAML))
    base = datetime.datetime(2026, 8, 1, 0, 0, 0)
    for t in range(0, 600, 60):  # exactly 1 event per 60s bucket -- zero variance
        executor.process_event(_seconds_event(base, t))
    spike_results = [executor.process_event(_seconds_event(base, 600 + j)) for j in range(10)]
    assert any(r is not None for r in spike_results)


def test_baseline_deviation_insufficient_history_never_fires():
    executor = TemporalExecutor(parse_custom_rule(_BASELINE_YAML))
    base = datetime.datetime(2026, 8, 1, 0, 0, 0)
    results = [executor.process_event(_seconds_event(base, t)) for t in range(0, 50, 5)]
    assert all(r is None for r in results)


def test_baseline_deviation_cooldown_suppresses_repeat_fires():
    executor = TemporalExecutor(parse_custom_rule(_BASELINE_YAML))
    base = datetime.datetime(2026, 8, 1, 0, 0, 0)
    for t in range(0, 1000, 30):
        executor.process_event(_seconds_event(base, t))
    fires = [executor.process_event(_seconds_event(base, 1000 + j)) for j in range(20)]
    fire_count = sum(1 for r in fires if r is not None)
    assert fire_count == 1
