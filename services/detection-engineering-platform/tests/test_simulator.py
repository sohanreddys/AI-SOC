from __future__ import annotations

import json

import pytest

from detection_engineering_platform.custom_parser import parse_custom_rule
from detection_engineering_platform.models import RuleStatus
from detection_engineering_platform.simulator import (
    SimulationError,
    load_events_jsonl,
    simulate_rule,
    simulate_rule_against_file,
)


def _threshold_rule():
    rule = parse_custom_rule(
        "id: THRESH-001\ntitle: failed logins\ntype: threshold\nlevel: high\n"
        "group_by: [host]\nwindow_seconds: 60\ncount: 3\ncondition: {event_type: login_failed}\n"
    )
    rule.status = RuleStatus.DISABLED  # simulation must still run it
    return rule


def _write_jsonl(path, records):
    with open(path, "w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")


def test_simulate_rule_reports_detections_and_entities(make_ev):
    rule = _threshold_rule()
    events = [make_ev(i * 10, event_type="login_failed", host="h1") for i in range(5)]
    events += [make_ev(i * 10, event_type="login_failed", host="h2") for i in range(3)]
    report = simulate_rule(rule, events)
    assert report.detection_count == 2
    assert {e["host"] for e in report.distinct_entities} == {"h1", "h2"}


def test_simulate_disabled_rule_still_runs(make_ev):
    rule = _threshold_rule()
    assert rule.status == RuleStatus.DISABLED
    events = [make_ev(i * 10, event_type="login_failed") for i in range(3)]
    report = simulate_rule(rule, events)
    assert report.detection_count == 1


def test_load_events_jsonl_skips_malformed_lines(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text('not json\n{"a": 1}\n[]\n{"b": 2}\n')
    events, malformed = load_events_jsonl(path)
    assert len(events) == 2
    assert malformed == 2  # "not json" fails to parse, "[]" parses but isn't a dict


def test_load_events_jsonl_missing_file_raises(tmp_path):
    with pytest.raises(SimulationError):
        load_events_jsonl(tmp_path / "does-not-exist.jsonl")


def test_simulate_rule_against_file_end_to_end(tmp_path, make_ev):
    path = tmp_path / "events.jsonl"
    events = [make_ev(i * 10, event_type="login_failed") for i in range(3)]
    _write_jsonl(path, events)
    report = simulate_rule_against_file(_threshold_rule(), path)
    assert report.detection_count == 1
    assert report.malformed_lines_skipped == 0


def test_estimated_rate_is_none_for_single_instant_events(make_ev):
    rule = _threshold_rule()
    report = simulate_rule(rule, [make_ev(0, event_type="login_failed")])
    assert report.estimated_detections_per_day is None


def test_sample_detections_are_capped(make_ev):
    rule = _threshold_rule()
    events = []
    for host_i in range(20):
        events += [make_ev(t * 10, event_type="login_failed", host=f"h{host_i}") for t in range(3)]
    report = simulate_rule(rule, events, sample_size=5)
    assert report.detection_count == 20
    assert len(report.sample_detections) == 5
