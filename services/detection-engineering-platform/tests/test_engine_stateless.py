from __future__ import annotations

from detection_engineering_platform.engine.stateless import evaluate_stateless_rule
from detection_engineering_platform.sigma_parser import parse_sigma_rule


def test_stateless_match_produces_detection(make_ev):
    rule = parse_sigma_rule(
        "title: x\nid: X-1\nlevel: high\ntags: [attack.t1059.004]\n"
        "detection: {selection: {process.name: nc}, condition: selection}\n"
    )
    event = make_ev(0, event_type="process_start", process={"name": "nc"})
    detection = evaluate_stateless_rule(rule, event)
    assert detection is not None
    assert detection.rule_id == "X-1"
    assert detection.entity == {"host": "h1"}
    assert detection.matched_event_ids == (event["event_id"],)
    assert detection.mitre_mapping[0]["technique_id"] == "T1059.004"


def test_stateless_no_match_returns_none(make_ev):
    rule = parse_sigma_rule(
        "title: x\nid: X-1\nlevel: high\ndetection: {selection: {process.name: nc}, condition: selection}\n"
    )
    event = make_ev(0, event_type="process_start", process={"name": "bash"})
    assert evaluate_stateless_rule(rule, event) is None


def test_stateless_no_host_gives_empty_entity(make_ev):
    rule = parse_sigma_rule(
        "title: x\nid: X-1\nlevel: high\ndetection: {selection: {process.name: nc}, condition: selection}\n"
    )
    event = {"event_type": "process_start", "process": {"name": "nc"}}
    detection = evaluate_stateless_rule(rule, event)
    assert detection.entity == {}
