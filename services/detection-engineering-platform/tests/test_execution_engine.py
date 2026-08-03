from __future__ import annotations

from detection_engineering_platform.custom_parser import parse_custom_rule
from detection_engineering_platform.execution_engine import ExecutionEngine, run_rule_over_events
from detection_engineering_platform.sigma_parser import parse_sigma_rule
from detection_engineering_platform.store import RuleStore


def _sigma_rule():
    return parse_sigma_rule(
        "title: nc reverse shell\nid: SIGMA-001\nlevel: high\n"
        "detection: {selection: {process.name: nc, process.cmdline|contains: '-e'}, condition: selection}\n"
    )


def _custom_rule():
    return parse_custom_rule(
        "id: CUSTOM-001\ntitle: download\ntype: custom\nlevel: medium\n"
        "condition: {event_type: file_downloaded, description|contains: '.sh'}\n"
    )


def _threshold_rule():
    return parse_custom_rule(
        "id: THRESH-001\ntitle: failed logins\ntype: threshold\nlevel: high\n"
        "group_by: [host]\nwindow_seconds: 60\ncount: 3\ncondition: {event_type: login_failed}\n"
    )


def test_dispatches_across_all_rule_types(make_ev):
    engine = ExecutionEngine([_sigma_rule(), _custom_rule(), _threshold_rule()])
    assert engine.rule_count == 3

    events = [
        make_ev(0, event_type="process_start", process={"name": "nc", "cmdline": ["nc", "-e", "/bin/sh"]}),
        make_ev(1, event_type="file_downloaded", description="payload.sh"),
        make_ev(2, event_type="login_failed"),
        make_ev(3, event_type="login_failed"),
        make_ev(4, event_type="login_failed"),
    ]
    detections = engine.process_events(events)
    rule_ids = {d.rule_id for d in detections}
    assert rule_ids == {"SIGMA-001", "CUSTOM-001", "THRESH-001"}


def test_disabled_rules_are_excluded():
    rule = _sigma_rule()
    rule.status = rule.status.__class__.DISABLED
    engine = ExecutionEngine([rule])
    assert engine.rule_count == 0


def test_process_events_sorts_out_of_order_input(make_ev):
    rule = _threshold_rule()
    engine = ExecutionEngine([rule])
    # deliberately out of chronological order
    events = [make_ev(t, event_type="login_failed") for t in [20, 0, 10]]
    detections = engine.process_events(events)
    assert len(detections) == 1


def test_from_store_only_loads_enabled_rules(tmp_path):
    store = RuleStore(tmp_path / "rules.db")
    store.create_rule(
        "title: a\nid: A-1\nlevel: high\ndetection: {selection: {x: 1}, condition: selection}\n"
    )
    store.create_rule(
        "title: b\nid: B-1\nlevel: high\ndetection: {selection: {x: 1}, condition: selection}\n"
    )
    store.disable("B-1")
    engine = ExecutionEngine.from_store(store)
    store.close()
    assert engine.rule_count == 1
    assert engine.stateless_rules[0].rule_id == "A-1"


def test_run_rule_over_events_ignores_stored_status(make_ev):
    rule = _sigma_rule()
    rule.status = rule.status.__class__.DISABLED  # simulate a disabled/candidate rule
    events = [make_ev(0, event_type="process_start", process={"name": "nc", "cmdline": ["nc", "-e", "/bin/sh"]})]
    detections = run_rule_over_events(rule, events)
    assert len(detections) == 1
