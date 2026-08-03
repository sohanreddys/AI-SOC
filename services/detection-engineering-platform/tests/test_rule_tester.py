from __future__ import annotations

import pytest

from detection_engineering_platform.rule_tester import FixtureParseError, run_rule_tests
from detection_engineering_platform.sigma_parser import parse_sigma_rule


def _rule():
    return parse_sigma_rule(
        "title: nc reverse shell\nid: SIGMA-001\nlevel: high\n"
        "detection: {selection: {process.name: nc, process.cmdline|contains: '-e'}, condition: selection}\n"
    )


def test_passing_and_failing_cases_are_both_detected():
    fixture = """
rule_id: SIGMA-001
cases:
  - name: fires on nc -e
    events:
      - {event_type: process_start, host: h1, process: {name: nc, cmdline: [nc, -e, /bin/sh]}}
    expect: match
  - name: deliberately wrong expectation
    events:
      - {event_type: process_start, host: h1, process: {name: nc, cmdline: [nc, -e, /bin/sh]}}
    expect: no_match
"""
    report = run_rule_tests(_rule(), fixture)
    assert report.pass_count == 1
    assert report.fail_count == 1
    assert not report.all_passed


def test_fixture_rule_id_mismatch_raises():
    fixture = "rule_id: SOME-OTHER-RULE\ncases: []\n"
    with pytest.raises(FixtureParseError):
        run_rule_tests(_rule(), fixture)


def test_missing_cases_key_raises():
    with pytest.raises(FixtureParseError):
        run_rule_tests(_rule(), "rule_id: SIGMA-001\n")


def test_invalid_expect_value_is_reported_as_failure_not_crash():
    fixture = """
cases:
  - name: bad expect
    events:
      - {event_type: process_start, host: h1, process: {name: nc, cmdline: [nc, -e, x]}}
    expect: bogus
"""
    report = run_rule_tests(_rule(), fixture)
    assert not report.results[0].passed
    assert report.results[0].error is not None


def test_case_with_no_events_is_reported_as_failure():
    fixture = "cases:\n  - name: empty\n    events: []\n    expect: match\n"
    report = run_rule_tests(_rule(), fixture)
    assert not report.results[0].passed


def test_stateful_rule_fixture_runs_through_a_fresh_executor_per_case():
    from detection_engineering_platform.custom_parser import parse_custom_rule

    rule = parse_custom_rule(
        "id: THRESH-001\ntitle: x\ntype: threshold\nlevel: high\n"
        "group_by: [host]\nwindow_seconds: 60\ncount: 3\ncondition: {event_type: login_failed}\n"
    )
    fixture = """
rule_id: THRESH-001
cases:
  - name: three failures fires
    events:
      - {event_type: login_failed, host: h1, timestamp: "2026-08-01T03:00:00Z"}
      - {event_type: login_failed, host: h1, timestamp: "2026-08-01T03:00:10Z"}
      - {event_type: login_failed, host: h1, timestamp: "2026-08-01T03:00:20Z"}
    expect: match
  - name: two failures does not fire
    events:
      - {event_type: login_failed, host: h1, timestamp: "2026-08-01T03:00:00Z"}
      - {event_type: login_failed, host: h1, timestamp: "2026-08-01T03:00:10Z"}
    expect: no_match
"""
    report = run_rule_tests(rule, fixture)
    assert report.all_passed
