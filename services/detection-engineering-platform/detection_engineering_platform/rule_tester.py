"""Fixture-based rule testing -- the "Rule testing" capability: a rule
engineer writes a small YAML file of sample events and the expected
outcome, colocated with the rule itself, and this module runs them
against the *real* parser/evaluator/executor a production run would use.
The same "prove the rule does what it's supposed to before it's live"
workflow Sigma's own test tooling and Elastic's detection-rules repo both
provide, scoped to this platform's rule taxonomy.

Fixture schema:

    rule_id: SIGMA-001          # optional cross-check against the rule under test
    cases:
      - name: "fires on nc -e"
        events:
          - {event_type: process_start, host: h1, process: {name: nc, cmdline: [nc, -e, /bin/sh]}}
        expect: match            # "match" | "no_match"
      - name: "does not fire on legit nc usage"
        events:
          - {event_type: process_start, host: h1, process: {name: nc, cmdline: [nc, -l, 1234]}}
        expect: no_match

For a stateful rule, one case's `events` are fed through a single fresh
executor instance in chronological order (so state never leaks between
cases) and `expect: match` means at least one event in that case produced
a `Detection` -- not that every event did, since a THRESHOLD/SEQUENCE/
CORRELATION rule is expected to stay quiet on the leading events building
up to the one that actually crosses its condition.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import yaml

from .execution_engine import run_rule_over_events
from .models import Detection, Rule


class FixtureParseError(ValueError):
    pass


@dataclass(frozen=True)
class TestCaseResult:
    name: str
    passed: bool
    expected: str
    actual: str
    detections: tuple[Detection, ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class RuleTestReport:
    rule_id: str
    results: tuple[TestCaseResult, ...]

    @property
    def all_passed(self) -> bool:
        return all(r.passed for r in self.results)

    @property
    def pass_count(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def fail_count(self) -> int:
        return len(self.results) - self.pass_count


def run_rule_tests(rule: Rule, fixture_yaml: str) -> RuleTestReport:
    try:
        raw = yaml.safe_load(fixture_yaml)
    except yaml.YAMLError as exc:
        raise FixtureParseError(f"invalid YAML: {exc}") from exc
    if not isinstance(raw, dict) or "cases" not in raw:
        raise FixtureParseError("test fixture must be a mapping with a `cases:` list")

    fixture_rule_id = raw.get("rule_id")
    if fixture_rule_id is not None and str(fixture_rule_id) != rule.rule_id:
        raise FixtureParseError(f"fixture is for rule {fixture_rule_id!r}, not {rule.rule_id!r}")

    results = [_run_case(rule, case) for case in raw["cases"]]
    return RuleTestReport(rule_id=rule.rule_id, results=tuple(results))


def _run_case(rule: Rule, case: dict[str, Any]) -> TestCaseResult:
    name = str(case.get("name", "<unnamed>"))
    expect = str(case.get("expect", "match"))
    if expect not in {"match", "no_match"}:
        return TestCaseResult(name, False, expect, "error", error=f"`expect` must be 'match' or 'no_match', got {expect!r}")

    events = case.get("events") or []
    if not events:
        return TestCaseResult(name, False, expect, "error", error="case has no `events`")

    try:
        detections = run_rule_over_events(rule, events)
    except Exception as exc:  # a malformed fixture event is a test-authoring bug, not a crash
        return TestCaseResult(name, False, expect, "error", error=str(exc))

    actual = "match" if detections else "no_match"
    return TestCaseResult(name, actual == expect, expect, actual, tuple(detections))
