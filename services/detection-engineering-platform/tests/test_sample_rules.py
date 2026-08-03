"""Every rule in sample_rules/ is real documentation *and* a permanent
regression test: this module runs each one against its colocated fixture
in sample_rules/tests/ through the platform's own validator + rule_tester,
the same path a real user's `main.py validate`/`main.py test` invocation
takes. If a future change to any parser/executor/evaluator breaks one of
these curated, realistic rules, this is what catches it."""

from __future__ import annotations

from pathlib import Path

import pytest

from detection_engineering_platform.rule_tester import run_rule_tests
from detection_engineering_platform.validator import validate_rule_source

_ROOT = Path(__file__).resolve().parents[1] / "sample_rules"

_RULE_FILES = sorted(_ROOT.glob("*.yml"))


@pytest.mark.parametrize("rule_path", _RULE_FILES, ids=lambda p: p.stem)
def test_sample_rule_is_valid(rule_path):
    result = validate_rule_source(rule_path.read_text())
    assert result.is_valid, [(i.severity, i.message) for i in result.issues]


@pytest.mark.parametrize("rule_path", _RULE_FILES, ids=lambda p: p.stem)
def test_sample_rule_passes_its_fixture(rule_path):
    fixture_path = _ROOT / "tests" / f"{rule_path.stem}.test.yml"
    assert fixture_path.exists(), f"missing fixture for {rule_path.name}"

    result = validate_rule_source(rule_path.read_text())
    assert result.rule is not None

    report = run_rule_tests(result.rule, fixture_path.read_text())
    failures = [(r.name, r.expected, r.actual, r.error) for r in report.results if not r.passed]
    assert report.all_passed, failures


def test_every_rule_type_is_covered_by_at_least_one_sample():
    from detection_engineering_platform.models import RuleType

    covered = set()
    for rule_path in _RULE_FILES:
        result = validate_rule_source(rule_path.read_text())
        assert result.rule is not None
        covered.add(result.rule.rule_type)
    assert covered == set(RuleType)
