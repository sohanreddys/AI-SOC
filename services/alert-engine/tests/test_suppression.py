from __future__ import annotations

import asyncio

import pytest

from alert_engine.suppression import MAX_SUPPRESSION_SECONDS, SuppressionEngine

from .conftest import make_alert


def test_host_rule_suppresses_matching_host_only():
    engine = SuppressionEngine()
    engine.suppress(host="h1", duration_seconds=60, reason="maintenance")
    assert engine.is_suppressed(make_alert(1, host="h1")) is not None
    assert engine.is_suppressed(make_alert(2, host="h2")) is None


def test_category_rule_suppresses_matching_category_only():
    engine = SuppressionEngine()
    engine.suppress(category="port_scanning", duration_seconds=60, reason="known scanner")
    assert engine.is_suppressed(make_alert(1, category="port_scanning")) is not None
    assert engine.is_suppressed(make_alert(2, category="persistence")) is None


def test_combined_host_and_category_rule_requires_both_to_match():
    engine = SuppressionEngine()
    engine.suppress(host="h1", category="port_scanning", duration_seconds=60, reason="specific")
    assert engine.is_suppressed(make_alert(1, host="h1", category="port_scanning")) is not None
    assert engine.is_suppressed(make_alert(2, host="h1", category="persistence")) is None
    assert engine.is_suppressed(make_alert(3, host="h2", category="port_scanning")) is None


async def test_rule_expires_after_duration():
    engine = SuppressionEngine()
    engine.suppress(host="h1", duration_seconds=0.1, reason="brief")
    assert engine.is_suppressed(make_alert(1, host="h1")) is not None
    await asyncio.sleep(0.2)
    assert engine.is_suppressed(make_alert(2, host="h1")) is None
    assert engine.active_rules == ()


def test_unsuppress_removes_rule_immediately():
    engine = SuppressionEngine()
    rule = engine.suppress(host="h1", duration_seconds=60, reason="temp")
    assert engine.unsuppress(rule.rule_id) is True
    assert engine.is_suppressed(make_alert(1, host="h1")) is None


def test_unsuppress_unknown_rule_returns_false():
    engine = SuppressionEngine()
    assert engine.unsuppress("does-not-exist") is False


# --- policy enforcement added alongside docs/ENTERPRISE_SECURITY_REVIEW.md §2.1:
# a suppress command with no host/category and no duration would blind the
# entire SOC forever with no authentication on the command channel that
# feeds this. See suppression.py's module docstring for the full reasoning.


def test_unscoped_suppression_is_rejected():
    engine = SuppressionEngine()
    with pytest.raises(ValueError, match="host or a category"):
        engine.suppress(duration_seconds=60, reason="oops")


def test_indefinite_suppression_is_rejected():
    engine = SuppressionEngine()
    with pytest.raises(ValueError, match="duration_seconds"):
        engine.suppress(host="h1", reason="forever")


def test_zero_or_negative_duration_is_rejected():
    engine = SuppressionEngine()
    with pytest.raises(ValueError, match="positive"):
        engine.suppress(host="h1", duration_seconds=0, reason="instant")
    with pytest.raises(ValueError, match="positive"):
        engine.suppress(host="h1", duration_seconds=-5, reason="negative")


def test_duration_over_the_maximum_is_rejected():
    engine = SuppressionEngine()
    with pytest.raises(ValueError, match="exceeds"):
        engine.suppress(host="h1", duration_seconds=MAX_SUPPRESSION_SECONDS + 1, reason="too long")


def test_duration_at_exactly_the_maximum_is_allowed():
    engine = SuppressionEngine()
    rule = engine.suppress(host="h1", duration_seconds=MAX_SUPPRESSION_SECONDS, reason="full day")
    assert rule.host == "h1"


def test_category_only_with_no_host_is_allowed_when_scoped_and_bounded():
    engine = SuppressionEngine()
    rule = engine.suppress(category="port_scanning", duration_seconds=3600, reason="noisy scanner category")
    assert rule.category == "port_scanning"
