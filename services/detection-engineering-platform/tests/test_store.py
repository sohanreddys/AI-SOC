from __future__ import annotations

import pytest

from detection_engineering_platform.models import RuleStatus
from detection_engineering_platform.store import (
    DuplicateRuleError,
    RuleNotFoundError,
    RuleStore,
    RuleValidationError,
)

_V1 = """
title: Reverse shell via netcat
id: REVSHELL-SIGMA-001
level: high
tags: [attack.execution, attack.t1059.004]
detection:
  selection: {process.name: [nc, ncat], process.cmdline|contains: '-e'}
  condition: selection
"""


@pytest.fixture
def store(tmp_path):
    s = RuleStore(tmp_path / "rules.db")
    yield s
    s.close()


def test_create_rule(store):
    rule = store.create_rule(_V1, author="alice", change_note="initial")
    assert rule.version == 1
    assert rule.status == RuleStatus.ENABLED


def test_duplicate_create_rejected(store):
    store.create_rule(_V1)
    with pytest.raises(DuplicateRuleError):
        store.create_rule(_V1)


def test_invalid_rule_rejected(store):
    bad = _V1.replace("condition: selection", "condition: selection and undefined")
    with pytest.raises(RuleValidationError):
        store.create_rule(bad)


def test_update_creates_new_version_and_preserves_status(store):
    store.create_rule(_V1, author="alice")
    store.disable("REVSHELL-SIGMA-001")
    v2_src = _V1.replace("level: high", "level: critical")
    rule = store.update_rule("REVSHELL-SIGMA-001", v2_src, author="bob")
    assert rule.version == 2
    assert rule.level.value == "critical"
    assert rule.status == RuleStatus.DISABLED  # content edit doesn't silently re-enable


def test_update_unknown_rule_raises(store):
    with pytest.raises(RuleNotFoundError):
        store.update_rule("NOPE", _V1)


def test_update_rule_id_mismatch_raises(store):
    store.create_rule(_V1)
    other = _V1.replace("id: REVSHELL-SIGMA-001", "id: SOMETHING-ELSE")
    with pytest.raises(Exception):
        store.update_rule("REVSHELL-SIGMA-001", other)


def test_enable_disable_round_trip(store):
    store.create_rule(_V1)
    store.disable("REVSHELL-SIGMA-001", author="carol")
    assert store.get_rule("REVSHELL-SIGMA-001").status == RuleStatus.DISABLED
    store.enable("REVSHELL-SIGMA-001", author="carol")
    assert store.get_rule("REVSHELL-SIGMA-001").status == RuleStatus.ENABLED


def test_enable_unknown_rule_raises(store):
    with pytest.raises(RuleNotFoundError):
        store.enable("NOPE")


def test_get_rule_returns_none_for_unknown(store):
    assert store.get_rule("NOPE") is None


def test_get_version_returns_none_for_unknown_version(store):
    store.create_rule(_V1)
    assert store.get_version("REVSHELL-SIGMA-001", 99) is None


def test_list_versions_in_order(store):
    store.create_rule(_V1, author="alice", change_note="v1")
    store.update_rule("REVSHELL-SIGMA-001", _V1.replace("level: high", "level: critical"), author="bob", change_note="v2")
    versions = store.list_versions("REVSHELL-SIGMA-001")
    assert [v.version for v in versions] == [1, 2]
    assert versions[0].author == "alice"
    assert versions[1].change_note == "v2"


def test_list_rules_filters_by_status_and_type(store):
    store.create_rule(_V1)
    store.disable("REVSHELL-SIGMA-001")
    assert store.list_rules(status=RuleStatus.DISABLED) != []
    assert store.list_rules(status=RuleStatus.ENABLED) == []


def test_diff_shows_content_change(store):
    store.create_rule(_V1)
    store.update_rule("REVSHELL-SIGMA-001", _V1.replace("level: high", "level: critical"))
    diff = store.diff("REVSHELL-SIGMA-001", 1, 2)
    assert "-level: high" in diff
    assert "+level: critical" in diff


def test_diff_unknown_version_raises(store):
    store.create_rule(_V1)
    with pytest.raises(RuleNotFoundError):
        store.diff("REVSHELL-SIGMA-001", 1, 99)


def test_rollback_creates_new_version_with_old_content(store):
    store.create_rule(_V1, author="alice")
    store.update_rule("REVSHELL-SIGMA-001", _V1.replace("level: high", "level: critical"), author="bob")
    rolled_back = store.rollback("REVSHELL-SIGMA-001", 1, author="dave")
    assert rolled_back.version == 3
    assert rolled_back.level.value == "high"
    # history is append-only -- v1 and v2 are still there, untouched
    assert len(store.list_versions("REVSHELL-SIGMA-001")) == 3


def test_rollback_unknown_version_raises(store):
    store.create_rule(_V1)
    with pytest.raises(RuleNotFoundError):
        store.rollback("REVSHELL-SIGMA-001", 99)


def test_audit_log_records_every_action(store):
    store.create_rule(_V1, author="alice", change_note="init")
    store.disable("REVSHELL-SIGMA-001", author="bob")
    store.enable("REVSHELL-SIGMA-001", author="carol")
    entries = store.audit_log("REVSHELL-SIGMA-001")
    actions = [e.action for e in entries]
    assert actions == ["enabled", "disabled", "created"]  # newest first


def test_audit_log_can_be_global(store):
    store.create_rule(_V1)
    entries = store.audit_log()
    assert len(entries) == 1
