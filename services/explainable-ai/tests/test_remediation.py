from __future__ import annotations

import pytest

from explainable_ai.remediation import _REMEDIATION_BY_CATEGORY, get_remediation

_ALL_THREAT_CATEGORIES = [
    "port_scanning", "persistence", "credential_attack", "data_exfiltration",
    "suspicious_download", "malware_behavior", "reverse_shell", "dns_tunneling",
    "privilege_escalation", "lateral_movement",
]


def test_every_real_threat_category_is_covered():
    assert set(_REMEDIATION_BY_CATEGORY) == set(_ALL_THREAT_CATEGORIES)


@pytest.mark.parametrize("category", _ALL_THREAT_CATEGORIES)
def test_each_category_returns_prioritized_steps(category):
    steps = get_remediation(category)
    assert len(steps) >= 3
    priorities = [s.priority for s in steps]
    assert priorities == list(range(1, len(steps) + 1))
    for step in steps:
        assert step.action
        assert step.rationale


def test_unknown_category_falls_back_to_generic_steps():
    steps = get_remediation("some_future_category")
    assert len(steps) == 2
    assert steps[0].priority == 1
    assert "no category-specific playbook" in steps[0].rationale
