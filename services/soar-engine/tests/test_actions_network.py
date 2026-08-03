"""block_ip / isolate_endpoint: both need real root to mutate firewall
state, which this test environment deliberately never grants (see
`soar_engine/models.py`'s module docstring on why this project doesn't
exercise root-requiring system mutations as a side effect of testing).
Simulate mode and the honest-degradation-without-privilege path are
both fully real, verified code paths."""

from soar_engine.actions import ACTIONS
from soar_engine.models import ActionName


def test_block_ip_simulate():
    result = ACTIONS[ActionName.BLOCK_IP].execute({"ip": "203.0.113.5"}, simulate=True)
    assert result.success and result.simulated
    assert result.rollback_token == {"ip": "203.0.113.5"}


def test_block_ip_missing_param():
    result = ACTIONS[ActionName.BLOCK_IP].execute({}, simulate=True)
    assert result.success is False


def test_block_ip_real_execution_honestly_degrades_without_privilege():
    result = ACTIONS[ActionName.BLOCK_IP].execute({"ip": "203.0.113.5"}, simulate=False)
    assert result.success is False
    assert "insufficient privileges" in result.message


def test_block_ip_rollback_honestly_degrades_without_privilege():
    result = ACTIONS[ActionName.BLOCK_IP].rollback({"ip": "203.0.113.5"}, {"ip": "203.0.113.5"})
    assert result.success is False


def test_isolate_endpoint_simulate():
    result = ACTIONS[ActionName.ISOLATE_ENDPOINT].execute({"host": "wksta-1"}, simulate=True)
    assert result.success and result.simulated
    assert result.detail["allowlist_ips"] == ["127.0.0.1"]


def test_isolate_endpoint_real_execution_honestly_degrades_without_privilege():
    result = ACTIONS[ActionName.ISOLATE_ENDPOINT].execute({"host": "wksta-1"}, simulate=False)
    assert result.success is False
    assert "insufficient privileges" in result.message


def test_isolate_endpoint_missing_param():
    result = ACTIONS[ActionName.ISOLATE_ENDPOINT].execute({}, simulate=True)
    assert result.success is False
