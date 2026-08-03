from __future__ import annotations

import asyncio

from alert_engine.escalation import EscalationManager, EscalationPolicy, EscalationStep

from .conftest import make_alert


def _policy(*delays_and_channels: tuple[float, tuple[str, ...]]) -> EscalationPolicy:
    return EscalationPolicy(name="test", steps=tuple(EscalationStep(d, c) for d, c in delays_and_channels))


async def test_steps_fire_in_order_with_correct_channels():
    fired: list[tuple[int, tuple[str, ...]]] = []

    async def dispatch(alert, channels, index):
        fired.append((index, channels))

    policy = _policy((0.0, ("slack",)), (0.05, ("email",)), (0.1, ("sms",)))
    manager = EscalationManager(policy, dispatch)
    manager.start(make_alert(1))
    await asyncio.sleep(0.2)

    assert fired == [(0, ("slack",)), (1, ("email",)), (2, ("sms",))]


async def test_acknowledge_cancels_remaining_steps():
    fired: list[int] = []

    async def dispatch(alert, channels, index):
        fired.append(index)

    policy = _policy((0.0, ("slack",)), (0.2, ("email",)), (0.4, ("sms",)))
    manager = EscalationManager(policy, dispatch)
    alert = make_alert(1)
    manager.start(alert)
    await asyncio.sleep(0.05)  # let step 0 fire
    assert manager.acknowledge(alert.alert_id) is True

    await asyncio.sleep(0.5)  # long enough for steps 1 and 2 to have fired if not cancelled

    assert fired == [0]


async def test_acknowledge_twice_returns_false_second_time():
    async def dispatch(alert, channels, index):
        pass

    manager = EscalationManager(_policy((0.0, ("slack",))), dispatch)
    alert = make_alert(1)
    manager.start(alert)
    assert manager.acknowledge(alert.alert_id) is True
    assert manager.acknowledge(alert.alert_id) is False


async def test_unacknowledged_alert_runs_every_step():
    fired: list[int] = []

    async def dispatch(alert, channels, index):
        fired.append(index)

    policy = _policy((0.0, ("a",)), (0.05, ("b",)))
    manager = EscalationManager(policy, dispatch)
    manager.start(make_alert(1))
    await asyncio.sleep(0.15)

    assert fired == [0, 1]
    assert manager.is_acknowledged(make_alert(1).alert_id) is False


async def test_shutdown_cancels_all_pending_steps_across_alerts():
    fired: list[str] = []

    async def dispatch(alert, channels, index):
        fired.append(alert.alert_id)

    policy = _policy((0.0, ("a",)), (10.0, ("b",)))
    manager = EscalationManager(policy, dispatch)
    a1, a2 = make_alert(1), make_alert(2)
    manager.start(a1)
    manager.start(a2)
    await asyncio.sleep(0.05)
    await manager.shutdown()

    assert set(fired) == {a1.alert_id, a2.alert_id}  # only step 0 from each fired
