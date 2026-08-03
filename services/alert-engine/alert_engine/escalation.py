# A policy is an ordered list of (delay, channel-set) steps: notify fast
# channels immediately, then escalate to slower/louder ones the longer an
# alert goes unacknowledged. Each step runs as its own scheduled
# asyncio.Task; acknowledging an alert cancels every step that hasn't fired
# yet, so a human responding at step-1 stops step-2 (say, an SMS to
# on-call) from ever firing. This is the same "supervised background task"
# shape as event-pipeline's Supervisor, just per-alert instead of per-service.

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Awaitable, Callable

from .models import Alert

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class EscalationStep:
    delay_seconds: float
    channels: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class EscalationPolicy:
    name: str
    steps: tuple[EscalationStep, ...]


DEFAULT_ESCALATION_POLICY = EscalationPolicy(
    name="default",
    steps=(
        EscalationStep(delay_seconds=0.0, channels=("slack", "desktop")),
        EscalationStep(delay_seconds=300.0, channels=("email",)),
        EscalationStep(delay_seconds=900.0, channels=("sms",)),
    ),
)

DispatchFn = Callable[[Alert, tuple[str, ...], int], Awaitable[None]]


class EscalationManager:
    def __init__(self, policy: EscalationPolicy, dispatch: DispatchFn) -> None:
        self._policy = policy
        self._dispatch = dispatch
        self._acknowledged: set[str] = set()
        self._tasks: dict[str, list[asyncio.Task]] = {}

    def start(self, alert: Alert) -> None:
        tasks = [asyncio.create_task(self._run_step(alert, index, step)) for index, step in enumerate(self._policy.steps)]
        self._tasks[alert.alert_id] = tasks

    def acknowledge(self, alert_id: str) -> bool:
        if alert_id in self._acknowledged:
            return False
        self._acknowledged.add(alert_id)
        for task in self._tasks.pop(alert_id, []):
            task.cancel()
        logger.info("alert %s acknowledged — remaining escalation steps cancelled", alert_id)
        return True

    def is_acknowledged(self, alert_id: str) -> bool:
        return alert_id in self._acknowledged

    async def shutdown(self) -> None:
        all_tasks = [t for tasks in self._tasks.values() for t in tasks]
        for task in all_tasks:
            task.cancel()
        if all_tasks:
            await asyncio.gather(*all_tasks, return_exceptions=True)
        self._tasks.clear()

    async def _run_step(self, alert: Alert, index: int, step: EscalationStep) -> None:
        if step.delay_seconds > 0:
            try:
                await asyncio.sleep(step.delay_seconds)
            except asyncio.CancelledError:
                return
        if alert.alert_id in self._acknowledged:
            return
        try:
            await self._dispatch(alert, step.channels, index)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("escalation step %d for alert %s failed", index, alert.alert_id)
