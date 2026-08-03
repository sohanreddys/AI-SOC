# A fourth, independent consumer to demonstrate that the bus fans out to
# arbitrarily many subscribers with different purposes from the same
# stream — this one filters for high-severity events and logs them
# prominently. Deliberately console/log-only: wiring this to an actual
# external notification channel (Slack, email, PagerDuty) is a one-line
# change at the bottom of `_notify`, but this project doesn't have
# authorization to send messages to any real destination on its own.

from __future__ import annotations

import asyncio
import logging

from ..models import Event
from .base import BaseConsumer

logger = logging.getLogger(__name__)


class AlertNotifier(BaseConsumer):
    queue_maxsize = 1000
    drop_policy = "drop_oldest"

    def __init__(self, severity_threshold: tuple[str, ...] = ("critical", "high")) -> None:
        self.name = "alert-notifier"
        self._threshold = set(severity_threshold)
        self.notified = 0

    async def run(self, queue: "asyncio.Queue[Event]") -> None:
        while True:
            event = await queue.get()
            if event.severity in self._threshold:
                self.notified += 1
                self._notify(event)

    def _notify(self, event: Event) -> None:
        summary = str(
            event.payload.get("title")
            or event.payload.get("description")
            or event.payload.get("rule_id")
            or "event"
        )
        logger.warning(
            "ALERT [%s] %s — host=%s source=%s id=%s",
            event.severity.upper(),
            summary,
            event.host or "unknown-host",
            event.source,
            event.event_id,
        )
