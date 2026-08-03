# Batches non-critical alerts arriving close together for the same host
# into one notification instead of one-per-alert — the storm case this
# guards against is a host generating five separate medium-severity
# findings within a few seconds (e.g. a noisy scan triggering several
# rules at once). Critical/high alerts skip grouping entirely (see
# engine.py) and go straight to escalation, since batching a critical
# finding behind a timer is the wrong tradeoff.

from __future__ import annotations

import time
import uuid

from .models import Alert, AlertGroup


class AlertGrouper:
    def __init__(self, window_seconds: float = 30.0) -> None:
        self._window = window_seconds
        self._pending: dict[str, AlertGroup] = {}
        self._started: dict[str, float] = {}

    @staticmethod
    def key_for(alert: Alert) -> str:
        return alert.host or "unknown-host"

    def add(self, alert: Alert, occurrences: int = 1) -> AlertGroup:
        key = self.key_for(alert)
        group = self._pending.get(key)
        if group is None:
            group = AlertGroup(group_id=str(uuid.uuid4()), key=key)
            self._pending[key] = group
            self._started[key] = time.monotonic()
        group.add(alert, occurrences)
        return group

    def pop_ready(self) -> list[AlertGroup]:
        now = time.monotonic()
        ready_keys = [key for key, started in self._started.items() if now - started >= self._window]
        ready = []
        for key in ready_keys:
            ready.append(self._pending.pop(key))
            del self._started[key]
        return ready

    def pop_all(self) -> list[AlertGroup]:
        groups = list(self._pending.values())
        self._pending.clear()
        self._started.clear()
        return groups

    @property
    def pending_count(self) -> int:
        return len(self._pending)
