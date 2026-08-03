"""Base class every collector inherits from.

Design decision — why a callback (`emit`) instead of handing collectors a
reference to the sink: collectors should not know how events are persisted.
Today `emit` drops events onto an in-memory queue that a JSONL writer drains.
Tomorrow it could just as easily hand off to a Kafka producer (matching the
`ingestion-api -> Kafka` path in the main SOC architecture) — swapping that
out means changing `Engine._make_emit()` in one place, not touching eight
collector implementations.

Design decision — `run()` is blocking and synchronous, not async: every
source on this list is I/O-bound through blocking OS primitives (subprocess
pipes, polling syscalls, watchdog's native FSEvents callback thread). Mixing
those cleanly under `asyncio` would mean wrapping every one of them in
`run_in_executor` anyway. A plain thread per collector is simpler to reason
about, simpler to restart in isolation, and just as fast for this workload
because the GIL is released for the whole time each collector is blocked on
I/O.
"""

from __future__ import annotations

import logging
import threading
from abc import ABC, abstractmethod
from typing import Any, Callable

from .models import EventType, NormalizedEvent, Severity
from .timestamp_utils import utc_now_iso


class CollectorError(Exception):
    """Raised by a collector's run() to signal a recoverable failure.

    The supervisor catches this (and any other exception) at the thread
    boundary, logs it, and restarts the collector with backoff. Raising this
    specific type vs. a bare Exception documents intent: "this collector hit
    something it expects to happen occasionally (a subprocess died, a file
    briefly vanished) and wants to be retried" rather than a programming bug.
    """


class BaseCollector(ABC):
    #: short machine name, e.g. "process_monitor" — used in logs and config
    name: str = "base"
    #: value written into NormalizedEvent.source
    source: str = "base"

    def __init__(self, config: dict[str, Any], emit: Callable[[NormalizedEvent], None], host_id: str):
        self.config = config
        self._emit = emit
        self.host_id = host_id
        self._stop_event = threading.Event()
        self.logger = logging.getLogger(f"engine.collector.{self.name}")
        self.restart_count = 0
        self.last_event_at: float | None = None

    @abstractmethod
    def run(self) -> None:
        """Blocking. Must return promptly once `self.should_stop` is True.

        A clean return means "intentionally stopped" — the supervisor will
        not restart it. Raising means "crashed" — the supervisor will.
        """

    def stop(self) -> None:
        self._stop_event.set()

    @property
    def should_stop(self) -> bool:
        return self._stop_event.is_set()

    def emit(
        self,
        event_type: EventType,
        data: dict[str, Any],
        *,
        severity: Severity = Severity.INFO,
        raw: str | None = None,
        timestamp_utc: str | None = None,
    ) -> None:
        import time

        self.last_event_at = time.time()
        event = NormalizedEvent(
            source=self.source,
            event_type=event_type,
            timestamp_utc=timestamp_utc or utc_now_iso(),
            host_id=self.host_id,
            severity=severity,
            data=data,
            raw=raw,
        )
        self._emit(event)

    def is_healthy(self) -> bool:
        """Overridable liveness signal used by the supervisor's health report."""
        return not self.should_stop
