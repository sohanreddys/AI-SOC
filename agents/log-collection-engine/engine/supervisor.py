"""Runs every collector in its own thread and keeps it running.

Design decision — one crashed collector must never take down the other
seven. `tshark` not being installed, or a Zeek log directory not existing
yet, are both things that should disable *that* collector, log loudly, and
leave process monitoring, file monitoring, etc. completely unaffected. The
supervisor is what enforces that isolation: each collector's `run()` executes
inside its own `try/except Exception`, at its own thread boundary.

Design decision — exponential backoff on restart: a collector that fails
instantly (missing binary, bad predicate syntax) would otherwise spin in a
tight crash loop, burning CPU and flooding the log with the same traceback.
Backoff (1s, 2s, 4s ... capped at `max_backoff_seconds`) turns that into a
slow, quiet retry — which also means a *transient* failure (Zeek not started
yet, network interface briefly down) self-heals within a bounded time.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field

from .base_collector import BaseCollector
from .models import EventType, Severity

logger = logging.getLogger("engine.supervisor")


@dataclass
class CollectorStatus:
    name: str
    alive: bool = False
    restart_count: int = 0
    last_error: str | None = None
    started_at: float = field(default_factory=time.time)


class CollectorSupervisor:
    def __init__(
        self,
        collectors: list[BaseCollector],
        emit_error: callable,
        max_backoff_seconds: float = 60.0,
    ):
        self._collectors = collectors
        self._emit_error = emit_error
        self._max_backoff_seconds = max_backoff_seconds
        self._threads: dict[str, threading.Thread] = {}
        self._status: dict[str, CollectorStatus] = {
            c.name: CollectorStatus(name=c.name) for c in collectors
        }
        self._shutdown = threading.Event()

    def start(self) -> None:
        for collector in self._collectors:
            thread = threading.Thread(
                target=self._run_with_restart,
                args=(collector,),
                name=f"collector-{collector.name}",
                daemon=True,
            )
            self._threads[collector.name] = thread
            thread.start()
        logger.info("supervisor started %d collector(s)", len(self._collectors))

    def _run_with_restart(self, collector: BaseCollector) -> None:
        status = self._status[collector.name]
        backoff = 1.0
        while not self._shutdown.is_set() and not collector.should_stop:
            status.alive = True
            try:
                collector.run()
                # A clean return means the collector chose to stop (e.g. it
                # saw should_stop go true mid-loop) — that is not a crash.
                break
            except Exception as exc:  # noqa: BLE001 - intentional broad catch at isolation boundary
                status.alive = False
                status.restart_count += 1
                status.last_error = repr(exc)
                collector.restart_count = status.restart_count
                logger.exception("collector %s crashed (restart #%d)", collector.name, status.restart_count)
                self._emit_error(
                    EventType.COLLECTOR_ERROR,
                    {"collector": collector.name, "error": repr(exc), "restart_count": status.restart_count},
                    severity=Severity.MEDIUM,
                )
                if self._shutdown.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2, self._max_backoff_seconds)
                continue
            backoff = 1.0
        status.alive = False
        logger.info("collector %s stopped", collector.name)

    def stop(self, timeout: float = 10.0) -> None:
        logger.info("supervisor stopping all collectors")
        self._shutdown.set()
        for collector in self._collectors:
            collector.stop()
        deadline = time.time() + timeout
        for name, thread in self._threads.items():
            remaining = max(0.0, deadline - time.time())
            thread.join(timeout=remaining)
            if thread.is_alive():
                logger.warning("collector %s did not stop within %.1fs", name, timeout)

    def health_report(self) -> dict[str, dict]:
        return {
            name: {
                "alive": s.alive,
                "restart_count": s.restart_count,
                "last_error": s.last_error,
            }
            for name, s in self._status.items()
        }
