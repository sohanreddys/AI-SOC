"""PluginManager — runs every plugin in its own thread, keeps it running,
and wires its output through the dedup gate to the sink.

Design decision — one crashed plugin must never take down another: this
is the same isolation guarantee `log-collection-engine`'s
`CollectorSupervisor` already provides (see that module's docstring),
extended here with a circuit breaker `CollectorSupervisor` didn't have.

Design decision — a circuit breaker, not infinite retry: the old
supervisor's exponential backoff caps *delay* between restarts but
retries forever. A plugin that can structurally never succeed on this
host (e.g. `launch_daemon` without root, `wazuh_bridge` with no Wazuh
agent installed) would otherwise crash-loop — slowly, but forever,
consuming a thread and periodically spamming the log for the life of the
process. After `circuit_breaker_threshold` consecutive failures, this
manager stops retrying that plugin, marks it `failed` (not `degraded` —
`degraded` is reserved for a plugin that's running but reporting reduced
capability), and moves on. This state is surfaced via `health_report()`
exactly like `/api/system/health` already surfaces per-engine status
elsewhere in this project — an operator sees it, rather than it silently
consuming resources unnoticed.

Design decision — dedup runs here, once, centrally — not inside every
plugin: a plugin has no visibility into what any *other* plugin already
emitted, so per-plugin dedup couldn't catch the cross-plugin duplicate
case (§ARCHITECTURE.md's own motivating example: the same process exec
seen by two different backends). Centralizing it here, between every
plugin's `emit()` callback and the one shared sink, is the only place
that cross-plugin view actually exists.
"""

from __future__ import annotations

import enum
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from .dedup import DedupGate
from .models import EventType, Severity, TelemetryEvent
from .plugin_base import CollectorPlugin
from .sink import TelemetrySink

logger = logging.getLogger("etf.plugin_manager")


class PluginState(str, enum.Enum):
    STARTING = "starting"
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    FAILED = "failed"
    STOPPED = "stopped"


@dataclass
class PluginHealth:
    name: str
    state: PluginState = PluginState.STARTING
    restart_count: int = 0
    last_error: str | None = None
    started_at: float = field(default_factory=time.time)


class PluginManager:
    def __init__(
        self,
        plugins: list[CollectorPlugin],
        dedup: DedupGate,
        sink: TelemetrySink,
        max_backoff_seconds: float = 60.0,
        circuit_breaker_threshold: int = 10,
        on_correlated_event: list[Callable[[TelemetryEvent], None]] | None = None,
        #: Hooks called on every event before dedup/sink -- this is how
        #: PersistenceDetector (see correlation/persistence_detector.py)
        #: observes the stream without owning it. See main.py for wiring.
    ) -> None:
        self._plugins = plugins
        self._dedup = dedup
        self._sink = sink
        self._max_backoff_seconds = max_backoff_seconds
        self._circuit_breaker_threshold = circuit_breaker_threshold
        self._correlation_hooks = on_correlated_event or []
        self._threads: dict[str, threading.Thread] = {}
        self._health: dict[str, PluginHealth] = {p.manifest.name: PluginHealth(name=p.manifest.name) for p in plugins}
        self._shutdown = threading.Event()

    def add_correlation_hook(self, hook: Callable[[TelemetryEvent], None]) -> None:
        """Registers a hook after construction — the pattern
        PersistenceDetector (and any future correlation module) uses,
        since it needs `manager.handle_event` (to route its own synthetic
        events back through dedup/sink) as its own constructor argument,
        which would otherwise be a circular dependency at construction
        time. See main.py for the actual wiring order.
        """
        self._correlation_hooks.append(hook)

    def start(self) -> None:
        for plugin in self._plugins:
            thread = threading.Thread(
                target=self._run_with_restart,
                args=(plugin,),
                name=f"etf-plugin-{plugin.manifest.name}",
                daemon=True,
            )
            self._threads[plugin.manifest.name] = thread
            thread.start()
        logger.info("plugin manager started %d plugin(s)", len(self._plugins))

    def handle_event(self, event: TelemetryEvent) -> None:
        for hook in self._correlation_hooks:
            hook(event)
        if self._dedup.check(event):
            return
        self._sink.write(event)

    def _run_with_restart(self, plugin: CollectorPlugin) -> None:
        # Rebind emit() to route through dedup, not straight to the sink
        # — every plugin already calls self.emit(...) internally
        # (inherited from CollectorPlugin), so this is the one place that
        # redirect happens, not something each plugin author has to
        # remember.
        plugin._emit = self.handle_event

        health = self._health[plugin.manifest.name]
        backoff = 1.0
        consecutive_failures = 0

        while not self._shutdown.is_set() and not plugin.should_stop:
            health.state = PluginState.HEALTHY
            try:
                plugin.run()
                # Clean return = plugin chose to stop (saw should_stop go
                # true mid-loop) -- not a crash.
                break
            except Exception as exc:  # noqa: BLE001 - intentional broad catch at isolation boundary
                health.state = PluginState.DEGRADED
                health.restart_count += 1
                health.last_error = repr(exc)
                consecutive_failures += 1
                plugin.restart_count = health.restart_count
                logger.exception(
                    "plugin %s crashed (restart #%d, %d consecutive)",
                    plugin.manifest.name, health.restart_count, consecutive_failures,
                )
                self.handle_event(TelemetryEvent(
                    source="etf",
                    event_type=EventType.PLUGIN_ERROR,
                    timestamp_utc=_now_iso(),
                    host_id=plugin.host_id,
                    severity=Severity.MEDIUM,
                    data={"plugin": plugin.manifest.name, "error": repr(exc), "restart_count": health.restart_count},
                ))

                if consecutive_failures >= self._circuit_breaker_threshold:
                    health.state = PluginState.FAILED
                    logger.error(
                        "plugin %s exceeded %d consecutive failures -- circuit breaker tripped, "
                        "not retrying further (this plugin likely cannot run on this host: "
                        "missing privilege, missing dependency, or a real bug)",
                        plugin.manifest.name, self._circuit_breaker_threshold,
                    )
                    return

                if self._shutdown.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2, self._max_backoff_seconds)
                continue
            backoff = 1.0
            consecutive_failures = 0

        if health.state != PluginState.FAILED:
            health.state = PluginState.STOPPED
        logger.info("plugin %s stopped (state=%s)", plugin.manifest.name, health.state.value)

    def stop(self, timeout: float = 10.0) -> None:
        logger.info("plugin manager stopping all plugins")
        self._shutdown.set()
        for plugin in self._plugins:
            plugin.stop()
        deadline = time.time() + timeout
        for name, thread in self._threads.items():
            remaining = max(0.0, deadline - time.time())
            thread.join(timeout=remaining)
            if thread.is_alive():
                logger.warning("plugin %s did not stop within %.1fs", name, timeout)

    def health_report(self) -> dict[str, dict]:
        return {
            name: {
                "state": h.state.value,
                "restart_count": h.restart_count,
                "last_error": h.last_error,
            }
            for name, h in self._health.items()
        }


def _now_iso() -> str:
    from .utils.timestamp_utils import utc_now_iso

    return utc_now_iso()
