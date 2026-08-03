"""CollectorPlugin — the interface every ETF telemetry source implements.

Deliverable 4 of 5 (part 1 — see esf_client.py for the ESF-specific half).

Design decision — `run()` stays blocking and synchronous, not `async def`:
this is a direct continuation of the decision already made and proven in
`agents/log-collection-engine/engine/base_collector.py` (see that file's
own docstring) — every real OS telemetry source on this list is I/O-bound
through a blocking primitive (a subprocess pipe, `es_subscribe`'s
callback-driven loop, a polling syscall). `PluginManager` (see that
module) bridges each plugin's blocking `run()` into the framework's
asyncio core the same way `event-pipeline`'s `FileWatchProducer` already
bridges `watchfiles` — one thread per plugin, `loop.call_soon_threadsafe`
to hand events back. "Async collectors" (the requirement) describes that
framework-level bridge and everything downstream of it (dedup,
correlation, sink), not a claim that `es_subscribe()` itself is
non-blocking, which no real implementation of it is.

Design decision — `CollectorPlugin` is a superset of `BaseCollector`, not
a replacement for its shape: `run()`/`stop()`/`should_stop`/`emit()`/
`is_healthy()` are unchanged in meaning. What's added is metadata
(`manifest`) the *framework* needs and the old engine never had to reason
about, because it only ever ran on macOS: which platform(s) a plugin
supports, whether it needs root, whether it needs the ESF backend
specifically.
"""

from __future__ import annotations

import logging
import sys
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Callable

from .models import CodeSignature, EventType, ProcessAncestor, Severity, TelemetryEvent


class PluginError(Exception):
    """Raised by a plugin's run() to signal a recoverable failure — the
    PluginManager's supervisor catches this (and any other exception) at
    the thread boundary and restarts with backoff. Same intent-documenting
    role as log-collection-engine's CollectorError."""


def current_platform() -> str:
    """"darwin" / "win32" / "linux" — sys.platform already returns exactly
    these values on the three OSes this framework targets, matching
    TelemetryEvent.Platform's enum values, so a manifest's
    supported_platforms set can be compared directly against this."""
    return sys.platform


@dataclass(frozen=True)
class PluginManifest:
    """What the PluginManager needs to know about a plugin *before*
    instantiating it — platform applicability, privilege, and ESF
    dependency are all facts a manifest can answer without running any
    OS-touching code, which is what lets `PluginManager.resolve_plugins()`
    filter the full registry down to "what can actually run here" safely
    on any host, including ones this plugin doesn't support at all.
    """

    name: str                              #: short machine name, e.g. "process_exec"
    source: str                             #: value written into TelemetryEvent.source
    supported_platforms: frozenset[str]     #: e.g. frozenset({"darwin"})
    requires_privilege: bool = False        #: needs root/admin
    requires_esf: bool = False              #: needs an ESFClient (real or polyfill) injected
    description: str = ""


class CollectorPlugin(ABC):
    #: Every concrete plugin overrides this with its own PluginManifest.
    manifest: PluginManifest

    def __init__(self, config: dict[str, Any], emit: Callable[[TelemetryEvent], None], host_id: str):
        self.config = config
        self._emit = emit
        self.host_id = host_id
        self._stop_event = threading.Event()
        self.logger = logging.getLogger(f"etf.plugin.{self.manifest.name}")
        self.restart_count = 0
        self.last_event_at: float | None = None

    @abstractmethod
    def run(self) -> None:
        """Blocking. Must return promptly once `self.should_stop` is True.

        A clean return means "intentionally stopped" (PluginManager will
        not restart it). Raising means "crashed" (it will, with backoff).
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
        correlation_id: str | None = None,
        process_ancestry: list[ProcessAncestor] | None = None,
        code_signature: CodeSignature | None = None,
    ) -> None:
        from .utils.timestamp_utils import utc_now_iso

        self.last_event_at = time.time()
        event = TelemetryEvent(
            source=self.manifest.source,
            event_type=event_type,
            timestamp_utc=timestamp_utc or utc_now_iso(),
            host_id=self.host_id,
            severity=severity,
            data=data,
            raw=raw,
            correlation_id=correlation_id,
            process_ancestry=process_ancestry,
            code_signature=code_signature,
        )
        self._emit(event)

    def is_healthy(self) -> bool:
        """Overridable liveness signal used by PluginManager's health report."""
        return not self.should_stop

    @classmethod
    def platform_supported(cls, platform: str | None = None) -> bool:
        return (platform or current_platform()) in cls.manifest.supported_platforms
