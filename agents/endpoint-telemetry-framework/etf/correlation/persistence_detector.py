"""PersistenceDetector — links a persistence-artifact write to the
process it later launches. See ARCHITECTURE.md §6 for the full design
rationale; summarized here:

This is *evidence linking*, not severity/confidence scoring — that
judgment stays downstream in threat-detection-engine, which already owns
a curated MITRE technique table (detection/mitre.py) this module mirrors
rather than duplicates independently. A `launch_agent`/`launch_daemon`/
`scheduled_task` write event, followed within a short window by a
`process_exec` whose executable path matches that artifact, is linked by
emitting one additional `persistence_chain` TelemetryEvent carrying both
halves' identifying detail (not by mutating history — see the
"honest limitation" note below).

Design decision — bounded, TTL-evicted pending-artifact table, not an
unbounded dict: identical reasoning to dedup.py's own cache bound (see
that module's docstring on the alert-engine EscalationManager memory
leak this project already found and fixed once) — a correlation module
watching 24/7 for a rare-but-real pattern must not accumulate one entry
per artifact write forever.

Honest limitation, disclosed rather than hidden: this is a single-pass,
forward-only pipeline (PluginManager's hooks run once, synchronously,
before dedup/sink — see plugin_manager.py). When a chain completes, only
the *second* event (the process_exec) is still in-flight and can have its
`correlation_id` set in place; the first event (the artifact write) was
already written to disk earlier and can't be retroactively edited. The
synthetic `persistence_chain` event this module emits carries both
events' `event_id`s specifically so a downstream consumer (the
dashboard, threat-detection-engine) can still reconstruct the full link
by cross-referencing IDs, even though the on-disk artifact-write record
itself is immutable history.
"""

from __future__ import annotations

import logging
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable

from ..models import EventType, Severity, TelemetryEvent

logger = logging.getLogger("etf.correlation.persistence")

# Mirrors services/threat-detection-engine/detection/mitre.py's curated
# per-category table (see that file's own docstring on why this is a
# deliberate constant lookup, not inferred) -- kept in sync by hand
# rather than cross-imported, per this project's per-service isolation
# convention (see FOLDER_STRUCTURE.md).
_TECHNIQUE_BY_SOURCE: dict[str, tuple[str, str]] = {
    "launch_agent": ("T1547.011", "Boot or Logon Autostart Execution: Plist Modification"),
    "launch_daemon": ("T1543.001", "Create or Modify System Process: Launch Agent"),
    "scheduled_task": ("T1053", "Scheduled Task/Job"),
}

_ARTIFACT_EVENT_TYPES = {EventType.LAUNCH_AGENT_WRITE, EventType.LAUNCH_DAEMON_WRITE, EventType.SCHEDULED_TASK_REGISTERED}


@dataclass
class _PendingArtifact:
    source: str
    program_path: str
    event_id: str
    registered_at: float


class PersistenceDetector:
    def __init__(
        self,
        emit_chain: Callable[[TelemetryEvent], None],
        host_id: str,
        window_seconds: float = 30.0,
        max_tracked: int = 5_000,
    ) -> None:
        self._emit_chain = emit_chain
        self._host_id = host_id
        self._window_seconds = window_seconds
        self._max_tracked = max_tracked
        # Keyed by program_path -- the identity a later process_exec is
        # matched against.
        self._pending: OrderedDict[str, _PendingArtifact] = OrderedDict()
        self.chains_detected = 0

    def observe(self, event: TelemetryEvent) -> None:
        """The hook PluginManager calls for every event before dedup/sink
        (see PluginManager's `on_correlated_event`). Never raises --
        matches every other framework-boundary contract in this project
        (a correlation bug must never take down telemetry collection)."""
        try:
            self._observe(event)
        except Exception:
            logger.exception("persistence detector failed observing event_id=%s", event.event_id)

    def _observe(self, event: TelemetryEvent) -> None:
        now = time.monotonic()
        self._evict_expired(now)

        if event.event_type in _ARTIFACT_EVENT_TYPES:
            program_path = event.data.get("program_path")
            if not program_path:
                return
            self._pending[program_path] = _PendingArtifact(
                source=event.source, program_path=program_path, event_id=event.event_id, registered_at=now,
            )
            self._pending.move_to_end(program_path)
            self._evict_over_capacity()
            return

        if event.event_type == EventType.PROCESS_START:
            exe = event.data.get("exe")
            if not exe:
                return
            artifact = self._pending.pop(exe, None)
            if artifact is None:
                return
            self._emit_persistence_chain(artifact, event)

    def _emit_persistence_chain(self, artifact: _PendingArtifact, process_event: TelemetryEvent) -> None:
        correlation_id = str(uuid.uuid4())
        # The still-in-flight process_exec event can be tagged in place --
        # see this module's docstring on why the artifact-write event
        # itself cannot be.
        process_event.correlation_id = correlation_id

        technique_id, technique_name = _TECHNIQUE_BY_SOURCE.get(artifact.source, ("", "Unknown"))
        self.chains_detected += 1
        self._emit_chain(TelemetryEvent(
            source="persistence_detector",
            event_type=EventType.PERSISTENCE_CHAIN,
            timestamp_utc=process_event.timestamp_utc,
            host_id=self._host_id,
            severity=Severity.HIGH,
            correlation_id=correlation_id,
            data={
                "technique_id": technique_id,
                "technique_name": technique_name,
                "program_path": artifact.program_path,
                "artifact_source": artifact.source,
                "artifact_event_id": artifact.event_id,
                "process_event_id": process_event.event_id,
                "process_pid": process_event.data.get("pid"),
            },
        ))

    def _evict_expired(self, now: float) -> None:
        while self._pending:
            path, artifact = next(iter(self._pending.items()))
            if (now - artifact.registered_at) < self._window_seconds:
                break
            del self._pending[path]

    def _evict_over_capacity(self) -> None:
        while len(self._pending) > self._max_tracked:
            self._pending.popitem(last=False)
            logger.warning(
                "persistence detector exceeded max_tracked=%d -- evicting oldest pending artifact early",
                self._max_tracked,
            )

    @property
    def pending_count(self) -> int:
        return len(self._pending)
