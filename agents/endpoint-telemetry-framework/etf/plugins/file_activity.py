"""file_activity — wraps log-collection-engine's proven file_monitor.py
(watchdog/FSEvents) behind the CollectorPlugin interface.

Design decision — `source = "file_monitor"`, unchanged: same wire-
compatibility mechanism as process_exec.py (see models.py's docstring).

Design decision — talks to `watchdog` directly, not through ESFClient:
FSEvents is already a genuine push API needing no polling and no
entitlement (unlike process/network telemetry) — routing it through
ESFClient's poll-oriented interface would add latency for zero benefit.
`manifest.requires_esf = False` reflects this honestly.

Improvement over the original, applied directly here rather than ported
forward with the flaw intact: the enterprise security review (see
../../docs/ENTERPRISE_SECURITY_REVIEW.md §6) found the original's
`/etc/hosts` watch actually monitors the whole `/etc` directory
(non-recursive) — because a non-directory watch target resolves to
`path.parent` — while `_HIGH_VALUE_MARKERS` only elevated severity for
the literal `/etc/hosts` path, so tampering with `/etc/sudoers` or
`/etc/pam.d/*` (caught by the same wide watch) was reported at INFO
severity. Fixed here by adding those paths to the marker list, since
this plugin already inherits the same wide-watch behavior by construction.
"""

from __future__ import annotations

import os
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from ..models import EventType, Severity
from ..plugin_base import CollectorPlugin, PluginManifest

_MANIFEST = PluginManifest(
    name="file_activity",
    source="file_monitor",
    supported_platforms=frozenset({"darwin"}),
    requires_privilege=False,
    requires_esf=False,
    description="File creation/modification/deletion/move via watchdog (FSEvents).",
)

_DEFAULT_PATHS = [
    "~/Library/LaunchAgents",
    "~/Downloads",
    "/etc/hosts",
]

_EVENT_TYPE_MAP = {
    "created": EventType.FILE_CREATED,
    "modified": EventType.FILE_MODIFIED,
    "deleted": EventType.FILE_DELETED,
    "moved": EventType.FILE_MOVED,
}

# See this module's docstring on why sudoers/pam.d were added here rather
# than left as a known gap.
_HIGH_VALUE_MARKERS = ("LaunchAgents", "LaunchDaemons", "/etc/hosts", "/etc/sudoers", "/etc/pam.d")


class _Handler(FileSystemEventHandler):
    def __init__(self, on_event) -> None:
        self._on_event = on_event

    def on_created(self, event: FileSystemEvent) -> None:
        self._on_event("created", event)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._on_event("modified", event)

    def on_deleted(self, event: FileSystemEvent) -> None:
        self._on_event("deleted", event)

    def on_moved(self, event: FileSystemEvent) -> None:
        self._on_event("moved", event)


class FileActivityPlugin(CollectorPlugin):
    manifest = _MANIFEST

    def run(self) -> None:
        paths = self.config.get("watch_paths", _DEFAULT_PATHS)
        handler = _Handler(self._handle_watchdog_event)
        observer = Observer()

        watched_any = False
        for raw_path in paths:
            path = Path(os.path.expanduser(raw_path))
            target = path if path.is_dir() else path.parent
            if not target.exists():
                self.logger.warning("watch path does not exist, skipping: %s", target)
                continue
            observer.schedule(handler, str(target), recursive=path.is_dir())
            watched_any = True

        if not watched_any:
            from ..plugin_base import PluginError

            raise PluginError("no configured watch_paths exist on this host")

        observer.start()
        try:
            self._stop_event.wait()
        finally:
            observer.stop()
            observer.join(timeout=5)

    def _handle_watchdog_event(self, kind: str, event: FileSystemEvent) -> None:
        event_type = _EVENT_TYPE_MAP[kind]
        path = getattr(event, "dest_path", None) or event.src_path
        severity = Severity.HIGH if any(marker in path for marker in _HIGH_VALUE_MARKERS) else Severity.INFO

        self.emit(
            event_type,
            {"path": path, "src_path": event.src_path, "is_directory": event.is_directory},
            severity=severity,
        )
