"""Filesystem monitoring via `watchdog` (FSEvents on macOS).

Design decision — this is the one collector on the list that is *not*
poll-and-diff, and it's worth contrasting with `process_monitor.py`
explicitly: `watchdog`'s macOS backend sits on top of FSEvents, the same
kernel-adjacent push API Finder and Spotlight use. Apple exposes this one
publicly with no special entitlement (unlike EndpointSecurity), so file
events are the one place this engine gets genuine push notifications instead
of a polling approximation — no interval to tune, no risk of missing a
sub-interval event.

Design decision — watch a short, configurable list of high-value paths
rather than the whole filesystem: `~/Library/LaunchAgents` and
`/Library/LaunchAgents` are classic persistence locations (anything dropped
there survives reboot and auto-runs); `/etc/hosts` changes are a common DNS
hijack indicator; a broad recursive watch on `/` would generate enormous,
mostly irrelevant volume for a security use case and cost real CPU doing it.
Defaults live in collectors.yaml, not hardcoded here, so the watch list is a
deployment-time decision.

Requires: paths under `/Library/...` (system-wide, not per-user) need root
to read reliably; the default config only watches user-writable paths so
this collector works unprivileged out of the box, with system paths as an
opt-in for a LaunchDaemon-based (root) deployment — see scripts/README.
"""

from __future__ import annotations

import os
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from ..base_collector import BaseCollector
from ..models import EventType, Severity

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

# Paths whose modification is inherently more interesting than a Downloads
# folder edit — persistence locations get elevated severity at collection
# time for the same reason auth failures do (see auth_log.py).
_HIGH_VALUE_MARKERS = ("LaunchAgents", "LaunchDaemons", "/etc/hosts")


class _Handler(FileSystemEventHandler):
    def __init__(self, on_event):
        self._on_event = on_event

    def on_created(self, event: FileSystemEvent) -> None:
        self._on_event("created", event)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._on_event("modified", event)

    def on_deleted(self, event: FileSystemEvent) -> None:
        self._on_event("deleted", event)

    def on_moved(self, event: FileSystemEvent) -> None:
        self._on_event("moved", event)


class FileMonitorCollector(BaseCollector):
    name = "file_monitor"
    source = "file_monitor"

    def run(self) -> None:
        paths = self.config.get("watch_paths", _DEFAULT_PATHS)
        handler = _Handler(self._handle_event)
        observer = Observer()

        watched_any = False
        for raw_path in paths:
            path = Path(os.path.expanduser(raw_path))
            target = path if path.is_dir() else path.parent
            if not target.exists():
                self.logger.warning("watch path does not exist, skipping: %s", target)
                continue
            recursive = path.is_dir()
            observer.schedule(handler, str(target), recursive=recursive)
            watched_any = True

        if not watched_any:
            raise RuntimeError("no configured watch_paths exist on this host")

        observer.start()
        try:
            self._stop_event.wait()
        finally:
            observer.stop()
            observer.join(timeout=5)

    def _handle_event(self, kind: str, event: FileSystemEvent) -> None:
        event_type = _EVENT_TYPE_MAP[kind]
        path = getattr(event, "dest_path", None) or event.src_path
        severity = Severity.HIGH if any(marker in path for marker in _HIGH_VALUE_MARKERS) else Severity.INFO

        self.emit(
            event_type,
            {
                "path": path,
                "src_path": event.src_path,
                "is_directory": event.is_directory,
            },
            severity=severity,
        )
