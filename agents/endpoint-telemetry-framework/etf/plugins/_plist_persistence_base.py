"""Shared plist-watching logic for launch_agent.py and launch_daemon.py.

Design decision — a shared base, not two copies of the same ~40 lines:
the two plugins differ only in which paths they watch, their privilege
requirement, and which EventType they emit — everything about *how* a
plist write is turned into a `program_path` PersistenceDetector can key
on is identical. Private module (leading underscore, not registered in
registry.py itself) — it is not a plugin on its own.

Design decision — real `plistlib` parsing, not a stub: launchd job plists
declare their target executable via either a `Program` key (a single
path) or a `ProgramArguments` array (argv[0] is the executable) --
handled here for real, with a graceful "unparseable, but the write itself
is still reported" fallback (an honestly incomplete record, never a
crashed collector) for a malformed or binary-format plist this parser
can't read.
"""

from __future__ import annotations

import os
import plistlib
from pathlib import Path
from typing import Any

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from ..models import EventType, Severity
from ..plugin_base import CollectorPlugin, PluginError


def _extract_program_path(plist: dict[str, Any]) -> str | None:
    program = plist.get("Program")
    if isinstance(program, str) and program:
        return program
    args = plist.get("ProgramArguments")
    if isinstance(args, list) and args and isinstance(args[0], str):
        return args[0]
    return None


class _PlistEventHandler(FileSystemEventHandler):
    def __init__(self, on_event) -> None:
        self._on_event = on_event

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory and event.src_path.endswith(".plist"):
            self._on_event("write", event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory and event.src_path.endswith(".plist"):
            self._on_event("write", event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory and event.src_path.endswith(".plist"):
            self._on_event("remove", event.src_path)


class PlistPersistenceWatchPlugin(CollectorPlugin):
    """Not directly instantiated -- launch_agent.py/launch_daemon.py each
    subclass this and set `manifest`, `default_paths`,
    `write_event_type`, `remove_event_type`."""

    default_paths: list[str] = []
    write_event_type: EventType
    remove_event_type: EventType

    def run(self) -> None:
        paths = self.config.get("watch_paths", self.default_paths)
        handler = _PlistEventHandler(self._handle_plist_event)
        observer = Observer()

        watched_any = False
        for raw_path in paths:
            target = Path(os.path.expanduser(raw_path))
            if not target.exists():
                self.logger.warning("watch path does not exist, skipping: %s", target)
                continue
            observer.schedule(handler, str(target), recursive=False)
            watched_any = True

        if not watched_any:
            raise PluginError(f"none of {paths} exist on this host")

        observer.start()
        try:
            self._stop_event.wait()
        finally:
            observer.stop()
            observer.join(timeout=5)

    def _handle_plist_event(self, kind: str, path: str) -> None:
        if kind == "remove":
            self.emit(self.remove_event_type, {"path": path}, severity=Severity.MEDIUM)
            return

        program_path = None
        label = None
        try:
            with open(path, "rb") as fh:
                plist = plistlib.load(fh)
            program_path = _extract_program_path(plist)
            label = plist.get("Label")
        except (plistlib.InvalidFileException, OSError, ValueError):
            # A real, expected case: the write event can fire before the
            # writer has finished (a partial/incomplete plist on disk at
            # read time), or the file could be a genuinely malformed
            # plist. Report the write itself -- an honestly incomplete
            # record (no program_path, so PersistenceDetector simply
            # won't match it to anything) rather than a crashed plugin.
            self.logger.debug("could not parse plist at %s (may be a partial write)", path)

        self.emit(
            self.write_event_type,
            {"path": path, "program_path": program_path, "label": label},
            severity=Severity.HIGH,  # persistence locations are always elevated -- see file_activity.py's same reasoning
        )
