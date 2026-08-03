"""Watches macOS Diagnostic Reports for new crash logs.

Design decision — why crashes belong in a SOC pipeline at all: a process
crash is frequently the visible side effect of an exploitation *attempt*,
successful or not — memory-corruption bugs (the kind that back real
privilege-escalation and RCE chains) tend to crash the target process before
an attacker gets a working exploit tuned. A `crash_report` event correlated
in time with, say, a suspicious network connection to the same process is a
meaningfully stronger signal than either alone. That's why every event from
this collector defaults to HIGH severity rather than INFO.

Design decision — reuses `watchdog` (the same FSEvents-backed mechanism as
`file_monitor.py`) rather than polling the DiagnosticReports directory: a
new crash report is a discrete file-creation event, exactly what FSEvents is
built to notify on, so there's no reason to poll here either.

Design decision — a short debounce delay before reading a newly-created
report: `ReportCrash` (the macOS crash reporter daemon) creates the `.ips`/
`.crash` file and then writes its contents over the following moments; if
this collector read it on the creation event alone, the header fields it
depends on ("Process:", "Exception Type:", ...) might not be written yet.
Waiting briefly before reading trades a little latency for not silently
reading a half-written file.

Design decision — only the header is parsed, not the full backtrace: the
header (process name, path, identifier, version, crashed thread, exception
type, date/time) is what makes a crash a queryable, correlatable *event*.
The full backtrace is large, mostly boilerplate, and still available in the
raw report file on disk if an analyst needs to open it directly during
incident response — duplicating it into every event would bloat the pipeline
for detail this collector's consumers rarely need.

Requires: `~/Library/Logs/DiagnosticReports` is readable by the owning user
with no special privileges. The system-wide `/Library/Logs/DiagnosticReports`
(crashes from other users' processes and system daemons) requires root —
same LaunchDaemon escalation path noted in file_monitor.py.
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from ..base_collector import BaseCollector
from ..models import EventType, Severity
from ..timestamp_utils import from_crash_report_string, utc_now_iso

_DEFAULT_PATHS = ["~/Library/Logs/DiagnosticReports"]
_CRASH_EXTENSIONS = (".crash", ".ips")

_HEADER_PATTERNS = {
    "process": re.compile(r"^Process:\s*(.+?)\s*\[\d+\]", re.MULTILINE),
    "path": re.compile(r"^Path:\s*(.+)$", re.MULTILINE),
    "identifier": re.compile(r"^Identifier:\s*(.+)$", re.MULTILINE),
    "version": re.compile(r"^Version:\s*(.+)$", re.MULTILINE),
    "crashed_thread": re.compile(r"^Crashed Thread:\s*(.+)$", re.MULTILINE),
    "exception_type": re.compile(r"^Exception Type:\s*(.+)$", re.MULTILINE),
    "date_time": re.compile(r"^Date/Time:\s*(.+)$", re.MULTILINE),
}


class _Handler(FileSystemEventHandler):
    def __init__(self, on_created):
        self._on_created = on_created

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._on_created(event.src_path)


class CrashReportCollector(BaseCollector):
    name = "crash_report"
    source = "crash_report"

    def run(self) -> None:
        paths = self.config.get("watch_paths", _DEFAULT_PATHS)
        settle_seconds = float(self.config.get("settle_seconds", 1.5))

        handler = _Handler(lambda p: self._handle_new_file(p, settle_seconds))
        observer = Observer()

        watched_any = False
        for raw_path in paths:
            target = Path(os.path.expanduser(raw_path))
            if not target.exists():
                self.logger.warning("crash report directory does not exist, skipping: %s", target)
                continue
            observer.schedule(handler, str(target), recursive=False)
            watched_any = True

        if not watched_any:
            raise RuntimeError("no configured DiagnosticReports directory exists on this host")

        observer.start()
        try:
            self._stop_event.wait()
        finally:
            observer.stop()
            observer.join(timeout=5)

    def _handle_new_file(self, path: str, settle_seconds: float) -> None:
        if not path.endswith(_CRASH_EXTENSIONS):
            return
        # Give ReportCrash time to finish writing before we read (see module
        # docstring). This sleep runs on watchdog's own callback thread, not
        # the main collector thread, so it doesn't block other events.
        time.sleep(settle_seconds)
        try:
            text = Path(path).read_text(errors="replace")
        except OSError as exc:
            self.logger.warning("could not read crash report %s: %s", path, exc)
            return

        fields = {}
        for key, pattern in _HEADER_PATTERNS.items():
            match = pattern.search(text)
            fields[key] = match.group(1).strip() if match else None

        date_time = fields.pop("date_time")
        ts_utc = from_crash_report_string(date_time) if date_time else utc_now_iso()

        self.emit(
            EventType.CRASH_REPORT,
            {**fields, "report_path": path},
            severity=Severity.HIGH,
            timestamp_utc=ts_utc,
        )
