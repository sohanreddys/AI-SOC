"""app_launch — GUI application launches via the launchservices subsystem.

Design decision — a distinct signal from process_exec.py, not a
duplicate of it: process_exec sees every process on the host (shells,
daemons, helpers, GUI apps alike) via psutil/ESF; this plugin sees
specifically what macOS's Launch Services considers a user-initiated
*application* launch (double-clicked in Finder, opened from Dock/
Spotlight/`open`) via Unified Logging's own dedicated subsystem for
exactly that. The two are complementary — an app_launch event with no
corresponding suspicious process_exec would be routine; a process_exec
with no corresponding app_launch is itself a mild signal (something
started a binary without going through Launch Services at all, e.g. a
shell `exec` or a persistence mechanism) — a useful contrast for
UEBA-style baselining (see docs/FUTURE_SCOPE.md §8), not something a
single collector could represent by itself.
"""

from __future__ import annotations

import json

from ..models import EventType, Severity
from ..plugin_base import CollectorPlugin, PluginManifest
from ..utils.subprocess_stream import stream_subprocess_lines
from ..utils.timestamp_utils import from_unified_log_string

_MANIFEST = PluginManifest(
    name="app_launch",
    source="app_launch",
    supported_platforms=frozenset({"darwin"}),
    requires_privilege=False,
    requires_esf=False,
    description="GUI application launches via the com.apple.launchservices subsystem.",
)

PREDICATE = 'subsystem == "com.apple.launchservices"'


class AppLaunchPlugin(CollectorPlugin):
    manifest = _MANIFEST

    def run(self) -> None:
        predicate = self.config.get("predicate", PREDICATE)
        cmd = ["log", "stream", "--style", "ndjson", "--predicate", predicate]
        for raw_line in stream_subprocess_lines(cmd, lambda: self.should_stop, self.logger):
            self._handle_line(raw_line)

    def _handle_line(self, raw_line: str) -> None:
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError:
            self.logger.debug("skipping non-JSON app launch line: %s", raw_line[:120])
            return

        timestamp = record.get("timestamp")
        ts_utc = from_unified_log_string(timestamp) if timestamp else None

        self.emit(
            EventType.APP_LAUNCH,
            {
                "process": record.get("processImagePath"),
                "pid": record.get("processID"),
                "message": record.get("eventMessage"),
            },
            severity=Severity.INFO,
            raw=raw_line,
            timestamp_utc=ts_utc,
        )
