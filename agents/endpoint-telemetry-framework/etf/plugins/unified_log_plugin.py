"""unified_log_plugin — wraps log-collection-engine's proven unified_log.py
(`log stream --style ndjson`) behind CollectorPlugin.

Design decision — `source = "macos_unified_log"`, unchanged: same wire-
compatibility mechanism as process_exec.py (see models.py's docstring).

Design decision — the predicate stays server-side (evaluated inside
`logd`, not in this process): a tight predicate is both a relevance
filter and a real performance win, since filtered-out lines never cross
the pipe at all — see the original collector's own docstring on why an
unfiltered `log stream` produces dozens of lines/second on a quiet Mac.
"""

from __future__ import annotations

import json

from ..models import EventType, Severity
from ..plugin_base import CollectorPlugin, PluginManifest
from ..utils.subprocess_stream import stream_subprocess_lines
from ..utils.timestamp_utils import from_unified_log_string

_MANIFEST = PluginManifest(
    name="unified_log",
    source="macos_unified_log",
    supported_platforms=frozenset({"darwin"}),
    requires_privilege=False,
    requires_esf=False,
    description="macOS Unified Logging, streamed via `log stream --style ndjson`.",
)

DEFAULT_PREDICATE = (
    'subsystem != "com.apple.WindowServer" '
    'AND subsystem != "com.apple.bluetooth" '
    'AND subsystem != "com.apple.duetexpertd"'
)


class UnifiedLogPlugin(CollectorPlugin):
    manifest = _MANIFEST

    def run(self) -> None:
        predicate = self.config.get("predicate", DEFAULT_PREDICATE)
        cmd = ["log", "stream", "--style", "ndjson", "--predicate", predicate]
        for raw_line in stream_subprocess_lines(cmd, lambda: self.should_stop, self.logger):
            self._handle_line(raw_line)

    def _handle_line(self, raw_line: str) -> None:
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError:
            # `log stream` occasionally emits a non-JSON preamble line on
            # startup ("Filtering the log data..."); skip rather than
            # crash the whole plugin over one cosmetic line.
            self.logger.debug("skipping non-JSON unified log line: %s", raw_line[:120])
            return

        timestamp = record.get("timestamp")
        ts_utc = from_unified_log_string(timestamp) if timestamp else None

        self.emit(
            EventType.UNIFIED_LOG,
            {
                "subsystem": record.get("subsystem"),
                "category": record.get("category"),
                "process": record.get("processImagePath"),
                "pid": record.get("processID"),
                "message": record.get("eventMessage"),
                "message_type": record.get("messageType"),
            },
            severity=Severity.INFO,
            raw=raw_line,
            timestamp_utc=ts_utc,
        )
