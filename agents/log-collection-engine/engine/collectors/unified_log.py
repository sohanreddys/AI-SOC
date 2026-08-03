"""Collects from macOS Unified Logging via the `log stream` CLI.

Design decision — "macOS Unified Logs" and "log stream" are one collector,
not two: Unified Logging is the *subsystem* (the OS-wide structured log
introduced in Sierra, replacing syslog); `log stream` is simply the
supported way to read it live. `log show` reads history, `log stream` tails
it continuously — for 24/7 monitoring only the streaming form matters, so
there is exactly one mechanism here, not two.

Design decision — `--style ndjson`, not the default human-readable format:
ndjson gives one JSON object per line with fields already split out
(subsystem, category, eventMessage, processImagePath, ...). Parsing that is
`json.loads()`; parsing the default columnar text output would mean writing
a fragile regex against Apple's formatting, which has changed across macOS
versions before. This is the single biggest "why" in this file.

Design decision — the predicate is configurable and defaults to excluding
the loudest, lowest-value subsystems (window server, bluetooth chatter).
Unfiltered, `log stream` on a quiet Mac produces on the order of dozens of
lines per second — mostly not security-relevant. A predicate is Apple's own
server-side filter (it runs inside `logd`, not in this process), so a tight
predicate is also a real performance win: fewer lines ever cross the pipe.

Requires: no special entitlement — `log` is a standard CLI tool. Reading
some subsystems' full detail may still require the process to run as an
admin user; unprivileged use returns a redacted `<private>` for some fields,
which is called out in the README rather than silently swallowed here.
"""

from __future__ import annotations

import json

from ..base_collector import BaseCollector
from ..models import EventType, Severity
from ..timestamp_utils import from_unified_log_string
from ..utils.subprocess_stream import stream_subprocess_lines

DEFAULT_PREDICATE = (
    'subsystem != "com.apple.WindowServer" '
    'AND subsystem != "com.apple.bluetooth" '
    'AND subsystem != "com.apple.duetexpertd"'
)


class UnifiedLogCollector(BaseCollector):
    name = "unified_log"
    source = "macos_unified_log"

    def run(self) -> None:
        predicate = self.config.get("predicate", DEFAULT_PREDICATE)
        cmd = ["log", "stream", "--style", "ndjson", "--predicate", predicate]
        for raw_line in stream_subprocess_lines(cmd, self._stop_event, self.logger):
            self._handle_line(raw_line)

    def _handle_line(self, raw_line: str) -> None:
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError:
            # `log stream` occasionally emits a non-JSON preamble line on
            # startup ("Filtering the log data..."); skip rather than crash
            # the whole collector over one cosmetic line.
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
