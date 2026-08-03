"""Authentication / authorization events, also sourced from Unified Logging.

Design decision — why this is a *separate* collector from `unified_log.py`
rather than a filter applied downstream: three reasons.

1. Different predicate, targeted rather than broad — this one asks `logd`
   for exactly the authentication/authorization/loginwindow/sudo subsystems.
   Filtering server-side (in `logd`, via the predicate) instead of client-side
   (reading everything and discarding most of it here) means the low-value
   firehose from `unified_log.py` never has to carry auth events too.
2. Independent operational control — an analyst may want broad OS log
   noise off but authentication monitoring always on (or vice versa during
   triage). That's a per-collector `enabled` flag in collectors.yaml, which
   only works if they're actually separate collectors.
3. Different default severity policy — a failed authentication is exactly
   the kind of single-event signal a brute-force or credential-stuffing
   detection rule keys off; it deserves elevated severity at collection
   time, not three joins downstream to figure out it mattered.
"""

from __future__ import annotations

import json
import re

from ..base_collector import BaseCollector
from ..models import EventType, Severity
from ..timestamp_utils import from_unified_log_string
from ..utils.subprocess_stream import stream_subprocess_lines

# Design decision — no free-text `eventMessage CONTAINS "authentication"`
# clause: an earlier version of this predicate had one, and it meant ANY
# process on the host — not just loginwindow/sudo/opendirectoryd, or
# anything claiming the auth subsystems — could inject a matching event
# just by calling `logger("authentication failed for user admin")` or
# `os_log()` with that text. Downstream, `_classify_result()` trusts that
# message text as fact, and threat-detection-engine's credential-attack
# and lateral-movement detectors trust THIS collector's "result" field as
# ground truth. An attacker with nothing more than unprivileged code
# execution on the monitored host — exactly the access level this
# pipeline exists to detect — could forge arbitrary brute-force or
# successful-login narratives with zero privilege required, undermining
# the pipeline's core premise (that its own telemetry is trustworthy once
# a host is compromised). See docs/ENTERPRISE_SECURITY_REVIEW.md §2.1.
#
# Restricting to subsystem/process match instead raises the bar
# significantly (the event now has to come from a process actually named
# loginwindow/sudo/opendirectoryd, or claiming one of the two Apple auth
# subsystems) but is not a complete guarantee — Unified Logging's
# `subsystem` value is a caller-supplied string, not cryptographically
# bound to code-signing identity, so a sufficiently privileged attacker
# who can execute arbitrary code could in principle create a custom
# OSLog object claiming the same subsystem string. That residual risk
# requires a much higher privilege bar than the free-text clause did
# (creating and calling a spoofed OSLog handle, vs. any process calling
# the standard `logger` CLI) and is judged an acceptable, honestly
# documented tradeoff at the collection layer; closing it fully would
# require macOS log provenance features beyond this collector's scope.
AUTH_PREDICATE = (
    'subsystem == "com.apple.authorization" '
    'OR subsystem == "com.apple.authentication" '
    'OR process == "loginwindow" '
    'OR process == "sudo" '
    'OR process == "opendirectoryd"'
)

_FAILURE_PATTERN = re.compile(r"\b(fail|failed|denied|incorrect|invalid)\b", re.IGNORECASE)
_SUCCESS_PATTERN = re.compile(r"\b(success|succeeded|granted|authenticated)\b", re.IGNORECASE)


class AuthLogCollector(BaseCollector):
    name = "auth_log"
    source = "macos_auth_log"

    def run(self) -> None:
        predicate = self.config.get("predicate", AUTH_PREDICATE)
        cmd = ["log", "stream", "--style", "ndjson", "--predicate", predicate]
        for raw_line in stream_subprocess_lines(cmd, self._stop_event, self.logger):
            self._handle_line(raw_line)

    def _handle_line(self, raw_line: str) -> None:
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError:
            self.logger.debug("skipping non-JSON auth log line: %s", raw_line[:120])
            return

        message = record.get("eventMessage", "") or ""
        result = self._classify_result(message)
        severity = Severity.HIGH if result == "failure" else Severity.INFO

        timestamp = record.get("timestamp")
        ts_utc = from_unified_log_string(timestamp) if timestamp else None

        self.emit(
            EventType.AUTH_EVENT,
            {
                "process": record.get("processImagePath"),
                "subsystem": record.get("subsystem"),
                "message": message,
                "result": result,
            },
            severity=severity,
            raw=raw_line,
            timestamp_utc=ts_utc,
        )

    @staticmethod
    def _classify_result(message: str) -> str:
        if _FAILURE_PATTERN.search(message):
            return "failure"
        if _SUCCESS_PATTERN.search(message):
            return "success"
        return "unknown"
