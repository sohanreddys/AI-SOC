"""auth_log_plugin — wraps log-collection-engine's auth_log.py behind
CollectorPlugin.

Design decision — `source = "macos_auth_log"`, unchanged: same wire-
compatibility mechanism as process_exec.py (see models.py's docstring).

Design decision — the trust-boundary hardening already applied to the
original collector (see docs/ENTERPRISE_SECURITY_REVIEW.md §2.1) is
carried forward unchanged, not re-introduced as a regression: AUTH_PREDICATE
here has no free-text `eventMessage CONTAINS "authentication"` clause. An
earlier version of that predicate let any unprivileged process on the
host forge an authentication event just by logging a message containing
the word "authentication" -- restricting to real auth subsystems/
processes closes that (see the original fix's comment for the full
reasoning and its documented residual-risk caveat, reproduced below).
"""

from __future__ import annotations

import json
import re

from ..models import EventType, Severity
from ..plugin_base import CollectorPlugin, PluginManifest
from ..utils.subprocess_stream import stream_subprocess_lines
from ..utils.timestamp_utils import from_unified_log_string

_MANIFEST = PluginManifest(
    name="auth_log",
    source="macos_auth_log",
    supported_platforms=frozenset({"darwin"}),
    requires_privilege=False,
    requires_esf=False,
    description="Authentication/authorization events via `log stream`, restricted to real auth subsystems/processes.",
)

# No free-text `eventMessage CONTAINS "authentication"` clause -- see this
# module's docstring and docs/ENTERPRISE_SECURITY_REVIEW.md §2.1 for why.
# Subsystem values are caller-supplied strings, not cryptographically
# bound to code-signing identity, so this raises the forgery bar
# significantly (a process must actually be named loginwindow/sudo/
# opendirectoryd, or claim one of the two Apple auth subsystems) without
# being a complete guarantee -- an honestly documented tradeoff, not a
# claimed-complete fix.
AUTH_PREDICATE = (
    'subsystem == "com.apple.authorization" '
    'OR subsystem == "com.apple.authentication" '
    'OR process == "loginwindow" '
    'OR process == "sudo" '
    'OR process == "opendirectoryd"'
)

_FAILURE_PATTERN = re.compile(r"\b(fail|failed|denied|incorrect|invalid)\b", re.IGNORECASE)
_SUCCESS_PATTERN = re.compile(r"\b(success|succeeded|granted|authenticated)\b", re.IGNORECASE)


class AuthLogPlugin(CollectorPlugin):
    manifest = _MANIFEST

    def run(self) -> None:
        predicate = self.config.get("predicate", AUTH_PREDICATE)
        cmd = ["log", "stream", "--style", "ndjson", "--predicate", predicate]
        for raw_line in stream_subprocess_lines(cmd, lambda: self.should_stop, self.logger):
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
