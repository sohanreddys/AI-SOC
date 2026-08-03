"""login_session — session open/close events, distinct from auth_log.py's
broader authorization-event scope.

Design decision — a separate plugin from auth_log, not a shared one:
auth_log.py answers "did an authentication attempt succeed or fail"
(one-shot, per attempt); this plugin answers "is there an active login
session, and when did it start/end" (session-scoped, via loginwindow and
com.apple.sessionagent specifically) -- a materially different signal a
UEBA-style baseline (see docs/FUTURE_SCOPE.md §8) would consume
differently. Folding them into one plugin would force one predicate and
one classification scheme to serve two different questions.
"""

from __future__ import annotations

import json
import re

from ..models import EventType, Severity
from ..plugin_base import CollectorPlugin, PluginManifest
from ..utils.subprocess_stream import stream_subprocess_lines
from ..utils.timestamp_utils import from_unified_log_string

_MANIFEST = PluginManifest(
    name="login_session",
    source="login_session",
    supported_platforms=frozenset({"darwin"}),
    requires_privilege=False,
    requires_esf=False,
    description="Login session open/close via loginwindow and com.apple.sessionagent.",
)

PREDICATE = (
    'process == "loginwindow" '
    'OR subsystem == "com.apple.sessionagent"'
)

_OPEN_PATTERN = re.compile(r"\b(session start|logged in|login window.*dismiss|user session)\b", re.IGNORECASE)
_CLOSE_PATTERN = re.compile(r"\b(session end|logged out|log ?out|session close)\b", re.IGNORECASE)


class LoginSessionPlugin(CollectorPlugin):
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
            self.logger.debug("skipping non-JSON login session line: %s", raw_line[:120])
            return

        message = record.get("eventMessage", "") or ""
        event_type = self._classify(message)
        if event_type is None:
            return  # not a session open/close line -- most loginwindow/sessionagent traffic is routine chatter

        timestamp = record.get("timestamp")
        ts_utc = from_unified_log_string(timestamp) if timestamp else None

        self.emit(
            event_type,
            {"process": record.get("processImagePath"), "subsystem": record.get("subsystem"), "message": message},
            severity=Severity.MEDIUM if event_type == EventType.LOGIN_SESSION_OPEN else Severity.INFO,
            raw=raw_line,
            timestamp_utc=ts_utc,
        )

    @staticmethod
    def _classify(message: str) -> EventType | None:
        if _OPEN_PATTERN.search(message):
            return EventType.LOGIN_SESSION_OPEN
        if _CLOSE_PATTERN.search(message):
            return EventType.LOGIN_SESSION_CLOSE
        return None
