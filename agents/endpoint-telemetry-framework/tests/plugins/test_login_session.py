from __future__ import annotations

import json

from etf.models import EventType
from etf.plugins.login_session import LoginSessionPlugin


def _plugin():
    events = []
    return LoginSessionPlugin(config={}, emit=events.append, host_id="h1"), events


def test_source_and_manifest():
    assert LoginSessionPlugin.manifest.source == "login_session"


def test_classify_detects_session_open():
    assert LoginSessionPlugin._classify("User session start for sohan") == EventType.LOGIN_SESSION_OPEN


def test_classify_detects_session_close():
    assert LoginSessionPlugin._classify("session end requested") == EventType.LOGIN_SESSION_CLOSE


def test_classify_returns_none_for_unrelated_chatter():
    assert LoginSessionPlugin._classify("routine loginwindow heartbeat") is None


def test_handle_line_emits_on_session_open():
    plugin, events = _plugin()
    line = json.dumps({
        "eventMessage": "session start for user sohan",
        "processImagePath": "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow",
        "subsystem": "",
        "timestamp": "2026-07-31 10:00:00.000000-0700",
    })
    plugin._handle_line(line)
    assert len(events) == 1
    assert events[0].event_type == EventType.LOGIN_SESSION_OPEN
    assert events[0].source == "login_session"


def test_handle_line_emits_nothing_for_routine_chatter():
    plugin, events = _plugin()
    line = json.dumps({"eventMessage": "routine loginwindow heartbeat", "timestamp": "2026-07-31 10:00:00.000000-0700"})
    plugin._handle_line(line)
    assert events == []


def test_handle_line_skips_malformed_json():
    plugin, events = _plugin()
    plugin._handle_line("not json")
    assert events == []
