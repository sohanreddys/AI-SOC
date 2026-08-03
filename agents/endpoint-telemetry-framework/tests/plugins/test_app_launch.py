from __future__ import annotations

import json

from etf.models import EventType
from etf.plugins.app_launch import AppLaunchPlugin


def test_source_and_manifest():
    assert AppLaunchPlugin.manifest.source == "app_launch"


def test_handle_line_emits_app_launch_event():
    events = []
    plugin = AppLaunchPlugin(config={}, emit=events.append, host_id="h1")
    line = json.dumps({
        "eventMessage": "LSApplicationWorkspace launched com.apple.Safari",
        "processImagePath": "/System/Applications/Safari.app/Contents/MacOS/Safari",
        "processID": 555,
        "timestamp": "2026-07-31 10:00:00.000000-0700",
    })
    plugin._handle_line(line)

    assert len(events) == 1
    event = events[0]
    assert event.event_type == EventType.APP_LAUNCH
    assert event.source == "app_launch"
    assert event.data["pid"] == 555
    assert event.timestamp_utc is not None


def test_handle_line_skips_malformed_json():
    events = []
    plugin = AppLaunchPlugin(config={}, emit=events.append, host_id="h1")
    plugin._handle_line("not json")
    assert events == []
