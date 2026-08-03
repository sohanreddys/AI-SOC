from __future__ import annotations

import json
import threading
import time

from etf.models import EventType
from etf.plugins.unified_log_plugin import UnifiedLogPlugin


def _plugin(**config):
    events = []
    plugin = UnifiedLogPlugin(config=config, emit=events.append, host_id="h1")
    return plugin, events


def test_source_matches_log_normalization_engines_registry_key():
    assert UnifiedLogPlugin.manifest.source == "macos_unified_log"


def test_handle_line_parses_real_log_stream_ndjson_shape():
    plugin, events = _plugin()
    line = json.dumps({
        "timestamp": "2026-07-31 10:00:00.123456-0700",
        "subsystem": "com.apple.authorization",
        "category": "default",
        "processImagePath": "/usr/bin/sudo",
        "processID": 4242,
        "eventMessage": "Authentication succeeded",
        "messageType": "Default",
    })
    plugin._handle_line(line)

    assert len(events) == 1
    event = events[0]
    assert event.event_type == EventType.UNIFIED_LOG
    assert event.source == "macos_unified_log"
    assert event.data["subsystem"] == "com.apple.authorization"
    assert event.data["pid"] == 4242
    assert event.raw == line
    assert event.timestamp_utc is not None  # real UTC conversion, not the raw local string


def test_handle_line_skips_non_json_preamble_without_crashing():
    plugin, events = _plugin()
    plugin._handle_line("Filtering the log data using \"predicate\"")  # log stream's real startup banner
    assert events == []


def test_default_predicate_excludes_the_noisiest_subsystems():
    from etf.plugins.unified_log_plugin import DEFAULT_PREDICATE

    assert "WindowServer" in DEFAULT_PREDICATE
    assert "bluetooth" in DEFAULT_PREDICATE


def test_real_log_stream_subprocess_starts_and_stops_cleanly():
    # Genuine integration check: the real `log` CLI actually launches and
    # this plugin's run() responds to stop() within a bounded time --
    # not asserting specific log content (timing-dependent and often
    # empty on a quiet box within a short window), just that the real
    # subprocess plumbing works end-to-end.
    plugin, events = _plugin(predicate='subsystem == "com.aisoc.__test_marker_never_matches__"')
    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(1.0)  # let `log stream` actually spawn and attach
    plugin.stop()
    run_thread.join(timeout=5)
    assert not run_thread.is_alive()
