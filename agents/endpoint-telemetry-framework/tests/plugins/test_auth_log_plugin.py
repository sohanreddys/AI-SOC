from __future__ import annotations

import json

from etf.models import EventType, Severity
from etf.plugins.auth_log_plugin import AUTH_PREDICATE, AuthLogPlugin


def _plugin():
    events = []
    return AuthLogPlugin(config={}, emit=events.append, host_id="h1"), events


def test_source_matches_log_normalization_engines_registry_key():
    assert AuthLogPlugin.manifest.source == "macos_auth_log"


def test_predicate_has_no_free_text_message_clause():
    # See docs/ENTERPRISE_SECURITY_REVIEW.md §2.1 -- this exact clause let
    # any unprivileged process forge an auth event.
    assert "eventMessage CONTAINS" not in AUTH_PREDICATE


def test_predicate_still_restricts_to_known_auth_subsystems_and_processes():
    assert 'subsystem == "com.apple.authorization"' in AUTH_PREDICATE
    assert 'process == "sudo"' in AUTH_PREDICATE
    assert 'process == "opendirectoryd"' in AUTH_PREDICATE


def test_classify_result_detects_failure_and_success():
    assert AuthLogPlugin._classify_result("Authentication failed for user admin") == "failure"
    assert AuthLogPlugin._classify_result("Authentication succeeded") == "success"
    assert AuthLogPlugin._classify_result("routine sudo session opened") == "unknown"


def test_handle_line_emits_high_severity_on_failure():
    plugin, events = _plugin()
    line = json.dumps({
        "eventMessage": "Authentication failed for user admin",
        "processImagePath": "/usr/bin/sudo",
        "subsystem": "com.apple.authorization",
        "timestamp": "2026-07-31 10:00:00.000000-0700",
    })
    plugin._handle_line(line)

    assert len(events) == 1
    event = events[0]
    assert event.source == "macos_auth_log"
    assert event.event_type == EventType.AUTH_EVENT
    assert event.severity == Severity.HIGH
    assert event.data["result"] == "failure"


def test_handle_line_skips_malformed_json():
    plugin, events = _plugin()
    plugin._handle_line("not json")
    assert events == []
