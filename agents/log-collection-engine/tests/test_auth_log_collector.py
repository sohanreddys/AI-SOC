"""Tests for AuthLogCollector — added alongside the enterprise security
review (docs/ENTERPRISE_SECURITY_REVIEW.md §2.1), which found the previous
AUTH_PREDICATE let any unprivileged process on the host forge an
authentication event just by logging a message containing the word
"authentication." This collector had no test coverage at all before this
fix — both the predicate's actual content and the message-classification
logic are pure, easily testable functions, and deserve direct coverage
now that they carry real security weight (threat-detection-engine's
credential-attack and lateral-movement detectors trust this collector's
output as ground truth).
"""

from __future__ import annotations

import json

from engine.collectors.auth_log import AUTH_PREDICATE, AuthLogCollector
from engine.models import EventType, Severity


def _collector() -> tuple[AuthLogCollector, list]:
    emitted: list = []
    collector = AuthLogCollector(config={}, emit=emitted.append, host_id="test-host")
    return collector, emitted


# -- AUTH_PREDICATE itself: the actual enforcement point --


def test_predicate_has_no_free_text_message_clause():
    # This is the exact clause that let any process forge an auth event
    # by logging a message containing the word "authentication," with no
    # restriction on which process or subsystem emitted it.
    assert "eventMessage CONTAINS" not in AUTH_PREDICATE


def test_predicate_still_restricts_to_known_auth_subsystems_and_processes():
    # Confirms the fix narrows the predicate rather than breaking auth
    # monitoring entirely.
    assert 'subsystem == "com.apple.authorization"' in AUTH_PREDICATE
    assert 'subsystem == "com.apple.authentication"' in AUTH_PREDICATE
    assert 'process == "loginwindow"' in AUTH_PREDICATE
    assert 'process == "sudo"' in AUTH_PREDICATE
    assert 'process == "opendirectoryd"' in AUTH_PREDICATE


# -- _classify_result: message-content classification (still needed for
# events that DO pass the predicate) --


def test_classify_result_detects_failure_keywords():
    assert AuthLogCollector._classify_result("Authentication failed for user admin") == "failure"
    assert AuthLogCollector._classify_result("access denied") == "failure"
    assert AuthLogCollector._classify_result("incorrect password") == "failure"


def test_classify_result_detects_success_keywords():
    assert AuthLogCollector._classify_result("Authentication succeeded") == "success"
    assert AuthLogCollector._classify_result("access granted") == "success"


def test_classify_result_defaults_to_unknown():
    assert AuthLogCollector._classify_result("routine sudo session opened") == "unknown"


# -- _handle_line: end-to-end for one already-matched log line --


def test_handle_line_emits_high_severity_on_failure():
    collector, emitted = _collector()
    line = json.dumps({
        "eventMessage": "Authentication failed for user admin",
        "processImagePath": "/usr/bin/sudo",
        "subsystem": "com.apple.authorization",
        "timestamp": "2026-07-31 10:00:00.000000-0700",
    })
    collector._handle_line(line)

    assert len(emitted) == 1
    event = emitted[0]
    assert event.event_type == EventType.AUTH_EVENT
    assert event.severity == Severity.HIGH
    assert event.data["result"] == "failure"


def test_handle_line_emits_info_severity_on_success():
    collector, emitted = _collector()
    line = json.dumps({
        "eventMessage": "Authentication succeeded",
        "processImagePath": "/usr/bin/sudo",
        "subsystem": "com.apple.authorization",
        "timestamp": "2026-07-31 10:00:00.000000-0700",
    })
    collector._handle_line(line)

    assert emitted[0].severity == Severity.INFO
    assert emitted[0].data["result"] == "success"


def test_handle_line_skips_malformed_json():
    collector, emitted = _collector()
    collector._handle_line("not valid json at all")
    assert emitted == []
