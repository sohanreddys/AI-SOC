from ueba_engine.features import _app_bundle_for, extract_contributions
from ueba_engine.models import EntityType


def _contribs_by_type(event):
    return {c.entity_type: c for c in extract_contributions(event)}


def test_app_bundle_for_extracts_bundle_name():
    assert _app_bundle_for("/Applications/zoom.us.app/Contents/MacOS/zoom") == "zoom.us.app"
    assert _app_bundle_for("/usr/bin/curl") is None
    assert _app_bundle_for(None) is None


def test_process_start_contributes_to_host_user_process_application_device():
    event = {
        "event_id": "e1", "timestamp": "2026-08-02T14:00:00Z", "source": "process", "event_type": "process_start",
        "host": "wksta-1", "user": "alice",
        "process": {"name": "curl", "exe": "/usr/bin/curl", "cmdline": ["curl", "https://example.com"], "ppid": 100},
    }
    by_type = _contribs_by_type(event)
    assert set(by_type) == {EntityType.HOST, EntityType.DEVICE, EntityType.USER, EntityType.PROCESS, EntityType.APPLICATION}

    assert by_type[EntityType.HOST].entity_id == "wksta-1"
    assert by_type[EntityType.HOST].counters["process_exec_count"] == 1.0
    assert by_type[EntityType.HOST].set_additions["distinct_process_names"] == "curl"

    assert by_type[EntityType.USER].entity_id == "alice"
    assert by_type[EntityType.USER].counters["process_exec_count"] == 1.0
    assert by_type[EntityType.USER].set_additions["distinct_hosts_accessed"] == "wksta-1"

    assert by_type[EntityType.PROCESS].entity_id == "curl"
    assert by_type[EntityType.PROCESS].set_additions["distinct_users"] == "alice"
    assert by_type[EntityType.PROCESS].set_additions["distinct_parent_processes"] == "100"

    # no .app bundle resolvable for /usr/bin/curl -- falls back to the process name
    assert by_type[EntityType.APPLICATION].entity_id == "curl"


def test_app_bundle_application_id_differs_from_process_name():
    event = {
        "event_id": "e2", "timestamp": "2026-08-02T14:00:00Z", "source": "process", "event_type": "process_start",
        "host": "wksta-1", "user": "alice",
        "process": {"name": "zoom", "exe": "/Applications/zoom.us.app/Contents/MacOS/zoom", "cmdline": ["zoom"], "ppid": 5},
    }
    by_type = _contribs_by_type(event)
    assert by_type[EntityType.PROCESS].entity_id == "zoom"
    assert by_type[EntityType.APPLICATION].entity_id == "zoom.us.app"
    assert by_type[EntityType.APPLICATION].set_additions["distinct_process_names"] == "zoom"


def test_login_failure_contributes_only_expected_counters():
    event = {
        "event_id": "e3", "timestamp": "2026-08-02T02:00:00Z", "source": "authentication",
        "event_type": "login_failed", "host": "srv-1", "user": "bob",
    }
    by_type = _contribs_by_type(event)
    assert by_type[EntityType.USER].counters["login_failure_count"] == 1.0
    assert by_type[EntityType.USER].counters["off_hours_event_count"] == 1.0  # 02:00 is off-hours
    assert "login_count" not in by_type[EntityType.USER].counters
    # a failed login is not a successful login -- DEVICE's login_count must not increment either
    assert "login_count" not in by_type[EntityType.DEVICE].counters
    assert by_type[EntityType.DEVICE].counters["total_event_count"] == 1.0


def test_privilege_escalation_marker_detected_in_cmdline():
    event = {
        "event_id": "e4", "timestamp": "2026-08-02T14:00:00Z", "source": "process", "event_type": "process_start",
        "host": "srv-1", "user": "bob",
        "process": {"name": "bash", "exe": "/bin/bash", "cmdline": ["sudo", "cat", "/etc/shadow"], "ppid": 1},
    }
    by_type = _contribs_by_type(event)
    assert by_type[EntityType.USER].counters["privesc_attempt_count"] == 1.0


def test_network_connection_open_contributes_to_network_destination():
    event = {
        "event_id": "e5", "timestamp": "2026-08-02T14:00:00Z", "source": "network", "event_type": "connection_open",
        "host": "wksta-1", "user": "alice", "process": {"name": "curl"},
        "raw_log": '{"remote_address": "93.184.216.34:443", "dst_port": 443}',
    }
    by_type = _contribs_by_type(event)
    dest = by_type[EntityType.NETWORK_DESTINATION]
    assert dest.entity_id == "93.184.216.34"
    assert dest.counters["connection_count"] == 1.0
    assert dest.set_additions["distinct_source_hosts"] == "wksta-1"
    assert dest.set_additions["distinct_source_users"] == "alice"


def test_event_missing_host_and_user_produces_no_contributions():
    event = {"event_id": "e6", "timestamp": "2026-08-02T14:00:00Z", "source": "process", "event_type": "process_start", "process": {}}
    assert extract_contributions(event) == []


def test_malformed_event_does_not_raise():
    assert extract_contributions({}) == []
    assert extract_contributions({"process": None}) == []
