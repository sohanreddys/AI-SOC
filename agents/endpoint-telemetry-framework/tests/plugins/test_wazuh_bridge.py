from __future__ import annotations

import json
import threading
import time

from etf.models import EventType, Severity
from etf.plugins.wazuh_bridge import WazuhBridgePlugin, extract_mitre, wazuh_level_to_severity


def _plugin():
    events = []
    return WazuhBridgePlugin(config={}, emit=events.append, host_id="h1"), events


def test_source_and_manifest():
    assert WazuhBridgePlugin.manifest.source == "wazuh_alert"


def test_wazuh_level_to_severity_bands():
    assert wazuh_level_to_severity(0) == Severity.INFO
    assert wazuh_level_to_severity(3) == Severity.LOW
    assert wazuh_level_to_severity(6) == Severity.MEDIUM
    assert wazuh_level_to_severity(9) == Severity.HIGH
    assert wazuh_level_to_severity(12) == Severity.CRITICAL
    assert wazuh_level_to_severity(15) == Severity.CRITICAL


def test_extract_mitre_passes_through_when_present():
    rule = {"mitre": {"id": ["T1110"], "tactic": ["Credential Access"]}}
    assert extract_mitre(rule) == {"id": ["T1110"], "tactic": ["Credential Access"]}


def test_extract_mitre_returns_empty_dict_when_absent():
    assert extract_mitre({}) == {}


def test_handle_line_emits_wazuh_alert_event():
    plugin, events = _plugin()
    line = json.dumps({
        "timestamp": "2026-07-31T10:00:00.123+0000",
        "rule": {
            "id": "5710",
            "level": 10,
            "description": "sshd: brute force attempt",
            "groups": ["authentication_failed"],
            "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]},
        },
        "agent": {"id": "001", "name": "web01"},
        "location": "/var/log/auth.log",
        "full_log": "Failed password for root from 10.0.0.5",
    })
    plugin._handle_line(line)

    assert len(events) == 1
    event = events[0]
    assert event.source == "wazuh_alert"
    assert event.event_type == EventType.WAZUH_ALERT
    assert event.severity == Severity.HIGH
    assert event.data["rule_id"] == "5710"
    assert event.data["mitre"]["id"] == ["T1110"]
    assert event.data["agent_name"] == "web01"
    assert event.timestamp_utc is not None


def test_handle_line_defaults_to_info_when_level_missing():
    plugin, events = _plugin()
    plugin._handle_line(json.dumps({"rule": {"description": "no level field"}}))
    assert events[0].severity == Severity.INFO


def test_handle_line_skips_malformed_json():
    plugin, events = _plugin()
    plugin._handle_line("not json")
    assert events == []


def test_handle_line_skips_blank_line():
    plugin, events = _plugin()
    plugin._handle_line("   ")
    assert events == []


def test_run_tails_a_real_alerts_file(tmp_path):
    # End-to-end against a real file on disk through the real FileTailer,
    # not a mock -- matches this project's established live-testing
    # standard for every other tailing/streaming plugin.
    alerts_path = tmp_path / "alerts.json"
    alerts_path.write_text("")

    plugin = WazuhBridgePlugin(
        config={"alerts_path": str(alerts_path), "poll_interval_seconds": 0.05},
        emit=(events := []).append,
        host_id="h1",
    )

    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.2)  # let the tailer establish its from_start=False position

    alert = json.dumps({
        "timestamp": "2026-07-31T10:00:00.123+0000",
        "rule": {"id": "100", "level": 7, "description": "test alert"},
        "agent": {"id": "001", "name": "host1"},
    })
    with open(alerts_path, "a") as fh:
        fh.write(alert + "\n")

    deadline = time.time() + 3
    while not events and time.time() < deadline:
        time.sleep(0.05)

    plugin.stop()
    run_thread.join(timeout=2)

    assert len(events) == 1
    assert events[0].data["rule_id"] == "100"
    assert events[0].severity == Severity.MEDIUM
