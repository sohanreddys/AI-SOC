import json

import pytest

from normalizer.parsers import REGISTRY


def _make(source, event_type, data, severity="info", raw=None, host_id="test-host"):
    return {
        "source": source,
        "event_type": event_type,
        "timestamp_utc": "2026-07-28T10:00:00.000000Z",
        "host_id": host_id,
        "severity": severity,
        "data": data,
        "raw": raw,
        "event_id": "11111111-1111-1111-1111-111111111111",
    }


REQUIRED_FIELDS = {
    "timestamp",
    "host",
    "user",
    "process",
    "event_type",
    "severity",
    "source",
    "description",
    "raw_log",
    "mitre_mapping",
    "risk_score",
}


@pytest.mark.parametrize("source", REGISTRY.keys())
def test_every_registered_source_has_a_normalizer(source):
    normalizer_cls = REGISTRY[source]
    assert normalizer_cls.category  # non-empty


def test_unified_event_has_all_required_fields():
    normalizer = REGISTRY["process_monitor"]()
    event = normalizer.normalize(
        _make(
            "process_monitor",
            "process_start",
            {"pid": 100, "ppid": 1, "name": "curl", "exe": "/usr/bin/curl", "cmdline": ["curl", "http://x"], "username": "sohan"},
        )
    )
    payload = json.loads(event.to_json())
    assert REQUIRED_FIELDS.issubset(payload.keys())
    assert isinstance(payload["mitre_mapping"], list)
    assert isinstance(payload["risk_score"], int)


def test_system_log_normalizer():
    normalizer = REGISTRY["macos_unified_log"]()
    event = normalizer.normalize(
        _make(
            "macos_unified_log",
            "unified_log",
            {"subsystem": "com.apple.something", "process": "loginwindow", "pid": 42, "message": "hello world"},
            raw='{"eventMessage":"hello world"}',
        )
    )
    assert event.source == "system"
    assert "com.apple.something" in event.description
    assert "hello world" in event.description
    assert event.process == {"name": "loginwindow", "pid": 42}
    assert event.raw_log


def test_auth_normalizer_flags_failure_as_brute_force():
    normalizer = REGISTRY["macos_auth_log"]()
    event = normalizer.normalize(
        _make(
            "macos_auth_log",
            "auth_event",
            {"process": "loginwindow", "message": "authentication failed for user bob", "result": "failure"},
            severity="high",
        )
    )
    assert event.source == "authentication"
    assert event.user == "bob"
    assert any(m["technique_id"] == "T1110" for m in event.mitre_mapping)
    assert event.severity in {"high", "critical"}


def test_process_normalizer_start_vs_stop_description():
    normalizer = REGISTRY["process_monitor"]()
    data = {"pid": 1, "ppid": 0, "name": "sleep", "exe": "/bin/sleep", "cmdline": ["sleep", "5"], "username": "sohan"}
    start = normalizer.normalize(_make("process_monitor", "process_start", data))
    stop = normalizer.normalize(_make("process_monitor", "process_stop", data))
    assert "started" in start.description
    assert "stopped" in stop.description
    assert start.user == "sohan"
    assert start.process["pid"] == 1


def test_network_normalizer_describes_open_and_close():
    normalizer = REGISTRY["network_monitor"]()
    data = {"pid": 5, "local_address": "127.0.0.1:1234", "remote_address": "1.2.3.4:443", "status": "ESTABLISHED"}
    opened = normalizer.normalize(_make("network_monitor", "network_connection_open", data))
    assert "opened" in opened.description
    assert opened.source == "network"


def test_wireshark_normalizer_builds_readable_summary():
    normalizer = REGISTRY["tshark"]()
    event = normalizer.normalize(
        _make(
            "tshark",
            "packet_summary",
            {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 5000, "dst_port": 443, "protocol": "TLSv1.3", "frame_len": 66},
        )
    )
    assert event.source == "wireshark"
    assert "TLSv1.3" in event.description
    assert event.process is None


def test_zeek_normalizer_dispatches_by_event_type():
    normalizer = REGISTRY["zeek"]()
    conn = normalizer.normalize(
        _make("zeek", "zeek_conn", {"id": {"orig_h": "10.0.0.1", "orig_p": 5000, "resp_h": "10.0.0.2", "resp_p": 443}, "proto": "tcp"})
    )
    dns = normalizer.normalize(_make("zeek", "zeek_dns", {"query": "evil.xyz", "qtype_name": "A"}))
    assert "conn" in conn.description.lower()
    assert "dns" in dns.description.lower()
    assert any(m["technique_id"] == "T1071.004" for m in dns.mitre_mapping)


def test_file_normalizer_flags_launch_agent_persistence():
    normalizer = REGISTRY["file_monitor"]()
    event = normalizer.normalize(
        _make(
            "file_monitor",
            "file_created",
            {"path": "/Users/x/Library/LaunchAgents/evil.plist", "src_path": "/Users/x/Library/LaunchAgents/evil.plist", "is_directory": False},
            severity="high",
        )
    )
    assert event.source == "file"
    assert any(m["technique_id"] == "T1547.011" for m in event.mitre_mapping)


def test_crash_report_normalizer():
    normalizer = REGISTRY["crash_report"]()
    event = normalizer.normalize(
        _make(
            "crash_report",
            "crash_report",
            {"process": "SomeApp", "path": "/Applications/SomeApp.app", "exception_type": "EXC_BAD_ACCESS", "crashed_thread": "0"},
            severity="high",
        )
    )
    assert event.source == "system"
    assert "SomeApp" in event.description
    assert any(m["technique_id"] == "T1203" for m in event.mitre_mapping)


def test_malformed_data_does_not_raise_and_still_produces_event():
    # cmdline as an int — for_process's `" ".join(cmdline)` raises TypeError
    # on a non-iterable. BaseNormalizer._safe() must catch that and degrade
    # to an empty mitre_mapping instead of losing the whole event.
    normalizer = REGISTRY["process_monitor"]()
    event = normalizer.normalize(
        _make("process_monitor", "process_start", {"pid": 1, "name": "x", "exe": "/bin/x", "cmdline": 12345, "username": "u"})
    )
    assert event.event_type == "process_start"
    assert event.mitre_mapping == []
    assert event.host == "test-host"
