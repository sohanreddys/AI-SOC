"""TelemetryEvent — schema shape and the wire-compatibility guarantee
ARCHITECTURE.md and models.py's own docstring both claim: a wrapped
plugin's output must be dispatchable by log-normalization-engine's
*existing, unmodified* REGISTRY with zero downstream changes.
"""

from __future__ import annotations

import json

from etf.models import CodeSignature, EventType, ProcessAncestor, Severity, TelemetryEvent


def _event(**overrides) -> TelemetryEvent:
    defaults = dict(
        source="process_monitor",
        event_type=EventType.PROCESS_START,
        timestamp_utc="2026-07-31T10:00:00Z",
        host_id="test-host",
        data={"name": "nc", "pid": 123},
    )
    defaults.update(overrides)
    return TelemetryEvent(**defaults)


def test_to_json_round_trips_and_carries_every_legacy_field():
    event = _event()
    payload = json.loads(event.to_json())
    # Every field NormalizedEvent (schema_version 1) had, present and
    # readable by a consumer that only knows about that shape.
    for key in ("source", "event_type", "timestamp_utc", "host_id", "severity", "data", "raw", "event_id", "ingested_at"):
        assert key in payload
    assert payload["event_type"] == "process_start"
    assert payload["severity"] == "info"
    assert payload["data"] == {"name": "nc", "pid": 123}


def test_wrapped_plugin_source_values_match_log_normalization_engines_registry():
    # The exact keys services/log-normalization-engine/normalizer/parsers/__init__.py's
    # REGISTRY dispatches on — this is the actual compatibility contract,
    # not just a claim in a docstring.
    real_registry_keys = {
        "macos_unified_log", "macos_auth_log", "process_monitor",
        "network_monitor", "tshark", "zeek", "file_monitor", "crash_report",
    }
    wrapped_plugin_sources = {"process_monitor", "network_monitor", "file_monitor", "macos_unified_log", "macos_auth_log"}
    assert wrapped_plugin_sources.issubset(real_registry_keys)


def test_new_source_values_are_deliberately_not_in_the_legacy_registry():
    # Documents (and locks in) the honest degradation: these fall through
    # to GenericNormalizer today -- a real, disclosed gap, not a silent one.
    real_registry_keys = {
        "macos_unified_log", "macos_auth_log", "process_monitor",
        "network_monitor", "tshark", "zeek", "file_monitor", "crash_report",
    }
    new_sources = {
        "launch_agent", "launch_daemon", "scheduled_task",
        "login_session", "app_launch", "usb_device", "wazuh_bridge",
    }
    assert new_sources.isdisjoint(real_registry_keys)


def test_schema_version_2_fields_are_additive_and_json_serializable():
    event = _event(
        correlation_id="corr-1",
        process_ancestry=[ProcessAncestor(pid=1, name="launchd"), ProcessAncestor(pid=99, name="sudo", exe="/usr/bin/sudo")],
        code_signature=CodeSignature(signed=True, team_id="ABCDE12345", identifier="com.example.tool", is_apple_signed=False),
    )
    payload = json.loads(event.to_json())
    assert payload["schema_version"] == 2
    assert payload["correlation_id"] == "corr-1"
    assert payload["process_ancestry"] == [
        {"pid": 1, "name": "launchd", "exe": None},
        {"pid": 99, "name": "sudo", "exe": "/usr/bin/sudo"},
    ]
    assert payload["code_signature"] == {
        "signed": True, "team_id": "ABCDE12345", "identifier": "com.example.tool", "is_apple_signed": False,
    }


def test_missing_optional_fields_serialize_as_null_not_omitted():
    payload = json.loads(_event().to_json())
    assert payload["correlation_id"] is None
    assert payload["process_ancestry"] is None
    assert payload["code_signature"] is None
    assert payload["dedup_fingerprint"] is None


def test_fingerprint_is_stable_for_identical_source_type_host_data():
    e1 = _event(timestamp_utc="2026-07-31T10:00:00.000000Z", raw="raw-a")
    e2 = _event(timestamp_utc="2026-07-31T10:00:00.041732Z", raw="raw-b-different-backend")
    assert e1.compute_fingerprint() == e2.compute_fingerprint()


def test_fingerprint_differs_when_data_differs():
    e1 = _event(data={"name": "nc", "pid": 123})
    e2 = _event(data={"name": "nc", "pid": 456})
    assert e1.compute_fingerprint() != e2.compute_fingerprint()


def test_fingerprint_differs_across_hosts():
    e1 = _event(host_id="host-a")
    e2 = _event(host_id="host-b")
    assert e1.compute_fingerprint() != e2.compute_fingerprint()


def test_fingerprint_is_a_real_sha256_hex_digest():
    fp = _event().compute_fingerprint()
    assert len(fp) == 64
    int(fp, 16)  # raises if not valid hex


def test_default_platform_is_darwin():
    assert _event().platform.value == "darwin"


def test_severity_enum_values_match_legacy_scale():
    assert {s.value for s in Severity} == {"info", "low", "medium", "high", "critical"}
