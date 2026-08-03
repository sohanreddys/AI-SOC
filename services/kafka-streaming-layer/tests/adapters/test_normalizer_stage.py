from __future__ import annotations

from streaming_sdk.adapters.normalizer_stage import make_process_fn
from streaming_sdk.models import new_event


def test_real_normalizer_dispatches_auth_log_and_maps_mitre():
    process_fn = make_process_fn()
    raw = new_event(
        key="host-1",
        value={
            "source": "macos_auth_log",
            "event_type": "auth_event",
            "timestamp_utc": "2026-07-31T12:00:00.000000Z",
            "host_id": "host-1",
            "severity": "high",
            "data": {
                "process": "sudo",
                "subsystem": "com.apple.authorization",
                "message": "Authentication failed for user admin",
                "result": "failure",
            },
        },
    )

    result = process_fn(raw)

    assert result.kind == "ok"
    assert result.output_value["source"] == "authentication"
    assert result.output_value["user"] == "admin"
    technique_ids = {m["technique_id"] for m in result.output_value["mitre_mapping"]}
    assert "T1110" in technique_ids


def test_unrecognized_source_falls_back_to_generic_normalizer_not_a_crash():
    process_fn = make_process_fn()
    raw = new_event(
        key="host-1",
        value={"source": "some_unknown_future_source", "event_type": "x", "host_id": "host-1", "data": {}},
    )

    result = process_fn(raw)

    assert result.kind == "ok"
    assert result.output_value is not None
