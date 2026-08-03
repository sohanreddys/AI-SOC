from __future__ import annotations

from streaming_sdk.adapters.detection_stage import make_process_fn
from streaming_sdk.adapters.normalizer_stage import make_process_fn as make_norm_fn
from streaming_sdk.models import new_event


def test_real_detection_engine_flags_launchagents_write_via_persist_001():
    norm_fn = make_norm_fn()
    raw = new_event(
        key="host-1",
        value={
            "source": "file_monitor",
            "event_type": "file_created",
            "timestamp_utc": "2026-07-31T12:00:00.000000Z",
            "host_id": "host-1",
            "severity": "medium",
            "data": {"path": "/Users/sohan/Library/LaunchAgents/com.evil.persist.plist"},
        },
    )
    normalized = norm_fn(raw)
    normalized_event = new_event(key="host-1", value=normalized.output_value)

    det_fn = make_process_fn()
    result = det_fn(normalized_event)

    assert result.kind == "ok"
    detections = result.output_value["detections"]
    assert any(d["rule_id"] == "PERSIST-001" for d in detections)
    technique_ids = {m["technique_id"] for d in detections for m in d["mitre_mapping"]}
    assert "T1547.011" in technique_ids


def test_benign_event_with_no_matching_rule_or_behavior_is_skipped():
    det_fn = make_process_fn()
    benign = new_event(
        key="host-1",
        value={
            "timestamp": "2026-07-31T12:00:00.000000Z",
            "host": "host-1",
            "user": None,
            "process": {"name": "Finder"},
            "event_type": "app_launch",
            "severity": "info",
            "source": "app_launch",
            "description": "Finder launched",
            "raw_log": "{}",
            "mitre_mapping": [],
            "risk_score": 0,
        },
    )
    result = det_fn(benign)
    assert result.kind == "skip"
