from __future__ import annotations

import json

from explainable_ai.detection_lookup import find_detection, find_detection_and_event, find_normalized_event


def _write_jsonl(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as fh:
        for record in records:
            fh.write(json.dumps(record) + "\n")


def test_find_detection_returns_matching_record(tmp_path):
    path = tmp_path / "detections.jsonl"
    _write_jsonl(path, [{"detection_id": "det-1"}, {"detection_id": "det-2"}])
    assert find_detection(path, "det-2") == {"detection_id": "det-2"}


def test_find_detection_returns_none_for_missing_id(tmp_path):
    path = tmp_path / "detections.jsonl"
    _write_jsonl(path, [{"detection_id": "det-1"}])
    assert find_detection(path, "nonexistent") is None


def test_find_detection_returns_none_when_file_missing(tmp_path):
    assert find_detection(tmp_path / "does_not_exist.jsonl", "det-1") is None


def test_find_detection_skips_malformed_lines(tmp_path):
    path = tmp_path / "detections.jsonl"
    path.write_text('not json\n{"detection_id": "det-1"}\n')
    assert find_detection(path, "det-1") == {"detection_id": "det-1"}


def test_find_detection_and_event_joins_via_evidence(tmp_path):
    detections_path = tmp_path / "detections.jsonl"
    normalized_path = tmp_path / "normalized_events.jsonl"
    _write_jsonl(detections_path, [{"detection_id": "det-1", "evidence": [{"event_id": "evt-1"}]}])
    _write_jsonl(normalized_path, [{"event_id": "evt-1", "source": "file"}])

    detection, event = find_detection_and_event(detections_path, normalized_path, "det-1")
    assert detection["detection_id"] == "det-1"
    assert event == {"event_id": "evt-1", "source": "file"}


def test_find_detection_and_event_no_evidence_returns_none_event(tmp_path):
    detections_path = tmp_path / "detections.jsonl"
    normalized_path = tmp_path / "normalized_events.jsonl"
    _write_jsonl(detections_path, [{"detection_id": "det-1", "evidence": []}])
    _write_jsonl(normalized_path, [])

    detection, event = find_detection_and_event(detections_path, normalized_path, "det-1")
    assert detection is not None
    assert event is None


def test_find_detection_and_event_unknown_detection_returns_none_none(tmp_path):
    detections_path = tmp_path / "detections.jsonl"
    normalized_path = tmp_path / "normalized_events.jsonl"
    _write_jsonl(detections_path, [])
    _write_jsonl(normalized_path, [])

    detection, event = find_detection_and_event(detections_path, normalized_path, "nonexistent")
    assert detection is None
    assert event is None
