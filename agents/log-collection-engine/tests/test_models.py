import json

from engine.models import EventType, NormalizedEvent, Severity


def test_to_json_round_trips_enums_as_plain_strings():
    event = NormalizedEvent(
        source="unit_test",
        event_type=EventType.PROCESS_START,
        timestamp_utc="2026-07-28T10:00:00.000000Z",
        host_id="test-host",
        severity=Severity.HIGH,
        data={"pid": 123, "name": "curl"},
    )
    payload = json.loads(event.to_json())

    assert payload["event_type"] == "process_start"
    assert payload["severity"] == "high"
    assert payload["host_id"] == "test-host"
    assert payload["data"]["pid"] == 123
    assert "event_id" in payload
    assert "ingested_at" in payload


def test_each_event_gets_a_unique_id():
    make = lambda: NormalizedEvent(
        source="s", event_type=EventType.FILE_CREATED, timestamp_utc="x", host_id="h"
    )
    a, b = make(), make()
    assert a.event_id != b.event_id
