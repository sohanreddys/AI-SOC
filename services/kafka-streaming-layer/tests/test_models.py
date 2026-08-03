from __future__ import annotations

from streaming_sdk.models import (
    HEADER_EVENT_ID,
    HEADER_RETRY_COUNT,
    StreamEvent,
    new_event,
)


def test_new_event_assigns_a_fresh_event_id():
    ev = new_event(key="host-1", value={"a": 1})
    assert ev.event_id
    ev2 = new_event(key="host-1", value={"a": 1})
    assert ev.event_id != ev2.event_id


def test_retry_count_defaults_to_zero_and_reads_back_header():
    ev = new_event(key="host-1", value={})
    assert ev.retry_count == 0
    bumped = ev.with_header(HEADER_RETRY_COUNT, "3")
    assert bumped.retry_count == 3
    assert ev.retry_count == 0  # with_header is non-mutating


def test_with_header_preserves_existing_headers():
    ev = new_event(key="host-1", value={})
    ev2 = ev.with_header("x-custom", "value")
    assert ev2.headers[HEADER_EVENT_ID] == ev.headers[HEADER_EVENT_ID]
    assert ev2.headers["x-custom"] == b"value"


def test_serialize_value_round_trips_through_json():
    ev = StreamEvent(key="k", value={"nested": {"a": [1, 2, 3]}})
    import json

    assert json.loads(ev.serialize_value()) == {"nested": {"a": [1, 2, 3]}}


def test_header_list_is_tuple_list_of_str_bytes():
    ev = new_event(key="k", value={})
    for name, value in ev.header_list():
        assert isinstance(name, str)
        assert isinstance(value, bytes)
