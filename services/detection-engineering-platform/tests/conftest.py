from __future__ import annotations

import datetime

import pytest


@pytest.fixture
def base_time():
    return datetime.datetime(2026, 8, 1, 3, 0, 0)


def make_event(base, seconds_offset, **fields):
    event = {
        "event_id": fields.pop("event_id", f"e-{seconds_offset}"),
        "host": fields.pop("host", "h1"),
        "timestamp": (base + datetime.timedelta(seconds=seconds_offset)).isoformat() + "Z",
    }
    event.update(fields)
    return event


@pytest.fixture
def make_ev(base_time):
    def _make(seconds_offset, **fields):
        return make_event(base_time, seconds_offset, **fields)

    return _make
