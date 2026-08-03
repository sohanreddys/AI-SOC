from __future__ import annotations

from dataset_pipeline.labeling import label_event, label_events

from .conftest import make_window

NORMAL_WINDOW = make_window("normal", "normal", "2026-01-01T00:00:00+00:00", "2026-01-01T00:01:00+00:00")
ATTACK_WINDOW = make_window(
    "port_scan", "attack", "2026-01-01T00:01:00+00:00", "2026-01-01T00:02:00+00:00", mitre="T1046"
)
WINDOWS = [NORMAL_WINDOW, ATTACK_WINDOW]


def test_event_inside_normal_window_is_labeled_normal():
    event = {"event_id": "e1", "timestamp": "2026-01-01T00:00:30+00:00", "host": "h1"}
    labeled = label_event(event, WINDOWS)
    assert labeled is not None
    assert labeled.label == "normal"
    assert labeled.category == "normal"
    assert labeled.is_malicious is False


def test_event_inside_attack_window_is_labeled_with_attack_type():
    event = {"event_id": "e2", "timestamp": "2026-01-01T00:01:30+00:00", "host": "h1"}
    labeled = label_event(event, WINDOWS)
    assert labeled is not None
    assert labeled.label == "port_scan"
    assert labeled.category == "attack"
    assert labeled.is_malicious is True


def test_event_outside_every_window_is_dropped():
    event = {"event_id": "e3", "timestamp": "2026-01-01T05:00:00+00:00", "host": "h1"}
    assert label_event(event, WINDOWS) is None


def test_event_with_no_timestamp_is_dropped():
    assert label_event({"event_id": "e4"}, WINDOWS) is None


def test_label_events_filters_out_unlabeled_and_preserves_order():
    events = [
        {"event_id": "e1", "timestamp": "2026-01-01T00:00:10+00:00"},
        {"event_id": "e2", "timestamp": "2026-01-01T05:00:00+00:00"},  # dropped
        {"event_id": "e3", "timestamp": "2026-01-01T00:01:10+00:00"},
    ]
    labeled = label_events(events, WINDOWS)
    assert [e.event_id for e in labeled] == ["e1", "e3"]


def test_overlapping_windows_prefer_the_most_recently_started():
    early = make_window("normal", "normal", "2026-01-01T00:00:00+00:00", "2026-01-01T00:10:00+00:00")
    late = make_window("reverse_shell", "attack", "2026-01-01T00:05:00+00:00", "2026-01-01T00:06:00+00:00")
    event = {"event_id": "e1", "timestamp": "2026-01-01T00:05:30+00:00"}
    labeled = label_event(event, [early, late])
    assert labeled.label == "reverse_shell"


def test_raw_event_is_preserved_on_the_labeled_record():
    event = {"event_id": "e1", "timestamp": "2026-01-01T00:00:10+00:00", "custom_field": "xyz"}
    labeled = label_event(event, WINDOWS)
    assert labeled.raw["custom_field"] == "xyz"
