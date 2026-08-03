from __future__ import annotations

from .conftest import make_event, make_window


def test_collection_window_contains_is_inclusive_of_boundaries():
    window = make_window("normal", "normal", "2026-01-01T00:00:00+00:00", "2026-01-01T00:01:00+00:00")
    assert window.contains("2026-01-01T00:00:00+00:00")
    assert window.contains("2026-01-01T00:01:00+00:00")
    assert window.contains("2026-01-01T00:00:30+00:00")
    assert not window.contains("2026-01-01T00:01:01+00:00")


def test_to_json_dict_includes_embedding_as_list():
    event = make_event("e1", embedding=(1.0, 2.0))
    data = event.to_json_dict()
    assert data["embedding"] == [1.0, 2.0]
    assert data["event_id"] == "e1"


def test_to_csv_row_excludes_raw_and_embedding_but_includes_features():
    event = make_event("e1", embedding=(1.0, 2.0), raw={"nested": {"a": 1}})
    row = event.to_csv_row()
    assert "raw" not in row
    assert "embedding" not in row
    assert row["risk_score"] == event.features["risk_score"]
