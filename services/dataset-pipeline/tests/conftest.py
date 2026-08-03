from __future__ import annotations

from dataset_pipeline.models import CollectionWindow, LabeledEvent


def make_window(label: str, category: str, start: str, end: str, mitre: str | None = None) -> CollectionWindow:
    return CollectionWindow(label=label, category=category, mitre_technique=mitre, start_time=start, end_time=end)


def make_event(event_id: str, label: str = "normal", **overrides) -> LabeledEvent:
    defaults = dict(
        event_id=event_id,
        timestamp="2026-01-01T00:00:00+00:00",
        host="h1",
        source="process_monitor",
        event_type="process_start",
        severity="info",
        description="a normal-looking event",
        risk_score=10.0,
        raw={},
        label=label,
        category="normal" if label == "normal" else "attack",
        is_malicious=label != "normal",
        features={
            "risk_score": 10.0, "description_length": 20.0, "hour_of_day": 0.0,
            "has_user": 0.0, "mitre_technique_count": 0.0,
            "severity": "info", "event_type": "process_start", "source": "process_monitor",
        },
    )
    defaults.update(overrides)
    return LabeledEvent(**defaults)
