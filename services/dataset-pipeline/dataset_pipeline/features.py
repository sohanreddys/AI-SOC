# A compact, representative feature set — not a reimplementation of
# ai-engine's full FEATURE_SCHEMA (services/ai-engine/ai_engine/
# features.py), which is scoped to live inference off a rolling window.
# This module's job is a flat, exportable row per event suitable for a
# static training dataset (features.py's output becomes exactly the
# numeric columns preprocessing.py scales and export.py writes to CSV).

from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

NUMERIC_FEATURES = (
    "risk_score",
    "description_length",
    "hour_of_day",
    "has_user",
    "mitre_technique_count",
)
CATEGORICAL_FEATURES = ("severity", "event_type", "source")
FEATURE_NAMES = NUMERIC_FEATURES + CATEGORICAL_FEATURES


def _hour_of_day(timestamp: str) -> int:
    try:
        return datetime.fromisoformat(timestamp).hour
    except ValueError:
        return 0


def extract_features(event: Mapping[str, Any]) -> dict[str, Any]:
    description = str(event.get("description", ""))
    mitre_mapping = event.get("mitre_mapping") or []
    return {
        "risk_score": float(event.get("risk_score", 0.0) or 0.0),
        "description_length": float(len(description)),
        "hour_of_day": float(_hour_of_day(str(event.get("timestamp", "")))),
        "has_user": 1.0 if event.get("user") else 0.0,
        "mitre_technique_count": float(len(mitre_mapping)),
        "severity": str(event.get("severity", "info")),
        "event_type": str(event.get("event_type", "unknown")),
        "source": str(event.get("source", "unknown")),
    }
