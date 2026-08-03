# Two shapes: CollectionWindow is ground truth about *when* something
# happened (produced by collection.py, which knows exactly which attack
# simulation was running and when — see labeling.py for how that becomes
# a per-event label). LabeledEvent is one row of the eventual dataset:
# a normalized event plus everything derived from it (label, features,
# embedding).

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence


@dataclass(frozen=True, slots=True)
class CollectionWindow:
    label: str  # "normal" or an attack technique name, e.g. "port_scan"
    category: str  # "normal" | "attack"
    mitre_technique: str | None
    start_time: str  # ISO 8601, UTC
    end_time: str  # ISO 8601, UTC

    def contains(self, timestamp: str) -> bool:
        return self.start_time <= timestamp <= self.end_time


@dataclass(slots=True)
class LabeledEvent:
    event_id: str
    timestamp: str
    host: str
    source: str
    event_type: str
    severity: str
    description: str
    risk_score: float
    raw: Mapping[str, Any]
    label: str
    category: str
    is_malicious: bool
    features: dict[str, Any] = field(default_factory=dict)
    embedding: Sequence[float] = field(default_factory=tuple)

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "host": self.host,
            "source": self.source,
            "event_type": self.event_type,
            "severity": self.severity,
            "description": self.description,
            "risk_score": self.risk_score,
            "label": self.label,
            "category": self.category,
            "is_malicious": self.is_malicious,
            "features": self.features,
            "embedding": list(self.embedding),
        }

    def to_csv_row(self) -> dict[str, Any]:
        # Deliberately excludes `embedding` (too high-dimensional for a
        # tabular row) and `raw` (unbounded nested shape) — those live in
        # dataset.json and embeddings.npy respectively. A CSV row is
        # exactly what a classical ML model (see ai-engine's classifiers)
        # would train on directly.
        row: dict[str, Any] = {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "host": self.host,
            "label": self.label,
            "category": self.category,
            "is_malicious": self.is_malicious,
        }
        row.update(self.features)
        return row
