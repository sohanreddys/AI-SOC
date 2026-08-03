# Min-max scaling for numeric features, one-hot for categorical — fit
# exclusively on the training split, then applied unchanged to validation
# and test. Fitting on the full dataset before splitting is a classic
# leakage bug (validation/test statistics would influence the scaling the
# model trains under); fitting per-split independently is a different bug
# (val/test would be scaled inconsistently with what the model learned).
# Both are avoided by construction here: `fit()` only ever sees the
# records the caller passes it, and pipeline.py only ever calls it with
# the train split.
#
# Serializable to JSON so the exact fitted transform can be reapplied
# later — e.g. by ai-engine at inference time — without needing the
# original training data again.

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .features import CATEGORICAL_FEATURES, NUMERIC_FEATURES
from .models import LabeledEvent


@dataclass(slots=True)
class Preprocessor:
    numeric_min: dict[str, float] = field(default_factory=dict)
    numeric_max: dict[str, float] = field(default_factory=dict)
    categorical_vocab: dict[str, list[str]] = field(default_factory=dict)

    def fit(self, train_events: list[LabeledEvent]) -> "Preprocessor":
        for feature in NUMERIC_FEATURES:
            values = [float(e.features.get(feature, 0.0)) for e in train_events]
            self.numeric_min[feature] = min(values) if values else 0.0
            self.numeric_max[feature] = max(values) if values else 1.0
        for feature in CATEGORICAL_FEATURES:
            values = sorted({str(e.features.get(feature, "unknown")) for e in train_events})
            self.categorical_vocab[feature] = values
        return self

    def transform_one(self, event: LabeledEvent) -> dict[str, float]:
        row: dict[str, float] = {}
        for feature in NUMERIC_FEATURES:
            lo = self.numeric_min.get(feature, 0.0)
            hi = self.numeric_max.get(feature, 1.0)
            span = hi - lo
            value = float(event.features.get(feature, 0.0))
            row[feature] = (value - lo) / span if span > 0 else 0.0
        for feature in CATEGORICAL_FEATURES:
            vocab = self.categorical_vocab.get(feature, [])
            value = str(event.features.get(feature, "unknown"))
            for known_value in vocab:
                # A category present in val/test but never seen in train
                # gets an all-zero one-hot row -- an honest "unknown to
                # the model," not a crash and not silently folded into an
                # existing category.
                row[f"{feature}={known_value}"] = 1.0 if value == known_value else 0.0
        return row

    def transform(self, events: list[LabeledEvent]) -> list[dict[str, float]]:
        return [self.transform_one(event) for event in events]

    def to_dict(self) -> dict[str, Any]:
        return {
            "numeric_min": self.numeric_min,
            "numeric_max": self.numeric_max,
            "categorical_vocab": self.categorical_vocab,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Preprocessor":
        return cls(
            numeric_min=dict(data["numeric_min"]),
            numeric_max=dict(data["numeric_max"]),
            categorical_vocab={k: list(v) for k, v in data["categorical_vocab"].items()},
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2))

    @classmethod
    def load(cls, path: Path) -> "Preprocessor":
        return cls.from_dict(json.loads(path.read_text()))
