# Three artifact shapes per split, matching what each consumer actually
# wants: dataset.json (everything, including the raw feature values and
# the full nested raw event — for inspection/debugging), dataset.csv (raw
# features in tabular form — human-readable), dataset_processed.csv (the
# scaled/one-hot feature matrix a classical ML model trains on directly —
# see ai-engine's classifiers for exactly this kind of input). Embeddings
# get their own .npy matrix rather than a CSV column, since a 384-
# dimensional float vector per row is not something CSV represents
# sanely — plus an index CSV mapping matrix row -> event_id/label so the
# .npy file is addressable without re-deriving row order.

from __future__ import annotations

import json
from pathlib import Path
from typing import Sequence

import numpy as np
import pandas as pd

from .models import LabeledEvent


def write_json(events: Sequence[LabeledEvent], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        json.dump([event.to_json_dict() for event in events], f, indent=2)


def write_records_csv(rows: Sequence[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(list(rows)).to_csv(path, index=False)


def write_embeddings(events: Sequence[LabeledEvent], npy_path: Path, index_path: Path) -> None:
    npy_path.parent.mkdir(parents=True, exist_ok=True)
    if events:
        matrix = np.array([list(event.embedding) for event in events], dtype=np.float32)
    else:
        matrix = np.zeros((0, 0), dtype=np.float32)
    np.save(npy_path, matrix)

    index_rows = [
        {"row": i, "event_id": event.event_id, "label": event.label, "category": event.category}
        for i, event in enumerate(events)
    ]
    write_records_csv(index_rows, index_path)
