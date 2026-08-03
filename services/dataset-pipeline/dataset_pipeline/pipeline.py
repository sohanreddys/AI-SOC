# The whole dataset-generation flow in one place, in order: label ->
# extract features -> embed -> stratified split -> fit preprocessing on
# train only -> export every artifact per split. Each stage is its own
# tested module (labeling.py, features.py, embeddings.py, splitting.py,
# preprocessing.py, export.py); this is only the composition.

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from .config import DatasetPipelineConfig
from .embeddings import Embedder, event_text
from .export import write_embeddings, write_json, write_records_csv
from .features import extract_features
from .labeling import label_events
from .models import CollectionWindow, LabeledEvent
from .preprocessing import Preprocessor
from .splitting import stratified_split

logger = logging.getLogger(__name__)


def load_normalized_events(path: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    if not path.exists():
        logger.warning("normalized events file not found: %s", path)
        return events
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                logger.warning("skipping malformed JSON line in %s", path)
    return events


class DatasetPipeline:
    def __init__(self, config: DatasetPipelineConfig) -> None:
        self._config = config

    def build(self, raw_events: list[dict[str, Any]], windows: list[CollectionWindow]) -> dict[str, Any]:
        labeled = label_events(raw_events, windows)
        logger.info("%d/%d events fell inside a known window and were labeled", len(labeled), len(raw_events))

        for event in labeled:
            event.features = extract_features(event.raw)

        logger.info("generating embeddings with %s", self._config.embedding_model)
        embedder = Embedder(self._config.embedding_model)
        vectors = embedder.embed([event_text(event.raw) for event in labeled])
        for event, vector in zip(labeled, vectors):
            event.embedding = vector

        train, val, test = stratified_split(
            labeled,
            train_ratio=self._config.train_ratio,
            val_ratio=self._config.val_ratio,
            test_ratio=self._config.test_ratio,
            seed=self._config.random_seed,
        )
        logger.info("split: train=%d val=%d test=%d", len(train), len(val), len(test))

        preprocessor = Preprocessor().fit(train)
        preprocessor.save(self._config.output_dir / "preprocessor.json")

        splits = {"train": train, "val": val, "test": test}
        for split_name, split_events in splits.items():
            self._export_split(split_name, split_events, preprocessor)

        summary = self._build_summary(splits, embedder.dimension)
        summary_path = self._config.output_dir / "summary.json"
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_text(json.dumps(summary, indent=2))
        logger.info("wrote dataset summary to %s", summary_path)
        return summary

    def _export_split(self, split_name: str, events: list[LabeledEvent], preprocessor: Preprocessor) -> None:
        out = self._config.output_dir
        write_json(events, out / f"{split_name}.json")
        write_records_csv([event.to_csv_row() for event in events], out / f"{split_name}.csv")

        processed_rows = []
        for event, processed in zip(events, preprocessor.transform(events)):
            processed_rows.append(
                {"event_id": event.event_id, "label": event.label, "category": event.category,
                 "is_malicious": event.is_malicious, **processed}
            )
        write_records_csv(processed_rows, out / f"{split_name}_processed.csv")

        write_embeddings(events, out / f"{split_name}_embeddings.npy", out / f"{split_name}_embeddings_index.csv")
        logger.info("exported %s split (%d events) to %s", split_name, len(events), out)

    def _build_summary(self, splits: dict[str, list[LabeledEvent]], embedding_dim: int) -> dict[str, Any]:
        def label_counts(events: list[LabeledEvent]) -> dict[str, int]:
            counts: dict[str, int] = {}
            for event in events:
                counts[event.label] = counts.get(event.label, 0) + 1
            return counts

        return {
            "total_events": sum(len(events) for events in splits.values()),
            "embedding_dimension": embedding_dim,
            "embedding_model": self._config.embedding_model,
            "splits": {
                name: {"count": len(events), "label_counts": label_counts(events)}
                for name, events in splits.items()
            },
        }
