"""`UEBAEngine`: the orchestrator that wires every other module together
into one event-driven pipeline: raw event -> per-entity feature
contributions -> tumbling-window aggregation -> (on window close) z-score
against that entity's own baseline -> Isolation Forest anomaly score ->
detectors -> composite score -> persisted.

Design decision — z-scores and Isolation Forest score are computed
*before* the baseline is updated with this window's values: a window
should be judged against what "normal" looked like walking in, not
against a baseline that already includes this same window's numbers.
Baseline update happens strictly after scoring, per feature, per closed
window.
"""

from __future__ import annotations

import itertools
import time
from collections.abc import Iterable
from pathlib import Path

from .baseline import DEFAULT_ALPHA, update_baseline, z_score
from .features import extract_contributions
from .field_resolver import event_epoch
from .isolation_forest import EntityAnomalyModel
from .models import EntityScore, EntityType, FeatureBaseline
from .scoring import score_entity
from .store import UEBAStore
from .window import WindowAggregator


class UEBAEngine:
    def __init__(
        self, store: UEBAStore, models_dir: str | Path, *,
        window_seconds: float = 300.0, alpha: float = DEFAULT_ALPHA,
    ) -> None:
        self.store = store
        self.models_dir = Path(models_dir)
        self.window_seconds = window_seconds
        self.alpha = alpha
        self._aggregators: dict[EntityType, WindowAggregator] = {
            entity_type: WindowAggregator(entity_type, window_seconds) for entity_type in EntityType
        }
        self._models: dict[EntityType, EntityAnomalyModel] = {}
        self._baseline_cache: dict[tuple[EntityType, str], dict[str, FeatureBaseline]] = {}

    def load_models(self) -> None:
        for entity_type in EntityType:
            path = self.models_dir / f"{entity_type.value}.joblib"
            if path.exists():
                self._models[entity_type] = EntityAnomalyModel.load(path)

    def train_isolation_forest(self, entity_type: EntityType, feature_windows: list[dict[str, float]]) -> None:
        model = EntityAnomalyModel(entity_type)
        model.fit(feature_windows)
        model.save(self.models_dir / f"{entity_type.value}.joblib")
        self._models[entity_type] = model

    def ingest_event(self, event: dict, now: float | None = None) -> list[EntityScore]:
        """The live path: extracts this event's per-entity contributions,
        folds them into the running windows, and for any window that
        closes as a result, scores and persists it. Most events close no
        window at all (an empty list); an event that happens to land past
        several entities' window boundaries at once can close more than
        one."""
        resolved_now = now if now is not None else (event_epoch(event) or time.time())
        event_id = str(event.get("event_id", ""))
        contributions = extract_contributions(event)
        self._record_relationships(contributions, resolved_now)
        scores: list[EntityScore] = []
        for contribution in contributions:
            closed = self._aggregators[contribution.entity_type].observe(contribution, resolved_now, event_id)
            if closed is not None:
                scores.append(self._score_and_persist(closed.entity_type, closed.entity_id, closed.features))
        return scores

    def _record_relationships(self, contributions: list, seen_at: float) -> None:
        """One event's contributions name every entity that event touched
        at once (a `process_start` names the acting HOST, USER, PROCESS,
        APPLICATION, and DEVICE together) -- real, direct co-occurrence
        evidence for the entity graph, persisted immediately rather than
        waiting for a window to close (a relationship is a fact about
        this one event, not something that needs aggregating first)."""
        entities = {(c.entity_type, c.entity_id) for c in contributions}
        if len(entities) < 2:
            return
        for (type_a, id_a), (type_b, id_b) in itertools.combinations(sorted(entities), 2):
            self.store.save_relationship(type_a, id_a, type_b, id_b, seen_at=seen_at)

    def flush(self) -> list[EntityScore]:
        """Force-closes every open window across every entity type --
        used at shutdown so a quiet entity's partial window still gets
        one final scored observation instead of silently vanishing."""
        scores: list[EntityScore] = []
        for aggregator in self._aggregators.values():
            for feature_vector in aggregator.flush_all():
                scores.append(self._score_and_persist(feature_vector.entity_type, feature_vector.entity_id, feature_vector.features))
        return scores

    def collect_training_windows(self, events: Iterable[dict]) -> dict[EntityType, list[dict[str, float]]]:
        """Offline path for `main.py train`: replays a historical event
        log through a *fresh* set of aggregators (never the engine's live
        ones, so a training pass never perturbs live baselines/scores)
        and returns each entity type's closed windows as plain feature
        dicts -- the Isolation Forest is trained per entity *type*, so
        which specific entity a window came from doesn't matter for
        fitting, only the feature values do."""
        aggregators = {entity_type: WindowAggregator(entity_type, self.window_seconds) for entity_type in EntityType}
        windows: dict[EntityType, list[dict[str, float]]] = {entity_type: [] for entity_type in EntityType}
        for event in events:
            resolved_now = event_epoch(event) or time.time()
            event_id = str(event.get("event_id", ""))
            for contribution in extract_contributions(event):
                closed = aggregators[contribution.entity_type].observe(contribution, resolved_now, event_id)
                if closed is not None:
                    windows[closed.entity_type].append(closed.features)
        for aggregator in aggregators.values():
            for feature_vector in aggregator.flush_all():
                windows[feature_vector.entity_type].append(feature_vector.features)
        return windows

    def _get_baselines(self, entity_type: EntityType, entity_id: str) -> dict[str, FeatureBaseline]:
        key = (entity_type, entity_id)
        cached = self._baseline_cache.get(key)
        if cached is None:
            cached = self.store.load_baselines(entity_type, entity_id)
            self._baseline_cache[key] = cached
        return cached

    def _score_and_persist(self, entity_type: EntityType, entity_id: str, features: dict[str, float]) -> EntityScore:
        baselines = self._get_baselines(entity_type, entity_id)

        z_scores = {name: z_score(value, baselines.get(name, FeatureBaseline())) for name, value in features.items()}

        isolation_forest_score = None
        model = self._models.get(entity_type)
        if model is not None and model.is_fitted:
            isolation_forest_score, _ = model.score(features)

        entity_score = score_entity(entity_type, entity_id, features, z_scores, isolation_forest_score)
        self.store.save_score(entity_score)

        for name, value in features.items():
            updated = update_baseline(baselines.get(name, FeatureBaseline()), value, alpha=self.alpha)
            baselines[name] = updated
            self.store.save_baseline(entity_type, entity_id, name, updated)

        return entity_score
