"""FeatureStoreClient — what every consumer (a detection rule, a model
at inference time, a training pipeline building a dataset) actually
imports. Wraps `online_store`/`offline_store` behind entity/feature-name
calls so a caller never constructs a Redis key or writes a point-in-time
SQL query themselves.

Design decision — `get_training_dataframe()` is the one method this
whole service exists to make possible: a training pipeline needs, for
every (entity, label_timestamp) pair in its training set, the feature
values *as they were at that exact timestamp* -- not today's values.
Getting this wrong (accidentally joining today's feature values against
a historical label) is the single most common way a feature store
silently leaks future information into a model, materially inflating
offline accuracy in a way that doesn't reproduce in production. This
method makes the correct join the *only* thing calling it can do --
every row it returns is already point-in-time correct by construction
(each cell is independently resolved via `OfflineFeatureStore.get_as_of()`,
see that module's own docstring on why that's leak-proof by design, not
just by convention).
"""

from __future__ import annotations

from dataclasses import dataclass

from .config import load_settings
from .models import EntityType
from .offline_store import OfflineFeatureStore
from .online_store import OnlineFeatureStore
from .registry import get_definition


@dataclass
class TrainingRow:
    entity_id: str
    as_of: float
    features: dict[str, float | None]


class FeatureStoreClient:
    def __init__(self, online_store: OnlineFeatureStore | None = None, offline_store: OfflineFeatureStore | None = None) -> None:
        settings = load_settings()
        self.online_store = online_store or OnlineFeatureStore(settings.redis)
        self.offline_store = offline_store or OfflineFeatureStore(settings.offline)

    def get_online_features(
        self, entity_type: EntityType, entity_id: str, feature_names: list[str], window_names: list[str] | None = None
    ) -> dict[str, float | None]:
        """One feature vector for one entity, resolved against the
        *latest registered version* of each named feature -- the
        inference-time / live-scoring path, where "give me the current
        answer" is what's wanted, not a specific historical version."""
        specs: list[tuple[str, int, str]] = []
        for name in feature_names:
            definition = get_definition(name)
            windows = window_names if window_names else [w.name for w in definition.windows]
            for window_name in windows:
                if any(w.name == window_name for w in definition.windows):
                    specs.append((name, definition.version, window_name))

        raw = self.online_store.read_many(entity_type, entity_id, specs)
        return {key: (fv.value if fv else None) for key, fv in raw.items()}

    def get_historical_feature(
        self,
        entity_type: EntityType,
        entity_id: str,
        feature_name: str,
        window_name: str,
        as_of: float,
        version: int | None = None,
    ) -> float | None:
        """One feature, one entity, as of one exact historical moment --
        the atomic operation `get_training_dataframe()` is built from."""
        definition = get_definition(feature_name, version)
        result = self.offline_store.get_as_of(
            entity_type, entity_id, feature_name, definition.version, window_name, as_of=as_of
        )
        return result.value if result else None

    def get_training_dataframe(
        self,
        entity_type: EntityType,
        entity_ids: list[str],
        as_of_timestamps: list[float],
        feature_names: list[str],
        window_name: str,
    ) -> list[TrainingRow]:
        """`entity_ids` and `as_of_timestamps` are parallel lists (row i
        is "entity_ids[i] as of as_of_timestamps[i]") -- the same shape
        a labeled training set naturally has (one row per historical
        incident/event, each with its own entity and its own point in
        time). Every cell is resolved independently via `get_as_of()`,
        so no single query can accidentally pull a later value across
        rows.
        """
        if len(entity_ids) != len(as_of_timestamps):
            raise ValueError("entity_ids and as_of_timestamps must be the same length")

        rows: list[TrainingRow] = []
        for entity_id, as_of in zip(entity_ids, as_of_timestamps):
            features = {
                name: self.get_historical_feature(entity_type, entity_id, name, window_name, as_of)
                for name in feature_names
            }
            rows.append(TrainingRow(entity_id=entity_id, as_of=as_of, features=features))
        return rows

    def close(self) -> None:
        self.offline_store.close()
