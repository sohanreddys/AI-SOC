"""OnlineFeatureStore -- Redis-backed, millisecond-latency serving for
"give me this entity's current feature values right now" (a detection
rule or a live model scoring an event as it arrives).

Design decision — Redis, the same technology already core
infrastructure in this project (`docker-compose.yml`'s `redis` service,
already used for `soc-dashboard-api`'s pub/sub fan-out), not a new
dependency: an online feature store's entire job is sub-millisecond
key-value reads under write-heavy load, which is exactly Redis's
designed use case -- reaching for a second in-memory store here would
just be operating two of the same kind of thing.

Design decision — a TTL on every write, not an unbounded key: a feature
value with no TTL that stops being updated (the pipeline crashes, an
entity goes quiet) would serve an arbitrarily stale answer forever with
no signal to the caller that it's stale. Expiring the key means a
caller either gets a genuinely recent value or a clean "not found" --
never a silently-ancient one. The TTL passed in is the window's own
duration (see pipeline.py) plus headroom, not a fixed constant, since a
7-day window's value is meaningfully "current" for longer than a
5-minute window's.
"""

from __future__ import annotations

import json
import logging

import redis

from .config import RedisSettings, load_settings
from .models import EntityType, FeatureValue

logger = logging.getLogger("feature_store.online_store")


class OnlineFeatureStore:
    def __init__(self, settings: RedisSettings | None = None, client: redis.Redis | None = None) -> None:
        settings = settings or load_settings().redis
        self._client = client or redis.Redis(host=settings.host, port=settings.port, db=settings.db, decode_responses=True)

    def write(self, value: FeatureValue, ttl_seconds: int | None = None) -> None:
        payload = json.dumps(
            {
                "value": value.value,
                "event_count": value.event_count,
                "as_of": value.as_of,
                "computed_at": value.computed_at,
            }
        )
        if ttl_seconds:
            self._client.set(value.redis_key(), payload, ex=ttl_seconds)
        else:
            self._client.set(value.redis_key(), payload)

    def read(
        self, entity_type: EntityType, entity_id: str, feature_name: str, feature_version: int, window_name: str
    ) -> FeatureValue | None:
        key = f"fs:{entity_type.value}:{entity_id}:{feature_name}:v{feature_version}:{window_name}"
        raw = self._client.get(key)
        if raw is None:
            return None
        data = json.loads(raw)
        return FeatureValue(
            entity_type=entity_type,
            entity_id=entity_id,
            feature_name=feature_name,
            feature_version=feature_version,
            window_name=window_name,
            value=data["value"],
            event_count=data["event_count"],
            as_of=data["as_of"],
            computed_at=data["computed_at"],
        )

    def read_many(
        self, entity_type: EntityType, entity_id: str, feature_specs: list[tuple[str, int, str]]
    ) -> dict[str, FeatureValue | None]:
        """Batch read -- one Redis round trip (MGET) for an entire
        feature vector, not one round trip per feature. `feature_specs`
        is a list of (feature_name, feature_version, window_name);
        returns a dict keyed by `"{feature_name}:{window_name}"` so a
        caller requesting the same feature across multiple windows gets
        distinguishable results back.
        """
        keys = [
            f"fs:{entity_type.value}:{entity_id}:{name}:v{version}:{window}"
            for name, version, window in feature_specs
        ]
        raw_values = self._client.mget(keys) if keys else []
        out: dict[str, FeatureValue | None] = {}
        for (name, version, window), raw in zip(feature_specs, raw_values):
            result_key = f"{name}:{window}"
            if raw is None:
                out[result_key] = None
                continue
            data = json.loads(raw)
            out[result_key] = FeatureValue(
                entity_type=entity_type,
                entity_id=entity_id,
                feature_name=name,
                feature_version=version,
                window_name=window,
                value=data["value"],
                event_count=data["event_count"],
                as_of=data["as_of"],
                computed_at=data["computed_at"],
            )
        return out

    def ping(self) -> bool:
        return bool(self._client.ping())
