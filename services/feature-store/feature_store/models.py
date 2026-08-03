"""Core types every other module in this service builds on.

Design decision — this is a *behavioral aggregate* feature store, not a
duplicate of `ai-engine/ai_engine/features.py`: that module extracts a
fixed-order numeric vector from *one event at a time*, stateless, for
one model family (Isolation Forest / Random Forest / XGBoost) to
score. This module computes *stateful, time-windowed aggregates per
entity* ("how many failed logins has user X had in the last hour")
that many different consumers — detection rules, ML models, an
analyst's dashboard query, a future model none of this project's other
engines know about yet — can all read the same precomputed answer from,
instead of each one re-deriving it from raw events independently. The
two are complementary layers, not overlapping ones: a feature this
store computes (e.g. `auth.failed_login_count`) is exactly the kind of
input `ai-engine`'s per-event vector or `threat-detection-engine`'s
behavior detectors could consume, once wired to do so (see
`docs/FEATURE_STORE_ARCHITECTURE.md` §6).

Design decision — three entity types, not one generic "entity": `host`,
`user`, and `indicator` (IP/domain/hash, for threat-intel enrichment)
are the three identities every behavioral feature in the requirements
list is actually keyed by. A single untyped entity_id would let a host
identifier and a username collide in the same keyspace by accident;
keeping `entity_type` a first-class, required field on every value
makes that a type error instead of a silent data-quality bug.
"""

from __future__ import annotations

import enum
import time
from dataclasses import dataclass, field
from typing import Any, Callable


class EntityType(str, enum.Enum):
    HOST = "host"
    USER = "user"
    INDICATOR = "indicator"  # IP / domain / file hash -- threat-intel enrichment subject


class AggregationType(str, enum.Enum):
    COUNT = "count"                  # how many matching events
    SUM = "sum"                      # sum of a numeric field across matching events
    MEAN = "mean"                    # average of a numeric field
    DISTINCT_COUNT = "distinct_count"  # cardinality of a field's values (e.g. distinct remote IPs)
    RATE = "rate"                    # count / window_seconds -- events per second over the window
    LAST_VALUE = "last_value"        # most recent value seen (e.g. threat-intel reputation score)


@dataclass(frozen=True, slots=True)
class WindowSpec:
    """One sliding window a feature is computed over. `name` is the
    stable, versioned identifier stored alongside every value (e.g.
    "5m", "1h", "24h", "7d") -- `seconds` is what the sliding-window
    aggregator (windows.py) actually prunes against."""

    name: str
    seconds: int

    def __post_init__(self) -> None:
        if self.seconds <= 0:
            raise ValueError(f"WindowSpec seconds must be positive, got {self.seconds}")


# The four sliding windows every feature group in the requirements list
# uses by default -- short enough to catch a burst (5m), long enough to
# establish a baseline (7d). A feature group can still declare its own
# subset (e.g. threat-intel reputation doesn't need a 5m window -- an
# indicator's reputation doesn't burst) rather than being forced onto
# this exact set.
STANDARD_WINDOWS: list[WindowSpec] = [
    WindowSpec("5m", 5 * 60),
    WindowSpec("1h", 60 * 60),
    WindowSpec("24h", 24 * 60 * 60),
    WindowSpec("7d", 7 * 24 * 60 * 60),
]


@dataclass(frozen=True, slots=True)
class FeatureDefinition:
    """A versioned feature: what it's called, what entity it's keyed
    by, how it aggregates matching events, and over what windows.

    Design decision — `version` is part of this object's identity, not
    a mutable attribute anything can bump in place: `registry.py` keys
    definitions by `(name, version)`, so changing a feature's
    computation logic (a new `event_matcher`, a different aggregation)
    means registering a *new* `FeatureDefinition` with `version + 1`,
    never editing an existing one. Historical `FeatureValue` rows in the
    offline store carry the version they were computed under, so a
    training job asking for `auth.failed_login_count` version 1 gets
    exactly what was true when version 1 was live -- not silently
    recomputed under today's (possibly different) definition.
    """

    name: str
    version: int
    entity_type: EntityType
    group: str  # one of the 12 requested categories, e.g. "auth_frequency"
    aggregation: AggregationType
    windows: list[WindowSpec]
    description: str
    #: Does this event apply to this feature at all? e.g. for
    #: auth.failed_login_count: event["event_type"] == "auth_event" and
    #: event["data"]["result"] == "failure".
    event_matcher: Callable[[dict], bool]
    #: For entity_type-keyed extraction: pulls the entity_id this event
    #: should update (e.g. event["host"] for a HOST-scoped feature).
    entity_extractor: Callable[[dict], str | None]
    #: For SUM/MEAN/DISTINCT_COUNT/LAST_VALUE: pulls the value to
    #: aggregate out of a matching event. Ignored for COUNT/RATE (every
    #: matching event contributes 1).
    value_extractor: Callable[[dict], Any] | None = None

    @property
    def key(self) -> tuple[str, int]:
        return (self.name, self.version)


@dataclass(slots=True)
class FeatureValue:
    """One materialized (entity, feature, window) reading -- what both
    stores actually persist. `as_of` is the event-time this value is
    valid as-of (used for point-in-time correctness in the offline
    store, see offline_store.py); `computed_at` is wall-clock time the
    pipeline actually did the computation, kept separate since the two
    can legitimately differ (a replayed historical event computes a
    value `as_of` the past, `computed_at` right now)."""

    entity_type: EntityType
    entity_id: str
    feature_name: str
    feature_version: int
    window_name: str
    value: float
    event_count: int
    as_of: float = field(default_factory=time.time)
    computed_at: float = field(default_factory=time.time)

    def redis_key(self) -> str:
        return (
            f"fs:{self.entity_type.value}:{self.entity_id}:"
            f"{self.feature_name}:v{self.feature_version}:{self.window_name}"
        )
