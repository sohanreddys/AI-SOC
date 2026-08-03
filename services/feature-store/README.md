# Feature Store

Historical behavioral-feature storage and automatic computation for
AI-SOC: 37 features across 12 categories (user activity, host activity,
process frequency, command execution, parent-child process chains,
network behavior, DNS statistics, authentication frequency, privilege
escalation, USB usage, file activity, threat-intel enrichment), served
both online (Redis, millisecond latency) and offline (SQLite/Postgres,
point-in-time correct history).

See [`../../docs/FEATURE_STORE_ARCHITECTURE.md`](../../docs/FEATURE_STORE_ARCHITECTURE.md)
for the full design writeup. This document covers running it and the
decisions specific to this service's own code.

## Why this is a new layer, not a duplicate of `ai-engine/ai_engine/features.py`

That module extracts a fixed-order numeric vector from *one event at a
time*, stateless, for one model family to score. This service computes
*stateful, time-windowed aggregates per entity* ("how many failed
logins has user X had in the last hour") that many different
consumers — detection rules, ML models, an analyst's query, a future
model none of this project's other engines know about yet — can all
read the same precomputed answer from. The two layers are
complementary: a feature this store computes is exactly the kind of
input `ai-engine`'s per-event vector or `threat-detection-engine`'s
behavior detectors could consume, once wired to do so (real, disclosed
follow-up work, not implemented in this pass).

## Real sliding windows, not batch re-aggregation

`feature_store/windows.py`'s `SlidingWindowStore` keeps every
contributing `(event_timestamp, value)` pair for a window's duration and
recomputes the aggregate from that raw data on every read — always
exactly "the trailing N seconds as of right now," not "as of the last
batch tick." Live-verified: a window's count decays to zero purely from
the passage of time, with no new event needed to trigger the
recomputation (see `tests/test_windows.py::test_true_sliding_decay_without_new_events`).

## Point-in-time correctness is the one property that actually matters

`OfflineFeatureStore.get_as_of()` returns the latest snapshot with
`as_of <= the requested timestamp` — never a later one. Feeding a
training pipeline a feature value that was only true *after* the label
it's paired with is the single most common, hardest-to-detect way a
feature store leaks the future into a model. `FeatureStoreClient.
get_training_dataframe()` is built entirely on this guarantee: every
cell it returns is independently resolved as-of its own row's
timestamp, so no query can accidentally pull a later value across rows.
Live-verified in both the SQLite and (spot-checked) Postgres backends,
and through the full pipeline (a host's `process.exec_count` correctly
returns its value from *before* a later burst of activity, not after).

## Wire compatibility with the rest of the pipeline

Every extractor's `event_matcher`/`entity_extractor`/`value_extractor`
is written against the **raw collector event envelope**
(`{"source", "event_type", "host_id", "data": {...}}` — the same shape
`log-collection-engine`/`endpoint-telemetry-framework` write to
`raw/*.jsonl`, and the same shape `kafka-streaming-layer`'s
`aisoc.raw.events` topic carries), not the normalized `UnifiedEvent`
shape — normalization flattens away exactly the structured fields
(`ppid`, `remote_address`, `path`, `serial_num`, …) most of these
features need. `threat_intel.py` is the one exception: `threat-intel-
engine`'s `EnrichmentResult` has a genuinely different shape (no
`source`/`event_type` envelope at all), handled by the same pipeline
because every `event_matcher` decides for itself whether an event shape
applies — see that extractor's own docstring.

## Local development

```bash
cd services/feature-store
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# Real Redis, not mocked -- every online-store test talks to this.
docker run -d --name aisoc-redis-dev -p 6379:6379 redis:7-alpine

.venv/bin/python -m pytest -q tests/
```

65 tests, all against real dependencies (a real local Redis, a real
SQLite file per test, and an optional real Postgres that skips rather
than fails when unreachable — see `tests/test_offline_store_postgres.py`).

## Running it

```bash
# What's registered
python -m feature_store.main list-features

# Tail a raw event stream and compute features continuously
python -m feature_store.main run --path ../../logs/raw/events.jsonl
```

```bash
# Full stack
docker compose up -d redis feature-store
```

Tails `raw/events.jsonl` by default (log-collection-engine's own
default sink filename) — harmless if that file doesn't exist yet, the
tailer polls until it appears (see `feature_store/_file_tail.py`).
Point `--path` at `raw/etf_events.jsonl` instead for a host running
`endpoint-telemetry-framework`.

## Using the client SDK

```python
from feature_store.client import FeatureStoreClient
from feature_store.models import EntityType

client = FeatureStoreClient()

# Live scoring: current feature vector for one host
vec = client.get_online_features(
    EntityType.HOST, "host-01",
    ["process.exec_count", "network.distinct_remote_endpoints"],
    window_names=["1h"],
)

# Training-set construction: point-in-time correct, one row per (entity, label_timestamp)
rows = client.get_training_dataframe(
    EntityType.HOST,
    entity_ids=["host-01", "host-02"],
    as_of_timestamps=[1785500000.0, 1785500200.0],
    feature_names=["process.exec_count", "auth.attempt_count"],
    window_name="1h",
)
```

## Folder structure

```
feature-store/
├── feature_store/
│   ├── models.py           # EntityType, AggregationType, WindowSpec, FeatureDefinition, FeatureValue
│   ├── registry.py         # versioned feature registry -- the single wiring point
│   ├── windows.py          # SlidingWindowStore -- real time-decayed aggregation
│   ├── online_store.py     # Redis-backed low-latency serving
│   ├── offline_store.py    # SQLite/Postgres, point-in-time correct history
│   ├── pipeline.py         # FeatureComputationEngine -- automatic computation
│   ├── client.py           # FeatureStoreClient -- what consumers actually import
│   ├── config.py           # env-driven settings
│   ├── main.py             # CLI: list-features / run
│   └── extractors/         # one module per feature category, self-registers on import
│       ├── user_activity.py, host_activity.py, process_frequency.py,
│       ├── command_execution.py, process_chains.py, network_behavior.py,
│       ├── dns_statistics.py, auth_frequency.py, privilege_escalation.py,
│       ├── usb_activity.py, file_activity.py, threat_intel.py
├── Dockerfile
├── requirements.txt
├── pytest.ini
└── tests/                  # 65 tests, real Redis/SQLite/Postgres
```
