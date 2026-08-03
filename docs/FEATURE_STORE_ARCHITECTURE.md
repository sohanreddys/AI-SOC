# Feature Store Architecture

**Author posture:** Machine Learning Infrastructure Engineer design review.
**Status:** Implemented and live-verified — real Redis, real SQLite, real (spot-checked) Postgres, and a full Docker Compose deployment where an event written to the shared logs volume was traced through a containerized pipeline to a correct value in Redis over the container network.

## 1. What problem this solves

Before this service, "behavioral context" existed only as whatever a
single detection rule or model computed for itself, in isolation, at
the moment it ran — `threat-detection-engine`'s stateful behavior
detectors keep their own in-memory counters; `ai-engine`'s classical
models see one event at a time. Nothing in the pipeline could answer
"how many failed logins has this user had in the last hour" as a
reusable, precomputed fact multiple consumers could all read the same
answer to — each would have had to re-derive it independently, with no
guarantee of agreement, and no historical record to build a training
set from.

The Feature Store is that reusable layer: automatic, continuous
computation of windowed behavioral aggregates per entity, served online
(low-latency, for live scoring) and offline (historical, point-in-time
correct, for training-set construction and retrospectives).

```mermaid
flowchart LR
    subgraph Sources["Event sources (unchanged)"]
        LCE["log-collection-engine /\nendpoint-telemetry-framework\n(raw/*.jsonl)"]
        TIE["threat-intel-engine\n(EnrichmentResult)"]
    end

    LCE -->|tail| PIPE["FeatureComputationEngine\n(pipeline.py)"]
    TIE -.->|future: same call| PIPE

    PIPE --> REG["FeatureDefinition registry\n(37 features, 12 groups)"]
    REG --> WIN["SlidingWindowStore\n(real time-decay, not batch)"]
    WIN -->|every matching event| ONLINE[("Online store\nRedis")]
    WIN -->|periodic materialize tick| OFFLINE[("Offline store\nSQLite / Postgres\nappend-only history")]

    ONLINE --> CLIENT["FeatureStoreClient"]
    OFFLINE --> CLIENT
    CLIENT -->|get_online_features| LIVE["Live scoring\n(a detection rule, a model)"]
    CLIENT -->|get_training_dataframe| TRAIN["Training-set construction\n(point-in-time correct)"]
```

## 2. Entities and feature groups

Three entity types, matched to what the requirements list is actually
keyed by:

| Entity | Identity | Example features |
|---|---|---|
| `host` | `host_id` | `process.exec_count`, `network.distinct_remote_endpoints`, `usb.attach_count` |
| `user` | best-effort username (structured field where available, text heuristic otherwise) | `auth.failed_login_count`, `user.distinct_hosts_active` |
| `indicator` | `{type}:{value}` (ip/domain/url/hash) | `threatintel.reputation_score`, `threatintel.malicious_verdict_count` |

The 12 requested categories map to 37 registered feature definitions
(`python -m feature_store.main list-features` prints the live list):

| Group | Entity | Representative features |
|---|---|---|
| user_activity | user | process exec count, session opens, distinct hosts active |
| host_activity | host | event count, event rate, distinct event types |
| process_frequency | host | exec count, stop count, distinct process names |
| command_execution | host | exec count, distinct commands, suspicious-marker count |
| parent-child process chains | host | chain count, distinct (ppid→exe) pairs, reparented-to-init count |
| network_behavior | host | connection count, connection rate, distinct remote endpoints |
| dns_statistics | host | query count, query rate, distinct domains queried |
| auth_frequency | host + user | attempt count, failed/success login count |
| privilege_escalation | host + user | sudo success/failure count |
| usb_activity | host | attach/detach count, distinct devices (serial-preferred identity) |
| file_activity | host | write/delete count, persistence-path write count, distinct paths |
| threat_intel enrichment | indicator | enrichment count, malicious-verdict count, reputation score |

## 3. Online vs. offline storage

| | Online store | Offline store |
|---|---|---|
| Technology | Redis (already core infra — same instance `soc-dashboard-api` uses, separate logical DB) | SQLite (zero-config default) / Postgres (env-configured) |
| Write pattern | Overwrite in place, on every matching event | Append-only, one row per periodic materialization snapshot |
| Read pattern | "The current value," O(1) | "The value as of an exact historical moment" |
| Staleness handling | TTL per key (2× the window's own duration) — a value that stops being updated expires to a clean "not found," never serves silently-ancient data | Every row is timestamped (`as_of`) — history is the point |
| Used for | Live scoring | Training-set construction, retrospectives |

## 4. Time windows and sliding windows

Four standard windows (`5m`, `1h`, `24h`, `7d`), each a real **sliding**
window, not a periodically re-batched one: `SlidingWindowStore` keeps
every contributing `(event_timestamp, value)` pair for a window's
duration and recomputes the aggregate from that raw data on every read.
A window's count decays to zero purely from the passage of time — no
new event is needed to trigger the recomputation, which is what "sliding"
means as distinct from "the last batch tick's answer." Live-verified
(`tests/test_windows.py::test_true_sliding_decay_without_new_events`).

Bounded on two axes to avoid the unbounded-memory-growth class this
project has repeatedly caught and fixed elsewhere (`alert-engine`'s
`EscalationManager`, `endpoint-telemetry-framework`'s `DedupGate`,
`kafka-streaming-layer`'s `EventDedupGate`): entries within one bucket
capped at `max_entries_per_bucket` (100k default), and the number of
distinct tracked `(entity, feature, window)` buckets capped at
`max_tracked_buckets` (500k default), both evicting oldest/LRU first.

## 5. Feature versioning

`FeatureDefinition.version` is part of the definition's identity —
`registry.py` keys everything by `(name, version)`. Changing a
feature's computation logic means registering a *new* version, never
editing an existing one in place. Every `FeatureValue` row in the
offline store carries the version it was computed under, so a training
job asking for `auth.failed_login_count` version 1 gets exactly what
was true when version 1 was live — not silently recomputed under
today's definition. `get_definition(name)` without an explicit version
resolves to the latest (the common case for live serving and new
computation); historical/reproducibility queries pass a version
explicitly.

## 6. Automatic feature computation

`FeatureComputationEngine.process_event()` is the entire "automatic"
part: hand it one event, every registered `FeatureDefinition` whose
`event_matcher` applies gets its sliding window updated and the online
store refreshed immediately, with no per-feature wiring the caller has
to remember. Adding a 13th feature group means writing one extractor
module (self-registers on import via `extractors/__init__.py`) —
`pipeline.py` itself never changes.

Offline materialization happens on a separate periodic tick (default
60s, configurable), not on every event: writing a new row per
contributing event would make offline write volume scale with raw
event volume rather than with how often anyone actually needs a
distinguishable historical point — the same downsampling tradeoff every
metrics system's scrape interval makes.

Two ingestion paths, both real:
- **Standalone file-tail** (`run_from_file()`, `python -m feature_store.main run --path ...`): tails a raw collector JSONL stream directly, survives rotation. This is the primary, always-available path — works with zero other infrastructure running.
- **Kafka** (future wiring): `kafka-streaming-layer`'s `aisoc.raw.events` topic carries the identical event shape this service's extractors already expect; a `ResilientConsumer`-based adapter calling `process_event()` per message is a small, mechanical addition once both services are deployed together — not implemented in this pass, since the file-tail path already satisfies "automatic computation" end to end without requiring the Kafka profile to be running.

## 7. Point-in-time correctness — the property that makes training data trustworthy

`OfflineFeatureStore.get_as_of(entity, feature, as_of)` returns the
latest snapshot with `as_of <= the requested timestamp` — structurally
incapable of returning a value from after that point, because the SQL
query itself filters on it (`WHERE as_of <= ?`), not because callers
remember to filter it out. `FeatureStoreClient.get_training_dataframe()`
resolves every cell of a training set independently through this same
guarantee: row *i*'s features are always exactly what was true at row
*i*'s own `as_of` timestamp, even when other rows in the same call ask
about much later moments. Live-verified end to end: a host's
`process.exec_count` correctly returns its value from before a later
burst of activity when queried with an earlier `as_of`, and the full
(later) value when queried with a later one.

## 8. Verification

Every claim above was checked against real infrastructure, not asserted
from reading the code:

- Sliding windows: boundary exclusion, distinct-count, sum/mean, rate,
  last-value, true time-decay with no new event, point-in-time reads,
  and both bounded-memory eviction paths — all against real
  `SlidingWindowStore` instances.
- Online store: write/read/batch-read/TTL-expiry against a real local
  Redis.
- Offline store: point-in-time correctness (no future leak), range
  queries, and batched writes against real SQLite *and* a real
  Postgres instance (the Postgres test suite skips, rather than fails,
  when no Postgres is reachable — same convention `storage-layer`
  already established).
- Pipeline: a real failed-login event stream correctly updates the
  online store's `auth.failed_login_count`; a real distinct-process-name
  scenario correctly counts 2 for 3 events (one repeated); a real
  materialize tick correctly snapshots to the offline store.
- Client SDK: a real point-in-time training-dataframe join correctly
  excludes a later burst of activity from an earlier row's feature
  value.
- Docker: the full image builds, `list-features` runs inside the
  container, and a full Compose deployment (`redis` + `feature-store`)
  correctly tailed a real event written into the shared `aisoc_logs`
  volume and produced the correct value in Redis, queried over the
  actual container network.

See [`services/feature-store/README.md`](../services/feature-store/README.md)
and `services/feature-store/tests/` (65 tests) for the permanent
regression suite.
