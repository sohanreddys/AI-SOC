# Kafka Event Streaming Architecture

**Author posture:** Principal Distributed Systems Engineer design review.
**Status:** Implemented and live-verified against a real local Kafka broker (see "Verification" below). Deployed as the opt-in `streaming` Compose profile, running alongside the existing file-watch pipeline — see "Migration strategy" for why this isn't a same-turn cutover.

## 1. What changed

**Before:**

```
Collectors → Parser → AI → Elasticsearch
```

(a simplified view of what's actually a 5-stage file-watch pipeline: `log-collection-engine`/`endpoint-telemetry-framework` write JSONL → `log-normalization-engine` tails it → `threat-detection-engine` tails that → `ai-engine`/`alert-engine` tail detections, all coordinating purely through file position on a shared volume.)

**After:**

```
Collectors → Kafka → Consumers → Normalizer → Detection Engine → AI Engine → Alert Engine
```

```mermaid
flowchart LR
    subgraph Hosts["Monitored hosts"]
        LCE["log-collection-engine /\nendpoint-telemetry-framework\n(unchanged — still writes local JSONL)"]
    end

    LCE -->|"raw/*.jsonl (local file)"| Bridge["kafka-collector-bridge\n(tails the file, republishes)"]
    Bridge -->|produce| Raw[("aisoc.raw.events\n12 partitions")]

    Raw -->|consumer group: normalizer-stage| Norm["Normalizer\n(real log-normalization-engine\nREGISTRY dispatch)"]
    Norm -->|produce| NormT[("aisoc.normalized.events\n6 partitions")]

    NormT -->|consumer group: detection-stage| Det["Detection Engine\n(real threat-detection-engine\nRuleEngine + BehaviorEngine)"]
    Det -->|produce| DetT[("aisoc.detections.events\n6 partitions")]

    DetT -->|consumer group: ai-stage| AI["AI Engine\n(documented hook —\nsee §7)"]
    AI -->|produce| AIT[("aisoc.ai.findings\n3 partitions")]

    AIT -->|consumer group: alert-stage| Alert["Alert Engine\n(documented hook —\nsee §7)"]
    Alert -->|produce| AlertT[("aisoc.alerts.events\n3 partitions, terminal")]

    Raw -.->|on failure| RawRetry[(".retry")] -.-> Raw
    Raw -.->|exhausted retries| RawDLQ[(".dlq")]
```

Every stage topic in this diagram has a paired `.retry`/`.dlq` topic (omitted above for readability — see §2). `log-collection-engine`/`endpoint-telemetry-framework` are **unmodified**: they still write the exact same local JSONL they always have. `kafka-collector-bridge` is the only new component that touches them, and it only reads.

## 2. Topic design

One topic per pipeline stage (`services/kafka-streaming-layer/streaming_sdk/topics.py` is the source of truth):

| Topic | Partitions | Retention | Key |
|---|---|---|---|
| `aisoc.raw.events` | 12 | 7 days | `host_id` |
| `aisoc.normalized.events` | 6 | 3 days | `host_id` |
| `aisoc.detections.events` | 6 | 3 days | `host_id` |
| `aisoc.ai.findings` | 3 | 3 days | `host_id` |
| `aisoc.alerts.events` | 3 | 14 days | `host_id` |

Every one of the 5 above also has a `.retry` (1-day retention, same partition count) and a `.dlq` (1 partition, 30-day retention) pair — 15 topics total, all created idempotently by `streaming_sdk.admin.ensure_topics()`.

**Why one topic per stage, not per event source.** The pipeline is a stage pipeline (`raw → normalized → detected → scored → alerted`), and each arrow is exactly one topic. Splitting by source (`macos_unified_log`, `process_monitor`, …) would make the Normalizer subscribe to a dozen topics for no benefit — it already dispatches on the `source` field inside each event, the same way `log-normalization-engine`'s `REGISTRY` always has.

**Why `host_id` is the partition key everywhere, never anything else.** `threat-detection-engine`'s behavior detectors are *stateful* — session tracking, brute-force counting — and depend on seeing one host's events in the order they happened. Kafka only orders messages within a partition, so the same host's events have to land on the same partition at every stage or a rebalance-lagged partition could deliver them out of order to a stateful detector. Keying by `host_id` end-to-end is what makes that hold.

**Why every stage — including the terminal `alerts.events` — has its own retry/DLQ pair.** An earlier draft of this design excluded the terminal stage on the theory that Alert Engine's own per-channel delivery retry (email/Slack/Discord/webhook/SMS/desktop) made a Kafka-level retry/DLQ there redundant. That conflated two different failures: the alert-stage consumer's own callback raising (a bug, a malformed message) is a different event than one specific notification channel failing to send. Caught by testing the alert-stage adapter against the topic registry and finding the reference topics didn't exist — see `streaming_sdk/topics.py`'s docstring for the corrected reasoning.

## 3. Producer design

`streaming_sdk.producer.IdempotentProducer` — every producer in the pipeline (the collector bridge, and every stage after it) goes through this, never a bare `confluent_kafka.Producer`:

- `enable.idempotence=True` + `acks=all` + `max.in.flight.requests.per.connection=5`: the standard Kafka idempotent-producer configuration. A network blip that causes this producer to retry a send can never create a duplicate message on the topic — the broker de-duplicates by producer ID + sequence number.
- `send_to_dlq(topic, event, error, origin_topic)`: tags a message with `x-origin-topic`, `x-error-class`, `x-error-message` headers before routing it to its stage's DLQ, so an operator reading the DLQ later has enough context to actually diagnose it.
- A `StreamEvent` envelope (`streaming_sdk.models`) wraps the *exact same JSON payload* every stage already produces — `NormalizedEvent`/`TelemetryEvent`/`Detection` shapes are unchanged. Kafka is a transport upgrade, not a schema migration. Retry/error bookkeeping (`x-event-id`, `x-retry-count`, `x-not-before-ms`) lives in Kafka headers, kept cleanly separate from the business payload.

`kafka-collector-bridge` is the concrete `Collectors → Kafka` producer: it tails the exact, deterministic filename `RotatingJSONLWriter` writes to (`events.jsonl` for `log-collection-engine`, `etf_events.jsonl` for `endpoint-telemetry-framework`) using a `FileTailer` that survives rotation, and republishes each line keyed by that event's own `host_id`.

## 4. Consumer design

`streaming_sdk.consumer.ResilientConsumer` — the base every stage adapter runs on:

- **Consumer groups** give horizontal scalability for free: two processes with the same `group.id` split a topic's partitions automatically. Scaling the Normalizer from 1 to 4 replicas is a `docker compose up --scale kafka-normalizer=4` away, no code change — Kafka rebalances the 6 `aisoc.raw.events`... (12, actually) partitions across however many consumer processes are alive.
- **Manual offset commit, after processing succeeds** (`enable.auto.commit=False`): a crash between "processed" and "committed" replays the message on restart. This is at-least-once, not exactly-once, by design for `ResilientConsumer` — see §6 for where exactly-once actually applies.
- **Retry queue with exponential backoff**: a `Retryable` exception republishes the message to `<topic>.retry` with `x-retry-count` incremented and `x-not-before-ms` computed via `min(base * 2^n, max)`. The same consumer group also subscribes to the retry topic; when a retried message's backoff window hasn't elapsed yet, the consumer pauses that message's partition and sleeps in short slices rather than busy-looping.
- **Dead-letter queue**: after `max_retries` consecutive failures, or immediately for a non-`Retryable` exception (treated as non-transient by policy), the message routes to `<topic>.dlq` instead of crash-looping forever.
- **Backpressure**: an explicit `pressure_probe()` callback — when it reports the downstream is saturated, the consumer calls `pause()` on its assigned partitions and stops pulling more work, resuming once the probe clears. Live-verified: with the probe forced true, zero of five produced messages were consumed until the probe cleared, at which point all five drained immediately.
- **Idempotent processing** (`streaming_sdk.dedup.EventDedupGate`): a bounded, time-windowed cache keyed by `event_id`. This exists *in addition to* the idempotent producer — that eliminates duplicate messages from a producer retry; this eliminates duplicate *processing* from consumer redelivery (at-least-once semantics replaying an already-processed message after a crash-restart).

## 5. Event replay

`streaming_sdk.replay.replay_topic()` seeks to a wall-clock timestamp via Kafka's own `offsets_for_times()` and streams every event from there forward, using a **fresh, ephemeral consumer group** every time — never the live pipeline's `group.id`, so replay can never rewind a production consumer's progress. `streaming_sdk/cli.py`'s `replay` command is the operator-facing form: `python -m streaming_sdk.cli replay --topic aisoc.raw.events --group-id incident-2026-08-01 --since 2026-08-01T09:00:00Z` re-publishes matching history back onto its own topic, forcing the live consumer group to reprocess it — the concrete answer to "re-run detection against everything since we suspect a miss," not a library function nothing calls.

## 6. Exactly-once semantics — where it's actually practical

`streaming_sdk.eos.EOSProcessor` wraps a stage's consume-transform-produce in one real Kafka transaction (`init_transactions` / `begin_transaction` / `send_offsets_to_transaction` / `commit_transaction`), with every downstream consumer reading `isolation.level=read_committed`. This gives genuine exactly-once for **Kafka-to-Kafka hops**: a crash between "produced the output" and "committed the input offset" can never result in a duplicate downstream message or a lost input — live-verified (a transaction that aborts mid-processing produces zero visible output on a `read_committed` consumer; a normal transaction's output becomes visible exactly once).

What it does **not** cover, stated plainly rather than glossed over: any side effect outside Kafka's transaction boundary. Alert Engine actually sending a Slack message, or a future `storage-layer` write, happen after a stage's transaction commits, using their own systems' own delivery guarantees — already at-least-once-plus-idempotent-sink throughout this project (Alert Engine's own dedup, Storage Layer's own upserts). This is why the requirement says "exactly-once **where practical**" — the honest boundary every real exactly-once claim in distributed systems eventually has to draw. `ResilientConsumer` (§4, at-least-once + dedup) is used for the 4 production stage adapters today; `EOSProcessor` is available and tested for a stage that needs the stronger guarantee badly enough to pay its transaction-coordinator latency cost.

## 7. What's fully wired vs. a documented seam

Per this project's standing rule against fabricated success:

- **Collector bridge, Normalizer stage, Detection stage** — fully real, live-verified end to end against a real Kafka broker: a synthetic file-write event was bridged onto `aisoc.raw.events`, dispatched through `log-normalization-engine`'s actual `REGISTRY` (unmodified, imported directly), correctly identified as a `PERSIST-001` persistence rule hit by `threat-detection-engine`'s actual `RuleEngine` (unmodified, imported directly), with the correct MITRE T1547.011/T1543.001 mapping landing on `aisoc.ai.findings`.
- **AI stage, Alert stage** — real, working `ResilientConsumer`s on real topics with real retry/DLQ/backpressure/dedup, but `process_fn` is a documented pass-through (`AI_ENGINE_HOOK`/`ALERT_ENGINE_HOOK` in `streaming_sdk/adapters/ai_stage.py` / `alert_stage.py`), not a call into `ai-engine`'s trained-model orchestrator or `alert-engine`'s notification channels. Wiring either means constructing that service's own orchestrator the same way its own `main.py` already does and calling it from the hook — a small, mechanical change once trained model artifacts (ai-engine) or real delivery credentials (alert-engine) are available in the target environment, not a different or harder integration than what Normalizer/Detection already prove works.

## 8. Migration strategy

`kafka-*` services live under the **opt-in `streaming` Compose profile**, running *alongside* the default file-watch pipeline, not replacing it in this pass. Flipping the default profile over in the same change would mean both the file-watch engines and the new Kafka consumers processing the same raw events at once — double detections, double alerts — and this environment has no version control to fall back on if that went wrong mid-flight. The recommended path:

1. `docker compose --profile streaming up` alongside the existing default profile.
2. Compare `aisoc.ai.findings`/`aisoc.alerts.events` against `logs/detections/`/`logs/alerts/` for the same input over a representative period.
3. Once parity is confirmed, retire `log-normalization-engine`/`threat-detection-engine` from the default profile in a follow-up change — not before.

## 9. Verification

Every claim above was checked against a real, locally running Kafka broker (`apache/kafka:3.8.0`, KRaft mode, no ZooKeeper), not asserted from reading the code:

- Topic bootstrap: idempotent create, confirmed via `describe_topics()` returning `already_exists` on a second run.
- Produce/consume round trip: key, value, and headers all verified intact on the other side.
- Retry path: a message that fails once then succeeds is redelivered after its backoff window and processed exactly twice (not looped, not lost).
- DLQ: both retry-exhaustion and non-retryable-exception paths verified landing in the right `.dlq` topic with origin/error headers intact.
- Backpressure: a forced-saturated probe demonstrably blocked all consumption; clearing it immediately drained the backlog.
- EOS: a committed transaction's output is visible on a `read_committed` consumer; an aborted one produces zero visible output.
- Replay: a timestamp-windowed replay returned exactly the events after that timestamp, twice in a row, without touching a live consumer group's offsets.
- End-to-end: `aisoc.raw.events → normalizer-stage → aisoc.normalized.events → detection-stage → aisoc.ai.findings`, entirely through real Kafka topics and real business logic, produced the correct `PERSIST-001` detection with correct MITRE mapping.
- Docker: the full image builds from the repo-root context and the sibling-service imports (`normalizer`, `detection`) resolve correctly via `PYTHONPATH` inside the container — a real bug (a local-dev-only relative-path assumption that silently broke in the container's shallower directory layout) was caught and fixed by actually running the built image, not just building it.

See `services/kafka-streaming-layer/README.md` for the full design-decision writeup and `services/kafka-streaming-layer/tests/` (40 tests, all against the real broker) for the permanent regression suite.
