# Kafka Streaming Layer

The enterprise event-streaming backbone in front of AI-SOC's existing
normalize → detect → AI → alert pipeline:

```
Collectors → Kafka → Consumers → Normalizer → Detection Engine → AI Engine → Alert Engine
```

See [`../../docs/KAFKA_STREAMING_ARCHITECTURE.md`](../../docs/KAFKA_STREAMING_ARCHITECTURE.md)
for the full architecture writeup (topic design, producer/consumer
semantics, DLQ/retry/backpressure/EOS/replay, migration strategy). This
document covers what that one doesn't: the design decisions specific to
this service's own code, and how to run it.

## Why this service exists, not a rewrite of the 4 engines it fronts

`log-normalization-engine`, `threat-detection-engine`, `ai-engine`, and
`alert-engine` are already built, tested, and proven — this service's
job is replacing *how events reach them* (Kafka topics instead of a
shared-volume file watch), not re-implementing what they do. Two of the
four (`Normalizer`, `Detection Engine`) have essentially zero third-party
runtime dependencies, so their stage adapters (`streaming_sdk/adapters/
normalizer_stage.py`, `detection_stage.py`) import those services'
*actual, unmodified* modules directly and call their real
`REGISTRY`/`RuleEngine`/`BehaviorEngine` — live-verified end to end
against a real Kafka broker, not a stub. The other two (`ai-engine`'s
trained ML models, `alert-engine`'s live notification credentials) carry
real weight this pass can't responsibly claim to have exercised without
those resources present — `ai_stage.py`/`alert_stage.py` are real,
working Kafka consumers with a documented, named hook
(`AI_ENGINE_HOOK`/`ALERT_ENGINE_HOOK`) rather than a silent stub, exactly
the same "real interface, honestly disclosed backend" pattern this
project already uses for `endpoint-telemetry-framework`'s `RealESFBackend`.

## Deliberate exception to the per-service isolation convention

Every other service in this project keeps its own venv and never
imports across service boundaries (see
`endpoint-telemetry-framework/FOLDER_STRUCTURE.md` on why: independent
deployability). This service breaks that in exactly two places
(`normalizer_stage.py`, `detection_stage.py`), on purpose: re-deriving
`log-normalization-engine`'s parser dispatch or
`threat-detection-engine`'s rule/behavior evaluation here would mean two
copies of the same logic drifting apart the moment either changes. Both
sibling services have zero/near-zero third-party dependencies, so
importing their pure-Python modules doesn't drag anything new into this
venv. Local dev resolves the import via a `sys.path` extension computed
from `../../<service>` relative to this file; the Docker image (which
copies only the `normalizer/`/`detection/` subdirectories into a
shallower layout) resolves it via `PYTHONPATH` instead — both paths are
tried, plain import first, so the same adapter code works unmodified in
either environment (a real bug from assuming one fixed directory depth
was caught by actually running the built container, not just building
it — see the architecture doc's "Verification" section).

## Local development

```bash
cd services/kafka-streaming-layer
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# Real broker, not mocked -- every test in tests/ talks to this.
docker run -d --name aisoc-kafka-dev -p 9092:9092 apache/kafka:3.8.0

.venv/bin/python -m streaming_sdk.cli create-topics
.venv/bin/python -m pytest -q tests/
```

40 tests, all against the real broker (`tests/conftest.py`'s
`fresh_topic_pair` fixture creates and tears down isolated topics per
test, so nothing depends on run order or leftover state). Runtime is
dominated by real Kafka consumer-group rebalance warm-up (~2.5s per test
that starts a consumer), not slow assertions — the same tradeoff every
other real-broker integration suite makes.

## Running the full pipeline via Docker Compose

```bash
docker compose --profile streaming up -d
```

Brings up: `kafka` (single-node KRaft broker), `kafka-ui` (observability,
`localhost:9095`), `kafka-topics-init` (one-shot idempotent bootstrap),
and the 5 long-running stage services (`kafka-collector-bridge`,
`kafka-normalizer`, `kafka-detector`, `kafka-ai-stage`,
`kafka-alert-stage`) — one image
(`services/kafka-streaming-layer/Dockerfile`), six roles selected by
each service's `command:` in `docker-compose.yml`.

This runs **alongside**, not instead of, the default file-watch
pipeline — see the architecture doc's migration-strategy section for
why a same-turn cutover isn't the safe move here.

## Operator CLI

```bash
python -m streaming_sdk.cli create-topics     # idempotent, safe to re-run
python -m streaming_sdk.cli describe          # what's actually on the cluster
python -m streaming_sdk.cli replay \
  --topic aisoc.raw.events \
  --group-id incident-2026-08-01 \
  --since 2026-08-01T09:00:00Z                # replays history back onto its own topic
```

## Folder structure

```
kafka-streaming-layer/
├── streaming_sdk/
│   ├── models.py            # StreamEvent transport envelope
│   ├── topics.py            # topic design: names, partitions, retention, retry/DLQ pairing
│   ├── config.py            # env-driven Kafka client settings
│   ├── admin.py             # idempotent topic bootstrap
│   ├── producer.py          # IdempotentProducer + DLQ helper
│   ├── consumer.py          # ResilientConsumer: retry/backoff/DLQ/backpressure/dedup
│   ├── eos.py                # transactional exactly-once consume-transform-produce
│   ├── dedup.py              # idempotent-processing guard (redelivery-safe)
│   ├── replay.py             # timestamp-windowed replay via an ephemeral consumer group
│   ├── cli.py                 # operator CLI: create-topics / describe / replay
│   ├── service_main.py        # long-running service entrypoint (Docker CMD roles)
│   └── adapters/
│       ├── collector_bridge.py   # Collectors -> Kafka
│       ├── normalizer_stage.py   # Kafka -> real log-normalization-engine -> Kafka
│       ├── detection_stage.py    # Kafka -> real threat-detection-engine -> Kafka
│       ├── ai_stage.py           # Kafka -> [documented hook] -> Kafka
│       └── alert_stage.py        # Kafka -> [documented hook] (terminal)
├── Dockerfile                 # repo-root build context -- see its own header comment
├── requirements.txt
├── pytest.ini
└── tests/                     # 40 tests, all against a real local broker
```
