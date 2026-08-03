# AI-SOC — AI-Based Security Operations Center

A complete, self-hosted Security Operations Center: real-time host telemetry
collection, log normalization, rule + behavioral threat detection, ML
anomaly scoring, LLM-generated incident summaries, multi-channel alerting,
threat-intel enrichment, a live dashboard, and safe attack simulations for
generating labeled training data — all built from first principles as a
sequence of independently testable services, and containerized as one
Docker Compose stack.

This is not a wrapper around a commercial SIEM. Every stage of the
pipeline — collection, parsing, detection, scoring, summarization,
alerting — is original code with its own test suite, run against real
data (real macOS system logs, real network connections, real trained ML
models, real LLM calls, real Redis/Postgres/Mongo/Elasticsearch backends)
rather than mocked in isolation.

## Why this exists

Most "AI SOC" demos either (a) simulate everything with canned JSON, or
(b) bolt an LLM onto someone else's SIEM and call it done. This project
instead builds the boring, load-bearing 80% — a real telemetry pipeline,
real detection logic with documented false-positive tradeoffs, a real
labeled dataset pipeline for training the ML layer — and treats the LLM
as one more consumer of that pipeline's output (an incident summarizer
and root-cause analyst), not the whole system.

## Features

- **Continuous host telemetry** from macOS Unified Logging, auth logs,
  crash reports, process/network/file monitors — no polling, event-driven
  collection via `watchdog`/`watchfiles`.
- **Normalization** of 8 heterogeneous log sources (system, auth, process,
  network, wireshark/tshark, 4 Zeek log types, filesystem, crash reports)
  into one canonical event schema, each event pre-mapped to MITRE ATT&CK.
- **Detection**: 6 stateless rule detectors + 6 stateful behavioral
  detectors across 10 threat categories (port scanning, persistence,
  credential attacks, data exfiltration, suspicious downloads, malware
  behavior, reverse shells, DNS tunneling, privilege escalation, lateral
  movement).
- **AI layer**: Isolation Forest + Random Forest + XGBoost anomaly/
  classification models trained via weak supervision, sentence-embedding
  similarity search, and an LLM-backed incident summarizer + root-cause
  analyst with a Claude → OpenAI → local Ollama fallback chain.
- **Real-time event pipeline**: async Python event bus, multiple
  producers/consumers, WebSocket broadcast, bounded per-subscriber queues
  with configurable backpressure — no polling anywhere in the hot path.
- **Alert engine**: email, Slack, Discord, webhook, macOS desktop
  notifications, and an SMS provider abstraction, with deduplication,
  grouping, suppression windows, and escalation policies.
- **Threat intelligence enrichment**: AbuseIPDB, VirusTotal, AlienVault
  OTX, OpenPhish, URLHaus — IP/domain/URL/hash lookups with caching and
  per-provider rate limiting.
- **Storage layer**: one set of domain models across SQLite, PostgreSQL,
  MongoDB, Elasticsearch, and a Chroma vector store for embeddings.
- **Attack simulator**: 9 safe, self-contained macOS attack simulations
  (port scan, ARP spoofing, DNS tunneling, reverse shell, persistence,
  privilege escalation, credential attacks, ransomware behavior, data
  exfiltration) — real observable activity, structurally incapable of
  causing harm (loopback-only, no destructive payloads).
- **Dataset pipeline**: runs the simulator against a real collection
  window, auto-labels events by time-window overlap, and exports a
  train/validation/test split in JSON, CSV, and embedding form.
- **Live dashboard**: React + TypeScript SPA — alert feed, MITRE heatmap,
  network graph, top-attacker table, incident timeline, live WebSocket
  push — backed by a FastAPI service with Redis pub/sub so it scales to
  multiple replicas without losing live updates.
- **Fully containerized**: multi-stage Dockerfiles for every service, one
  `docker-compose.yml`, an nginx edge proxy, optional `siem` (Wazuh +
  Zeek), `monitoring` (Prometheus + Grafana), and `agent` (host-mode
  collector) profiles, and GitHub Actions CI/CD.

## Architecture

```
Host telemetry → Normalization → Detection → AI enrichment → Alerting
                                       │            │
                                       └──► Storage ◄┘
                                       │
                              Threat-intel enrichment
                                       │
                          Real-time event pipeline (WS)
                                       │
                              Dashboard (React + FastAPI)
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for full component,
data-flow, deployment, and sequence diagrams.

## Project structure

```
AISOC/
├── agents/
│   ├── log-collection-engine/     # host telemetry collector (macOS + Linux agent mode)
│   └── endpoint-telemetry-framework/  # plugin-architected endpoint sensor: 12 collectors +
│                                       # persistence correlation, wraps log-collection-engine's
│                                       # 5 proven collectors + 7 new sources (USB, scheduled
│                                       # tasks, LaunchAgent/Daemon, login/app-launch, Wazuh bridge)
├── services/
│   ├── kafka-streaming-layer/     # Kafka event-streaming backbone: topics, producers/consumers,
│   │                               # DLQ/retry/backpressure/EOS/replay -- opt-in `streaming` profile,
│   │                               # runs alongside the file-watch pipeline below during migration
│   ├── log-normalization-engine/  # 8-source → canonical event schema + MITRE pre-mapping
│   ├── threat-detection-engine/   # rule + behavioral detection, 10 threat categories
│   ├── detection-engineering-platform/  # Sigma + custom YAML + behavioral/threshold/correlation/
│   │                               # sequence/temporal rules, risk aggregation, rule testing,
│   │                               # versioning, enable/disable, simulation (dry-run against history)
│   ├── feature-store/             # 37 windowed behavioral features, 12 categories -- online (Redis)
│   │                               # + offline (SQLite/Postgres, point-in-time correct) serving
│   ├── ai-engine/                 # classical ML + LLM incident summarization
│   ├── model-monitor/             # registry/versioning, precision/recall/F1/ROC-AUC/FPR/FNR,
│   │                               # data/concept/prediction drift, retraining triggers, shadow/canary
│   ├── explainable-ai/            # per-alert explanations: real SHAP attribution, decision paths,
│   │                               # historical comparison, MITRE/risk/remediation, LLM summaries
│   ├── llm-security-analyst/      # standalone LLM analyst (10 capabilities)
│   ├── event-pipeline/            # async event bus, WebSocket broadcast, no polling
│   ├── alert-engine/               # 6 notification channels, dedup/group/suppress/escalate
│   ├── threat-intel-engine/       # 9 threat-intel sources (VirusTotal/AbuseIPDB/OTX/URLHaus/
│   │                               # OpenPhish/STIX+TAXII/MISP/OpenCTI), IOC correlation,
│   │                               # threat-actor/campaign/ATT&CK mapping, confidence scoring
│   ├── storage-layer/             # SQLite/Postgres/Mongo/Elasticsearch/vector-DB facade
│   ├── ueba-engine/                # UEBA: per-entity behavior baselines (EWMA) + Isolation Forest
│   │                               # across 6 entity types, 5 real detectors (insider threat,
│   │                               # compromised account, credential abuse, lateral movement,
│   │                               # abnormal login), composite 0-100 risk score
│   ├── soar-engine/                # SOAR: 9 automated playbook actions (isolate endpoint, kill
│   │                               # process, block IP, disable account, quarantine file, notify
│   │                               # Slack/Teams, Jira/ServiceNow tickets) with approval workflows,
│   │                               # simulation mode, rollback, versioned playbooks, audit log
│   ├── attack-simulator/          # 9 safe macOS attack simulations
│   ├── dataset-pipeline/          # auto-labeled dataset generation from simulations
│   ├── soc-dashboard-api/         # FastAPI backend for the dashboard
│   └── soc-dashboard/             # React + TypeScript dashboard SPA
├── docker/                        # nginx, Zeek, monitoring configs
├── docker-compose.yml             # full stack, with agent/siem/monitoring/streaming profiles
├── DEPLOYMENT.md                  # production deployment guide
└── docs/                          # this documentation set
```

Every service directory has its own `README.md` with design decisions
specific to that component — start there for implementation detail; this
top-level README and `docs/` are the system-wide view.

## Quick start

```bash
git clone <this-repo> AISOC && cd AISOC
cp .env.example .env          # fill in what you have; every value is optional
docker compose up -d          # core stack: nginx, dashboard, API, redis, elasticsearch, pipeline engines
open http://localhost          # dashboard, served through the nginx edge proxy
```

Full local (non-Docker) setup, per-service virtualenvs, and Docker Compose
profile combinations are in [`docs/INSTALLATION.md`](docs/INSTALLATION.md).

## Documentation

| Document | Covers |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | System, data-flow, deployment, and sequence diagrams |
| [`docs/KAFKA_STREAMING_ARCHITECTURE.md`](docs/KAFKA_STREAMING_ARCHITECTURE.md) | Kafka event-streaming pipeline: topic design, producer/consumer semantics, DLQ/retry/backpressure/EOS/replay, migration strategy |
| [`docs/FEATURE_STORE_ARCHITECTURE.md`](docs/FEATURE_STORE_ARCHITECTURE.md) | Feature store: entities, 12 feature categories, online/offline storage, sliding windows, versioning, point-in-time correctness |
| [`docs/MODEL_MONITORING_ARCHITECTURE.md`](docs/MODEL_MONITORING_ARCHITECTURE.md) | Model monitoring: registry/versioning, classification metrics, drift detection, retraining triggers, shadow/canary deployment |
| [`docs/EXPLAINABLE_AI_ARCHITECTURE.md`](docs/EXPLAINABLE_AI_ARCHITECTURE.md) | Explainable AI: real SHAP attribution, decision paths, historical comparison, MITRE/risk/remediation reasoning, LLM summaries |
| [`docs/THREAT_INTEL_EXPANSION_ARCHITECTURE.md`](docs/THREAT_INTEL_EXPANSION_ARCHITECTURE.md) | Threat intel expansion: STIX 2.1/TAXII 2.1/MISP/OpenCTI, IOC correlation, threat-actor/campaign/ATT&CK mapping, confidence scoring |
| [`docs/UEBA_ARCHITECTURE.md`](docs/UEBA_ARCHITECTURE.md) | UEBA: entity modeling across 6 types, EWMA baselines, per-entity-type Isolation Forest, 5 detectors, composite scoring |
| [`docs/SOAR_ARCHITECTURE.md`](docs/SOAR_ARCHITECTURE.md) | SOAR: 9 playbook actions, reversibility classification, resumable approval-gated run/step engine, versioned playbooks, first write-capable dashboard proxy |
| [`services/detection-engineering-platform/README.md`](services/detection-engineering-platform/README.md) | Detection engineering platform: Sigma + custom YAML rules, condition AST, versioning/audit store, stateless + stateful (threshold/correlation/sequence/temporal/behavioral) execution, risk aggregation, testing/simulation |
| [`docs/INSTALLATION.md`](docs/INSTALLATION.md) | Local dev setup, Docker Compose, environment variables |
| [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) | Using the dashboard, running simulations, reading alerts |
| [`docs/SCREENSHOTS.md`](docs/SCREENSHOTS.md) | Reproducible capture guide for every dashboard view |
| [`docs/DEVELOPER_GUIDE.md`](docs/DEVELOPER_GUIDE.md) | Codebase structure, extending each engine, testing conventions |
| [`docs/API.md`](docs/API.md) | Dashboard REST + WebSocket API reference |
| [`docs/MITRE_ATTACK_MAPPING.md`](docs/MITRE_ATTACK_MAPPING.md) | Every implemented detection mapped to real ATT&CK technique IDs |
| [`docs/ENTERPRISE_SECURITY_REVIEW.md`](docs/ENTERPRISE_SECURITY_REVIEW.md) | Full security audit — architecture flaws, race conditions, FP/FN sources, and what was fixed |
| [`docs/FUTURE_SCOPE.md`](docs/FUTURE_SCOPE.md) | Roadmap beyond the current implementation |
| [`docs/RESEARCH_PAPER.md`](docs/RESEARCH_PAPER.md) | Academic-style writeup of the system's design and evaluation |
| [`docs/PRESENTATION.md`](docs/PRESENTATION.md) | Slide-by-slide talking points for demoing the project |
| [`docs/INTERVIEW_QA.md`](docs/INTERVIEW_QA.md) | Interview-style Q&A on design decisions and trade-offs |
| [`DEPLOYMENT.md`](DEPLOYMENT.md) | Production deployment: TLS, scaling, backups, hardening, CI/CD |

## Tech stack

| Layer | Technology |
|---|---|
| Host agent | Python, `psutil`, `watchdog`, macOS Unified Logging (`log stream`) |
| Backend engines | Python 3.12, async I/O, `pytest`/`pytest-asyncio` |
| ML | `scikit-learn`, `xgboost`, `sentence-transformers` |
| LLM | Anthropic Claude, OpenAI, local Ollama (chained fallback) |
| Event pipeline | `asyncio`, `websockets`, `watchfiles` |
| Dashboard API | FastAPI, `uvicorn`, Redis pub/sub |
| Dashboard SPA | React 18, TypeScript, Vite, Tailwind CSS, Chart.js |
| Storage | SQLite, PostgreSQL, MongoDB, Elasticsearch, ChromaDB |
| SIEM integration | Zeek, Wazuh (optional `siem` profile) |
| Monitoring | Prometheus, Grafana, cAdvisor, node-exporter (optional `monitoring` profile) |
| Containerization | Docker multi-stage builds, Docker Compose, nginx edge proxy |
| CI/CD | GitHub Actions (per-service test matrix, Docker build matrix, GHCR push, gated deploy) |

## Testing

Every backend service has a real `pytest` suite exercised against real
dependencies where practical (a real local Redis, a real local Postgres/
Mongo/Elasticsearch, real HTTP servers, real WebSocket connections, a
real local Kafka broker, real trained models, real LLM calls with
recorded fallback behavior) rather than mocks standing in for the thing
being tested. Current counts:

| Service | Test functions |
|---|---|
| `log-collection-engine` | 28 |
| `endpoint-telemetry-framework` | 151 |
| `kafka-streaming-layer` | 40 |
| `log-normalization-engine` | 38 |
| `threat-detection-engine` | 47 |
| `detection-engineering-platform` | 201 |
| `feature-store` | 65 |
| `model-monitor` | 68 |
| `ai-engine` | 45 |
| `llm-security-analyst` | 50 |
| `event-pipeline` | 27 |
| `alert-engine` | 66 |
| `threat-intel-engine` | 147 |
| `storage-layer` | 30 |
| `dataset-pipeline` | 38 |
| `soc-dashboard-api` | 50 |
| `explainable-ai` | 87 |
| `ueba-engine` | 87 |
| `soar-engine` | 72 |
| **Total** | **~1337** |

(Grew from ~408 during the enterprise security review pass — see
[`docs/ENTERPRISE_SECURITY_REVIEW.md`](docs/ENTERPRISE_SECURITY_REVIEW.md)'s
"Fixed in this pass" section for what those +56 tests cover — then to
~615 with the addition of `endpoint-telemetry-framework`'s 151, three of
which are permanent regression tests for real concurrency/timing bugs
live testing caught during that build (see that service's own
[`README.md`](agents/endpoint-telemetry-framework/README.md)); to ~655
with `kafka-streaming-layer`'s 40 tests, all run against a real local
Kafka broker rather than a mocked one; to ~720 with `feature-store`'s
65 tests, run against a real local Redis, real SQLite, and a real
(skip-if-unavailable) Postgres instance; to ~788 with `model-monitor`'s
68 tests — real scikit-learn metrics checked against hand-computed
confusion matrices and real SciPy statistical drift tests against real
distributions, not just "runs without error"; to ~880 with
`explainable-ai`'s 87 tests (real SHAP `TreeExplainer` attributions
against real trained models, plus a schema-parity guard against
`ai-engine`'s real feature extraction) and 5 new `soc-dashboard-api`
tests for its `/api/explain` proxy route; to ~1081 with
`detection-engineering-platform`'s 201 tests — a real recursive-descent
condition parser (not `eval()`) exercised against Sigma's full condition
mini-language, real sliding-window stateful executors for all five
multi-event rule types (threshold/correlation/sequence/temporal/
behavioral), a permanent regression test for a temporal-bucketing bug
live testing caught during that build, and nine sample rules each
verified end-to-end against a hand-authored fixture through the
platform's own rule tester — see
[`services/detection-engineering-platform/README.md`](services/detection-engineering-platform/README.md);
to ~1170 with `threat-intel-engine`'s expansion from 58 to 147 tests —
real STIX 2.1 pattern parsing (including a regression guard for a
compound-pattern misparse caught live), a real TAXII 2.1
discover→collections→objects flow, real MISP/OpenCTI request-response
shapes, and IOC correlation/confidence-scoring tests, all added without
changing a single existing test's expected behavior — see
[`docs/THREAT_INTEL_EXPANSION_ARCHITECTURE.md`](docs/THREAT_INTEL_EXPANSION_ARCHITECTURE.md);
to ~1257 with `ueba-engine`'s 87 tests — a real online EWMA baseline
verified against a hand-computed convergence and both zero-variance
edge cases, a real scikit-learn `IsolationForest` fit/score/save/load
round-trip, all five detectors verified to both fire on a realistic
trigger and stay silent just below threshold, and a full synthetic
brute-force/lateral-movement attack scenario run through the real
`UEBAEngine` orchestrator end to end (a 14:00 UTC attack correctly
triggering `credential_abuse`/`lateral_movement`/`abnormal_login` while
`insider_threat` correctly stayed silent, since the attack wasn't
off-hours) — see
[`docs/UEBA_ARCHITECTURE.md`](docs/UEBA_ARCHITECTURE.md); and to ~1337
with `soar-engine`'s 72 tests plus 12 new `soc-dashboard-api` tests for
its `/api/soar/*` proxy — a real disposable subprocess spawned and
actually killed (with a permanent regression test for a real zombie-
process bug live testing caught: a killed child stays visible to
`os.kill(pid, 0)` until reaped), a real file quarantined and restored
byte-for-byte with its original permission bits, real HTTP round trips
against a local test server for every notification/ticketing action
(including a real mrkdwn-injection escaping check), and a real
end-to-end scenario where a detection appended to a tailed file
auto-triggers a playbook through the actual background worker thread —
see [`docs/SOAR_ARCHITECTURE.md`](docs/SOAR_ARCHITECTURE.md).)

`attack-simulator` has no `pytest` suite by design — it's verified by
direct execution (`run_all.sh`) with process/socket/file-leak checks
afterward, since its correctness claim ("this had a real, observable
effect and left nothing behind") isn't a unit-testable property.

## License

Educational / research project. Attack simulations are loopback-only and
structurally incapable of affecting third parties — see
[`services/attack-simulator/README.md`](services/attack-simulator/README.md)
for the full safety design before running them on any host you don't own.
