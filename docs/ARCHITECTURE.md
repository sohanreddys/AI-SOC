# Architecture

## 1. System overview

The system is a linear pipeline with fan-out at the edges: telemetry flows
one direction (collect → normalize → detect → enrich → alert), while three
consumers (dashboard, storage, alerting) read from that pipeline's output
independently, each at their own pace, off a shared JSONL-file substrate
(a Docker named volume in the containerized deployment, a shared `logs/`
directory in local dev).

```mermaid
flowchart TB
    subgraph Host["macOS / Linux Host"]
        LCE["log-collection-engine\n(Unified Log, auth, process, network, file monitors)\nOR endpoint-telemetry-framework\n(12 plugins + persistence correlation, macOS-primary)"]
    end

    LCE -->|"raw/*.jsonl"| LNE["log-normalization-engine\n8 source parsers → canonical schema\n+ MITRE pre-mapping"]
    LNE -->|"normalized/*.jsonl"| TDE["threat-detection-engine\n6 rule + 6 behavioral detectors\n10 threat categories"]
    TDE -->|"detections/*.jsonl"| AIE["ai-engine\nIsolation Forest / RF / XGBoost\n+ LLM incident summarizer"]
    TDE --> LSA["llm-security-analyst\nroot-cause analysis, playbooks"]
    TDE --> TIE["threat-intel-engine\nAbuseIPDB / VirusTotal / OTX /\nOpenPhish / URLHaus enrichment"]
    TDE --> AE["alert-engine\nemail / Slack / Discord / webhook /\ndesktop / SMS, dedup + escalation"]
    AIE -->|"ai_findings/*.jsonl"| SL["storage-layer\nSQLite / Postgres / Mongo /\nElasticsearch / vector DB"]
    TDE --> EP["event-pipeline\nasync bus, WebSocket broadcast"]
    EP --> API["soc-dashboard-api\nFastAPI + Redis pub/sub"]
    API --> UI["soc-dashboard\nReact SPA"]
    SL -.-> API

    subgraph Offline["Offline / Training"]
        SIM["attack-simulator\n9 safe macOS simulations"] --> DP["dataset-pipeline\nauto-label, split, embed, export"]
        DP -.->|"trains"| AIE
    end
```

## 2. Data flow — the shared-volume contract

Every backend engine is a **long-running file-watch process**, not an RPC
server. They agree on one thing: file layout under a shared logs root.

```mermaid
flowchart LR
    subgraph Volume["shared logs volume (aisoc_logs)"]
        raw["raw/*.jsonl"]
        norm["normalized/normalized_events.jsonl"]
        det["detections/detections.jsonl"]
        ai["ai_findings/*.jsonl"]
    end

    LCE["log-collection-engine\nor endpoint-telemetry-framework"] -->|writes| raw
    raw -->|watches, appends| LNE["log-normalization-engine"]
    LNE -->|writes| norm
    norm -->|watches, appends| TDE["threat-detection-engine"]
    TDE -->|writes| det
    det -->|watches| AIE["ai-engine"]
    det -->|watches| AE["alert-engine"]
    det -->|watches| EP["event-pipeline"]
    det -->|watches| TIE["threat-intel-engine"]
    AIE -->|writes| ai
```

This design decision (file-watch over RPC) means: any engine can be
restarted independently without the others noticing beyond a brief lag,
new consumers can be added by pointing them at an existing file with zero
changes to the producer, and the entire pipeline runs identically whether
one engine is a local process or a container — the volume is the only
integration point.

## 3. Real-time path — event pipeline and WebSocket fan-out

```mermaid
sequenceDiagram
    participant TDE as threat-detection-engine
    participant EP as event-pipeline (EventBus)
    participant WS as websocket_broadcaster
    participant API as soc-dashboard-api
    participant R as Redis (pub/sub)
    participant C1 as Dashboard client A
    participant C2 as Dashboard client B

    TDE->>EP: new detection (file append, watched via watchfiles)
    EP->>WS: fan out to bounded per-subscriber queue
    WS-->>API: broadcast over WebSocket
    Note over API: soc-dashboard-api also generates<br/>its own periodic alert ticks (demo mode)<br/>or re-reads detections.jsonl (live mode)
    API->>R: PUBLISH aisoc:live {alert payload}
    R-->>API: fan out to every subscribed replica
    API-->>C1: push over /ws/live
    API-->>C2: push over /ws/live (different replica, same message)
```

The Redis pub/sub hop exists specifically for horizontal scaling:
`soc-dashboard-api`'s `ConnectionManager` is per-process, so a client
connected to replica A would never see an alert noticed by replica B
without something both replicas can see bridging them. This was verified
live — scaling to 3 replicas and confirming a single WebSocket connection
received distinct alerts from all 3 replicas' independent timers, proving
the fan-out isn't just local echo.

## 4. Deployment topology (Docker Compose)

```mermaid
flowchart TB
    Internet((Internet)) --> nginx["nginx\n:80 / :443\nrate limiting, security headers,\ndynamic upstream resolution"]
    nginx -->|"/ "| dash["soc-dashboard\n(static React build)"]
    nginx -->|"/api/, /ws/"| api["soc-dashboard-api\n(N replicas)"]
    api <--> redis[("redis\npub/sub + cache")]
    api -.->|read-only| logsvol[("aisoc_logs\nnamed volume")]

    subgraph engines["Pipeline engines (single instance each)"]
        lne[log-normalization-engine]
        tde[threat-detection-engine]
        aie[ai-engine]
        lsa[llm-security-analyst]
        ep[event-pipeline]
        ae[alert-engine]
        tie[threat-intel-engine]
    end
    engines <-->|read/write| logsvol
    aie <--> modelsvol[("aisoc_models\nnamed volume")]

    es[("elasticsearch\n8.15")] -.->|available, not yet wired| engines

    subgraph siemprofile["siem profile"]
        zeek[zeek]
        wazuhidx[wazuh.indexer]
        wazuhmgr[wazuh.manager]
    end

    subgraph monprofile["monitoring profile"]
        prom[prometheus] --> graf[grafana]
        node[node-exporter] --> prom
        cadv[cadvisor] --> prom
        redisexp[redis-exporter] --> prom
    end

    subgraph agentprofile["agent profile (Linux host)"]
        lce["log-collection-engine\n(network_mode: host, pid: host)"]
    end
    lce -->|writes| logsvol
```

`nginx` is the only container with a published host port **in the core
profile** — the `siem` profile publishes `wazuh.manager`'s enrollment
ports and the `monitoring` profile publishes `grafana`'s, both
intentionally. See [`../DEPLOYMENT.md`](../DEPLOYMENT.md) for the full
production rollout of this topology (TLS, scaling, backups, hardening)
and [`ENTERPRISE_SECURITY_REVIEW.md`](ENTERPRISE_SECURITY_REVIEW.md) for
the full audit this correction came out of.

`endpoint-telemetry-framework` (macOS-primary; see
[`agents/endpoint-telemetry-framework/README.md`](../agents/endpoint-telemetry-framework/README.md))
is not in this diagram — it's honestly not containerized. It writes to
the same `raw/*.jsonl` contract, but runs natively via
`scripts/install_service.sh` (a per-user `launchd` service), the same
way `log-collection-engine` itself runs on a macOS host today outside
the Linux-only `agent` profile's container. Containerizing it is real,
disclosed follow-up work, not silently pretended to already exist.

## 5. Detection engine internals

```mermaid
flowchart LR
    ev["normalized event"] --> rules["Rule engine\n(stateless, 1 event at a time)"]
    ev --> behav["Behavior engine\n(stateful, sliding windows)"]
    rules --> categorize["10 threat categories"]
    behav --> categorize
    categorize --> mitre["MITRE technique lookup\n(category → fixed technique list)"]
    categorize --> risk["Risk + severity scoring"]
    mitre --> out["Detection record\n(detections.jsonl)"]
    risk --> out
```

The rule engine is 6 stateless, single-event detectors (port scanning,
suspicious downloads, malware behavior markers, reverse-shell indicators,
DNS tunneling patterns, credential-attack patterns). The behavior engine
is 6 stateful detectors that track sliding windows across events per
host/process (repeated auth failures, persistence file writes followed by
network activity, privilege-escalation sequences, lateral-movement
patterns, exfiltration volume thresholds, ransomware-like mass file
writes). Every category maps to a fixed, curated MITRE ATT&CK technique
list — see [`MITRE_ATTACK_MAPPING.md`](MITRE_ATTACK_MAPPING.md).

## 6. AI / LLM layer

```mermaid
flowchart TB
    det["detections.jsonl"] --> feat["Feature engineering\n(numeric + categorical)"]
    det --> emb["Sentence embeddings\n(all-MiniLM-L6-v2)"]
    feat --> iso["Isolation Forest\n(unsupervised anomaly score)"]
    feat --> rf["Random Forest\n(weak-supervision classifier)"]
    feat --> xgb["XGBoost\n(x2: severity + category)"]
    emb --> sim["Embedding similarity search\n(nearest historical incidents)"]
    iso --> agg["Aggregated AI finding"]
    rf --> agg
    xgb --> agg
    sim --> agg
    agg --> llm["LLM incident summarizer\n(Claude → OpenAI → Ollama)"]
    llm --> out["ai_findings/*.jsonl"]
```

Classical ML models are trained via **weak supervision** — the rule
engine's own outputs become training labels, since no hand-labeled
dataset exists at cold start. `dataset-pipeline`'s auto-labeled,
simulation-driven dataset (§7 below) is the alternative, ground-truth
training source once available.

## 7. Dataset generation pipeline

```mermaid
sequenceDiagram
    participant O as CollectionOrchestrator
    participant LCE as log-collection-engine (subprocess)
    participant SIM as attack-simulator scripts
    participant L as labeling.py
    participant SP as splitting.py
    participant EX as export.py

    O->>LCE: start, collect normal baseline (N seconds)
    O->>SIM: run each of 9 simulations sequentially, record wall-clock windows
    Note over O: window→(category, MITRE technique) map is explicit,<br/>not inferred from filenames
    O->>L: label every collected event by time-window overlap
    L->>SP: stratified train/validation/test split
    SP->>EX: export JSON + CSV + sentence embeddings
```

Ground-truth labels come from **exact collection-window overlap**, not a
classifier — an event is labeled `port_scan` if and only if it occurred
during the recorded wall-clock window in which `01_port_scan.sh` was
running. This is deterministic and auditable, at the cost of requiring a
live collection run rather than being retroactively applicable to
arbitrary historical logs.

## 8. Design principles that recur across every service

- **File-watch over polling, everywhere in the hot path** —
  `watchdog`/`watchfiles` event-driven notification, not periodic
  directory scans.
- **Stateless where possible, explicit state where not** — rule detectors
  and MITRE mappers are pure functions of one event; only the behavior
  engine and dedup/suppression logic carry state, and that state's shape
  is a first-class, tested type.
- **Fail honest, not silent** — every optional dependency (an unset API
  key, an unreachable Redis, a missing trained model) degrades to a
  disclosed "not configured" / "local-only" / "demo mode" state rather
  than either crashing or silently pretending to work.
- **One shared substrate, many independent readers** — the JSONL-over-
  shared-volume contract (§2) is what lets every engine be developed,
  tested, and deployed independently.
