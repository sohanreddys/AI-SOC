# Installation

Two paths: **Docker Compose** (recommended — brings up the whole stack
with correct wiring in one command) or **local per-service** (useful for
active development on a single engine, or on macOS where the host agent's
Unified Logging collectors need to run natively rather than in a Linux
container).

## Option A — Docker Compose (recommended)

### Prerequisites

- Docker Engine 24+ and the Compose v2 plugin (`docker compose version`).
  On macOS without Docker Desktop, [Colima](https://github.com/abiosoft/colima)
  works as a lightweight alternative (`colima start`, then Docker Compose
  commands work unchanged).
- 4 vCPU / 8 GB RAM minimum for the core profile.
- Ports `80` (and `443` if TLS is configured) free on the host.

### Steps

```bash
git clone <this-repo> AISOC && cd AISOC
cp .env.example .env
```

Edit `.env` and fill in whatever you actually have — every variable is
individually optional; each service degrades to an honestly-disclosed
"not configured" state rather than failing to start (see
[`../.env.example`](../.env.example) for the full annotated list and which
service reads each variable).

```bash
docker compose up -d
```

This starts the **core profile**: `nginx`, `soc-dashboard`,
`soc-dashboard-api`, `redis`, `elasticsearch`, and every backend pipeline
engine (`log-normalization-engine`, `threat-detection-engine`, `ai-engine`,
`llm-security-analyst`, `event-pipeline`, `alert-engine`,
`threat-intel-engine`).

```bash
open http://localhost          # dashboard, via the nginx edge proxy
curl http://localhost/api/system/health
```

Check everything came up healthy:

```bash
docker compose ps
```

### Optional profiles

```bash
docker compose --profile monitoring up -d   # + Prometheus, Grafana, node-exporter, cadvisor, redis-exporter
docker compose --profile siem up -d         # + Zeek, Wazuh indexer + manager (needs a one-time cert bootstrap — see DEPLOYMENT.md §9)
docker compose --profile agent up -d log-collection-engine   # Linux-only host agent, network_mode: host
```

Combine as needed: `docker compose --profile monitoring --profile siem up -d`.

### Training the AI engine's models

The classical ML models aren't baked into the `ai-engine` image (no
training data exists at build time). Before relying on `ai-engine`'s
anomaly scoring for real:

```bash
docker compose run --rm ai-engine python main.py train \
  --events /data/logs/normalized/normalized_events.jsonl \
  --detections /data/logs/detections/detections.jsonl \
  --models-dir /data/models
```

### Scaling the dashboard API

```bash
docker compose up -d --scale soc-dashboard-api=3
```

Safe to run without touching any config — `nginx` re-resolves the service
name every 10 seconds and `AISOC_REDIS_URL` fans live alerts out across
however many replicas are running (see
[`ARCHITECTURE.md` §3](ARCHITECTURE.md#3-real-time-path--event-pipeline-and-websocket-fan-out)).

### Tearing down

```bash
docker compose down             # stop and remove containers, keep volumes (data persists)
docker compose down -v          # also remove volumes (destroys all collected data — confirm before running)
```

Full production rollout (TLS, backups, hardening checklist) is in
[`../DEPLOYMENT.md`](../DEPLOYMENT.md).

## Option B — Local per-service setup

Useful for active development on one engine, or for running
`log-collection-engine` natively on macOS (its Unified Logging, auth-log,
and crash-report collectors are macOS-only and don't run inside a Linux
container — see that agent's own README).

### Prerequisites

- Python 3.12+ (the Docker images pin `python:3.12-slim`; this repo's own
  development venvs were built against 3.14 — either works, since nothing
  here uses version-specific syntax beyond 3.10's `match`/union-type
  hints).
- Node.js 20+ and npm, for the dashboard frontend.
- macOS, if running `log-collection-engine` natively (for its
  Unified-Logging-based collectors).

### Pattern common to every Python service

Each service is a self-contained package with its own `requirements.txt`
and `.venv`:

```bash
cd services/<service-name>
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest                          # verify the service's own test suite passes
```

### Running the pipeline locally, in order

Each engine defaults to reading from and writing to a shared `logs/`
directory at the repo root (`--input-dir`/`--output-dir` flags override
this). Start them in dependency order, each in its own terminal /
`--mode once` for a single pass:

```bash
# 1. Host agent (macOS)
cd agents/log-collection-engine
source .venv/bin/activate
python main.py run                      # or: scripts/install_service.sh for a launchd-managed background service

# 2. Normalization
cd services/log-normalization-engine
source .venv/bin/activate
python main.py --mode follow            # --mode once for a single batch pass

# 3. Detection
cd services/threat-detection-engine
source .venv/bin/activate
python main.py --mode follow

# 4. AI enrichment (after training — see below)
cd services/ai-engine
source .venv/bin/activate
python main.py run --mode follow        # --no-llm to skip the LLM summarizer/root-cause steps

# 5. LLM security analyst (one-shot, run on demand)
cd services/llm-security-analyst
source .venv/bin/activate
python main.py analyze \
  --events ../../logs/normalized/normalized_events.jsonl \
  --detections ../../logs/detections/detections.jsonl \
  --provider chain                      # claude → openai → local Ollama fallback

# 6. Alerting, threat intel, real-time pipeline (each independent, run as needed)
cd services/alert-engine        && source .venv/bin/activate && python -m alert_engine.main run
cd services/threat-intel-engine && source .venv/bin/activate && python -m threat_intel.main run
cd services/event-pipeline      && source .venv/bin/activate && python -m pipeline.main
```

Training the AI engine's models locally (same command shape as the Docker
form above, without `docker compose run`):

```bash
cd services/ai-engine
python main.py train \
  --events ../../logs/normalized/normalized_events.jsonl \
  --detections ../../logs/detections/detections.jsonl \
  --models-dir ./models
```

### Dashboard API + frontend

```bash
cd services/soc-dashboard-api
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

```bash
cd services/soc-dashboard
npm install
npm run dev                     # Vite dev server; .env.development points it at localhost:8000
```

Open `http://localhost:5173`. Without any pipeline data present, the API
serves clearly-flagged demo data (`is_demo_data: true` in every response)
rather than empty or fabricated-as-real results — see
[`USER_GUIDE.md`](USER_GUIDE.md#demo-mode-vs-live-mode).

### Attack simulator (macOS only)

```bash
cd services/attack-simulator
./run_all.sh                    # runs all 9 simulations sequentially
./cleanup.sh                    # verifies no process/socket/file artifacts remain
```

Read [`../services/attack-simulator/README.md`](../services/attack-simulator/README.md)
before running — every simulation is loopback-only and non-destructive by
design, but understand what each one does before running it on a host you
care about.

### Dataset pipeline (macOS only, depends on attack-simulator)

```bash
cd services/dataset-pipeline
python main.py run              # collect (baseline + all 9 simulations) + build (label/split/export) in one shot
```

Output lands in `datasets/` at the repo root: JSON, CSV, and embedding
exports, pre-split into train/validation/test.

## Verifying installation

Regardless of path, confirm the pipeline is actually flowing:

```bash
# Docker
curl -s http://localhost/api/system/health | python3 -m json.tool

# Local
curl -s http://localhost:8000/api/system/health | python3 -m json.tool
```

A healthy response lists every known service with a `status` of
`healthy`/`stale`/`unknown` and an `is_demo_data` flag — `true` until real
pipeline output exists, `false` once real detections have been written and
read by the API. This is the same honest-degradation pattern used
throughout the project: the health check reports what's actually true,
never a fabricated "all green."
