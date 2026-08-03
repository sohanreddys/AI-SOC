# AI-SOC — Production Deployment Guide

This document covers taking the stack defined in [`docker-compose.yml`](docker-compose.yml)
from a local `docker compose up` to a real, internet-adjacent production
deployment: architecture, prerequisites, secrets, TLS, scaling, backups,
monitoring, hardening, and upgrade/rollback.

It assumes you've already read the per-service READMEs (each service's
design decisions live there, not here) and is scoped to the concerns that
only exist once this stops being a laptop demo.

---

## 1. Architecture

```
                              Internet
                                 │
                          ┌──────▼──────┐
                          │    nginx    │  ← sole published port (80/443)
                          │  (edge/TLS) │
                          └──────┬──────┘
                 ┌───────────────┼───────────────┐
                 │                               │
         ┌───────▼───────┐               ┌───────▼────────┐
         │  soc-dashboard │               │ soc-dashboard-  │  ← scalable (N replicas)
         │  (React, static)│              │ api (FastAPI)   │
         └────────────────┘               └───────┬────────┘
                                                    │ pub/sub (WebSocket fan-out)
                                            ┌───────▼────────┐
                                            │      redis      │
                                            └─────────────────┘
                                                    ▲
                                     ┌──────────────┼──────────────────────┐
                                     │              │                      │
                          ┌──────────▼─────┐ ┌──────▼───────┐   ┌──────────▼─────────┐
                          │ log-normalization│ │threat-detection│  │  ai-engine /       │
                          │     -engine      │ │    -engine     │  │ llm-security-analyst│
                          └──────────┬───────┘ └──────┬────────┘  └──────────┬─────────┘
                                     │                 │                     │
                                     └────────┬────────┴──────────┬──────────┘
                                              (shared aisoc_logs volume: raw → normalized → detections → ai_findings)
                                                        │
                          ┌─────────────────┬───────────┴───────────┬──────────────────┐
                          │                 │                       │                  │
                  ┌───────▼──────┐  ┌───────▼───────┐      ┌────────▼───────┐  ┌───────▼────────┐
                  │ event-pipeline│  │  alert-engine  │      │threat-intel-   │  │  elasticsearch  │
                  │  (WS/queue)   │  │(email/slack/...)│     │    engine      │  │ (storage-layer) │
                  └───────────────┘  └────────────────┘      └────────────────┘  └─────────────────┘

  optional profiles:
    agent      → log-collection-engine (host agent, Linux, network_mode: host + pid: host)
    siem       → zeek, wazuh.indexer, wazuh.manager
    monitoring → prometheus, grafana, node-exporter, cadvisor, redis-exporter
```

Every backend engine communicates only through the shared `aisoc_logs`
Docker volume (JSONL files, same mechanism used outside Docker) — there is
no service-to-service RPC to secure or version beyond the dashboard API's
own HTTP/WebSocket surface. `nginx` is the only container with a published
host port **in the core profile**. This stops being true the moment the
`siem` or `monitoring` profiles are enabled: `wazuh.manager` publishes
`1514/udp` + `1515/tcp` directly, and `grafana` publishes
`${AISOC_GRAFANA_PORT:-3000}`. Both are intentional (agent enrollment and
operator dashboard access respectively need a reachable port), but they
mean the security-hardening checklist item below ("only nginx shows a
`0.0.0.0:PORT->PORT` mapping") only applies to a core-profile-only
deployment — confirm `docker compose ps` against whichever profiles are
actually running, not against this diagram.

## 2. Prerequisites

- A Linux host (the `agent` profile's `network_mode: host` for
  `log-collection-engine` is Linux-only; every other service is portable).
  4 vCPU / 8 GB RAM minimum for the core profile; add ~2 GB if running
  `siem` (Wazuh + Zeek) and ~1 GB for `monitoring`.
- Docker Engine 24+ and the Compose v2 plugin (`docker compose version`).
- A DNS record pointed at the host if you want a real TLS certificate
  (self-signed works for IP-only access but every browser will warn).
- Outbound internet access for: threat-intel provider APIs, the LLM
  provider APIs (Anthropic/OpenAI), and — once — pulling the Wazuh/Zeek/
  Elasticsearch images.

## 3. Secrets and environment configuration

```bash
cp .env.example .env
```

Every variable in `.env.example` is individually optional — each service
degrades honestly (logs "not configured", skips the feature) rather than
refusing to start, per every service's own design (see each README). Fill
in only what you actually have:

| Group | Variables | Needed for |
|---|---|---|
| Dashboard fan-out | `AISOC_REDIS_URL` | Only matters once `soc-dashboard-api` is scaled >1 replica (§5) |
| LLM providers | `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `AISOC_LLM_PROVIDER` | `llm-security-analyst`, `ai-engine`'s summarization |
| Alerting | `AISOC_SMTP_*`, `AISOC_SLACK_WEBHOOK_URL`, `AISOC_DISCORD_WEBHOOK_URL`, `AISOC_ALERT_WEBHOOK_URL`, `AISOC_TWILIO_*` | `alert-engine` channels — each is independently optional |
| Threat intel | `AISOC_ABUSEIPDB_API_KEY`, `AISOC_VIRUSTOTAL_API_KEY`, `AISOC_OTX_API_KEY`, `AISOC_URLHAUS_AUTH_KEY` | `threat-intel-engine` providers — OpenPhish alone needs no key |
| Monitoring | `GRAFANA_ADMIN_PASSWORD` | `monitoring` profile — **change from the default before exposing Grafana** |
| SIEM | `WAZUH_INDEXER_PASSWORD` | `siem` profile bootstrap (§8) |

**Do not commit `.env`.** The repo root's [`.gitignore`](.gitignore)
excludes it; double-check with `git status` before any commit that
touches this directory regardless — a prior version of this checkout
shipped a live `.env` byte-identical to `.env.example` (default
`GRAFANA_ADMIN_PASSWORD`/`WAZUH_INDEXER_PASSWORD` included) with no
`.gitignore` anywhere in the repo, which is exactly the failure mode this
warning exists to prevent. See
[`docs/ENTERPRISE_SECURITY_REVIEW.md`](docs/ENTERPRISE_SECURITY_REVIEW.md)
§2.2 for the full incident. Regenerate every credential in `.env` before
any deployment beyond local development — don't assume values copied
from `.env.example` were ever meant to be used as-is.

For anything beyond a single-host deployment, prefer your platform's
secret store (Docker Swarm secrets, a cloud provider's secrets manager, or
at minimum file permissions of `600` on `.env`) over plain environment
variables in `docker-compose.yml`.

## 4. TLS

`docker/nginx/nginx.conf` ships with a commented-out HTTPS `server`
block. To enable it:

1. Obtain a certificate. Simplest path — run certbot on the host (not in
   a container, to keep this guide's scope small) against the `:80`
   server block already listening, using the webroot or standalone
   method, or terminate TLS on a cloud load balancer in front of `nginx`
   instead and skip this section entirely.
2. Mount the cert pair into the nginx container:
   ```yaml
   # docker-compose.yml, nginx service
   volumes:
     - ./docker/nginx/nginx.conf:/etc/nginx/nginx.conf:ro
     - /etc/letsencrypt/live/yourdomain/fullchain.pem:/etc/nginx/certs/fullchain.pem:ro
     - /etc/letsencrypt/live/yourdomain/privkey.pem:/etc/nginx/certs/privkey.pem:ro
   ports:
     - "${AISOC_HTTP_PORT:-80}:80"
     - "443:443"
   ```
3. Uncomment the `server { listen 443 ssl; ... }` block in
   `docker/nginx/nginx.conf` and copy the three `location` blocks from the
   `:80` server into it.
4. Add `return 301 https://$host$request_uri;` to the `:80` server block
   so plain HTTP redirects.
5. Set up a renewal cron/systemd timer (`certbot renew`) plus a
   `docker compose restart nginx` (or an nginx reload) after renewal —
   nginx doesn't pick up a rotated cert file automatically.

## 5. Scaling

The only service designed to run multiple replicas is
`soc-dashboard-api`. Its `ConnectionManager` (in-process WebSocket
registry) is deliberately per-process; cross-replica live-alert delivery
is handled by [`app/live_notifier.py`](services/soc-dashboard-api/app/live_notifier.py)
publishing through Redis pub/sub (see that file's docstrings for the full
rationale). This is real, tested behavior — a
client connected to replica A does receive an alert noticed by replica
B — verified during this project's own containerized testing by scaling
to 3 replicas and confirming a single WebSocket connection received
distinct alert IDs from all 3 replicas' independent per-process timers.

```bash
docker compose up -d --scale soc-dashboard-api=3
```

nginx re-resolves the `soc-dashboard-api` service name every 10 seconds
(`resolver 127.0.0.11 valid=10s;` in `docker/nginx/nginx.conf`) rather
than caching one IP forever, so newly added or removed replicas are
picked up without an nginx restart. `AISOC_REDIS_URL` must be set (the
`.env.example` default of `redis://redis:6379/0` is correct for the
in-stack Redis) — with it unset, each replica silently falls back to
local-only fan-out and clients will miss alerts noticed by a different
replica.

The backend engines (`log-normalization-engine`, `threat-detection-engine`,
etc.) are single-instance by design — they're continuous file-watch
processes over one shared volume, and running more than one of the same
engine would just duplicate work, not add throughput. If ingest volume
outgrows a single host, the scaling unit is the whole engine pipeline
(shard by log source upstream), not container replica count.

## 6. Training the AI engine's models

`ai-engine`'s classical ML models (Isolation Forest, Random Forest,
XGBoost) aren't baked into the image — there's no training data available
at build time. Before its first real run, train against your own
collected data (or the [`datasets/`](datasets/) built by
`services/dataset-pipeline`):

```bash
docker compose run --rm ai-engine python main.py train \
  --events /data/logs/normalized/normalized_events.jsonl \
  --detections /data/logs/detections/detections.jsonl \
  --models-dir /data/models
```

This writes into the `aisoc_models` named volume, which the long-running
`ai-engine` service also mounts — no rebuild or restart needed
afterward, just start (or let it keep running; it picks up new model
files on its own schedule per its own design).

## 7. Backup strategy

Everything stateful lives in named Docker volumes:

| Volume | Contents | Backup priority |
|---|---|---|
| `aisoc_logs` | raw/normalized/detection/AI-finding JSONL — the pipeline's entire data trail | High — this is the SOC's record |
| `aisoc_models` | trained AI engine models | Medium — reproducible via §6, but retraining costs time |
| `es_data` | Elasticsearch indices (storage-layer's raw/parsed log repositories, once wired up) | High if in active use |
| `redis_data` | Redis's own persistence (pub/sub state is ephemeral by nature; nothing here is precious) | Low |
| `wazuh_indexer_data`, `wazuh_manager_data` | Wazuh's own alerts/config | Medium (siem profile only) |
| `grafana_data`, `prometheus_data` | dashboards, metrics history | Low — recreatable from provisioning configs in `docker/monitoring/` |

Simplest reliable approach — stop the writer, tar the volume, restart:

```bash
docker compose stop log-normalization-engine threat-detection-engine ai-engine \
  llm-security-analyst event-pipeline alert-engine threat-intel-engine
docker run --rm -v aisoc_aisoc_logs:/data -v "$PWD/backups":/backup \
  alpine tar czf /backup/aisoc_logs-$(date +%Y%m%d).tar.gz -C /data .
docker compose start log-normalization-engine threat-detection-engine ai-engine \
  llm-security-analyst event-pipeline alert-engine threat-intel-engine
```

For a live system where that stop/start window is unacceptable,
Elasticsearch snapshots (`_snapshot` API against a mounted repository
path) are the standard approach for `es_data`/Wazuh's indexer once
storage-layer's Elasticsearch backend is the system of record rather
than raw JSONL.

## 8. Monitoring and alerting

```bash
docker compose --profile monitoring up -d
```

Brings up Prometheus (`docker/monitoring/prometheus/prometheus.yml`),
Grafana (pre-provisioned with a Prometheus datasource and a 4-panel
infrastructure dashboard — `docker/monitoring/grafana/provisioning/`),
`node-exporter` (host metrics) and `cadvisor` (per-container metrics), and
`redis-exporter`. Grafana listens on `${AISOC_GRAFANA_PORT:-3000}` —
**change `GRAFANA_ADMIN_PASSWORD` in `.env` before exposing this port
publicly**; the default is `change-me` and is meant to be caught here.

This covers infrastructure health (CPU/memory/container restarts, Redis
throughput). It does not replace `alert-engine`, which is the SOC's own
security-event notification path (email/Slack/Discord/webhook/SMS) — the
two are complementary: Prometheus/Grafana watch the stack, alert-engine
watches what the stack detects.

## 9. SIEM integration (`siem` profile)

```bash
docker compose --profile siem up -d
```

Brings up Zeek (offline pcap replay by default — see
`docker/zeek/local.zeek`'s header for switching to live capture, which
needs `network_mode: host` and `NET_ADMIN`/`NET_RAW` capabilities, Linux
only) and Wazuh (indexer + manager).

**Wazuh's indexer requires a one-time TLS certificate bootstrap before
its first start** — it will not come up healthy without this, unlike
every other service in this stack:

```bash
# Generate certs using Wazuh's own cert tool (run once, before first `up`)
docker run --rm -v "$PWD/docker/wazuh/certs":/certs \
  wazuh/wazuh-certs-generator:0.0.2
# Mount the generated certs into wazuh.indexer / wazuh.manager per
# Wazuh's own multi-node deployment docs, then set
# WAZUH_INDEXER_PASSWORD in .env to match the indexer's bootstrap user.
```

Wazuh's alerts are a second, independent detection surface running
alongside `threat-detection-engine`'s own rule/behavior engines — they
are not merged into one pipeline in this deployment. Forwarding Wazuh
alerts into `alert-engine` or `storage-layer` is a real follow-up
integration, not something this compose file does today (documented
here rather than silently assumed).

Enrolling a macOS endpoint agent against `wazuh.manager` (port 1515) is
worth doing specifically because it covers OS territory the project's own
`log-collection-engine` — Unified-Logging-based by design — doesn't reach
the same way.

## 10. Host agent (`agent` profile, Linux only)

```bash
docker compose --profile agent up -d log-collection-engine
```

Runs `network_mode: host` + `pid: host` so `process_monitor` and
`network_monitor` see the real host process/socket namespace rather than
the container's own — without `pid: host` specifically, this container
would only ever observe itself. Uses `config/collectors.linux.yaml`
(disables the macOS-only `unified_log`/`auth_log`/`crash_report`
collectors present in the default config, since this agent variant only
ever runs on a Linux host inside this profile). On macOS, run
`log-collection-engine` natively via its own `launchd` install path
instead — see [`agents/log-collection-engine/README.md`](agents/log-collection-engine/README.md) —
`network_mode: host` doesn't work the same way in Docker Desktop on macOS.

## 11. Security hardening checklist

- [ ] `.env` is not committed and has restrictive file permissions (`chmod 600 .env`)
- [ ] `GRAFANA_ADMIN_PASSWORD` changed from the `change-me` default (monitoring profile)
- [ ] `WAZUH_INDEXER_PASSWORD` changed from the example default and meets Wazuh's complexity rules (siem profile)
- [ ] TLS enabled (§4) before any credential or alert data crosses a public network
- [ ] `AISOC_CORS_ORIGINS` left unset/empty unless the SPA is genuinely served from a separate origin — same-origin-via-nginx (the default) needs no CORS exposure at all
- [ ] Only `nginx`'s port is published to the host; confirm with `docker compose ps` that no other service shows a `0.0.0.0:PORT->PORT` mapping in production
- [ ] Elasticsearch's `xpack.security.enabled: false` (set for the single-node, internal-network-only default in this compose file) is turned back **on** — with real credentials — if Elasticsearch ever becomes multi-node or reachable outside the compose network
- [ ] Threat-intel and LLM provider API keys are scoped to the minimum permissions each provider allows (read-only lookup keys where the provider supports the distinction)
- [ ] `alert-engine`'s webhook channel secret (`AISOC_ALERT_WEBHOOK_SECRET`) is set if the receiving endpoint validates it
- [ ] Regular `docker compose pull` + rebuild cadence for base images (`python:3.12-slim`, `nginx:1.27-alpine`, `node:20-slim`) to pick up upstream security patches
- [ ] Backups (§7) are actually running on a schedule, not just documented

## 12. CI/CD

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push/PR:
per-service Python test matrices (8 services), a separate macOS job for
`log-collection-engine` (its macOS-specific collectors need a real macOS
runner), `soc-dashboard-api`'s tests against a real Redis service
container, `storage-layer`'s tests against real Postgres/Mongo/
Elasticsearch service containers, the frontend build, and a Docker build
matrix across all 10 Dockerfile contexts.

[`.github/workflows/cd.yml`](.github/workflows/cd.yml) builds and pushes
every image to GHCR (`ghcr.io`) tagged via `docker/metadata-action`, then
deploys via SSH (`appleboy/ssh-action`) — gated behind a GitHub
`production` environment requiring manual approval, so a merge to main
builds images automatically but never deploys unattended.

To point `cd.yml` at a real host, configure the `production` environment's
secrets (SSH host/user/key) in the repo settings, and ensure the target
host has `docker-compose.yml` and a populated `.env` already in place —
the deploy step pulls new images and restarts the stack, it doesn't
provision the host from scratch.

## 13. Upgrade / rollback procedure

**Upgrade:**
```bash
git pull
docker compose build   # or: docker compose pull, if using CD-published GHCR images
docker compose up -d   # recreates only containers whose image/config actually changed
```
Compose only restarts services whose definition changed, so a change
scoped to one service (e.g. `alert-engine`) doesn't bounce the whole
stack.

**Rollback:**
```bash
git checkout <previous-tag-or-commit>
docker compose build
docker compose up -d
```
Since all cross-service state lives in the shared `aisoc_logs` volume as
plain JSONL (not a versioned schema requiring migration), rolling a
service back doesn't require a data migration step — the previous code
version reads the same file format the current version wrote. The one
exception is `storage-layer`'s SQL/Mongo/Elasticsearch schemas, if in
active use — check that service's own README before rolling back across
a schema-changing version.

Keep the previous image tag around (GHCR retains tagged images from
`cd.yml`'s builds) rather than relying on `latest`, so a rollback is a
tag change, not a rebuild from an older commit under time pressure.
