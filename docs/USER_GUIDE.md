# User Guide

This guide covers using the running system: the dashboard, alert
notifications, running attack simulations to see the pipeline react, and
looking up threat intelligence. It assumes the stack is already running —
see [`INSTALLATION.md`](INSTALLATION.md) if not.

## 1. The dashboard

Open `http://localhost` (Docker) or `http://localhost:5173` (local dev).
The dashboard is a single-page app with these views:

| Component | What it shows |
|---|---|
| **Stat cards** (`StatCards.tsx`) | Total alerts, critical/high/medium/low counts, average + overall risk score, active hosts |
| **Alerts table** (`AlertsTable.tsx`) | Filterable, paginated alert feed — filter by severity, category, host, or free-text search |
| **Alert detail** (`AlertDetail.tsx`) | Full record for one alert: MITRE mapping, evidence events, AI summary, false-positive probability |
| **Charts** (`Charts.tsx`) | Alert volume over time, severity breakdown, category breakdown |
| **MITRE heatmap** (`MitreHeatmap.tsx`) | Every technique that has fired, sized by frequency |
| **Network graph** (`NetworkGraph.tsx`) | Hosts and remote endpoints as nodes, suspicious connections highlighted |
| **Top attackers** (`TopAttackers.tsx`) | Hosts ranked by alert count and max risk score |
| **Incident timeline** (`IncidentTimeline.tsx`) | Alerts clustered into incidents by time-window proximity |
| **System health** (`SystemHealth.tsx`) | Per-engine status (healthy/stale/unknown) and last-event timestamp |

New alerts arrive live over a WebSocket connection (`/ws/live`) — no
manual refresh needed. If the connection drops, the dashboard's own
polling fallback keeps stat cards current at a slower cadence.

## 2. Demo mode vs. live mode

The dashboard API decides once, at startup, whether real pipeline data
exists (a non-empty `detections.jsonl` it can read). If none exists yet,
every response is honestly flagged `is_demo_data: true` and populated with
synthetic-but-realistic alerts, generated on a periodic tick
(`AISOC_DEMO_TICK_INTERVAL_SECONDS`, default 8s) so "live monitoring" is
demonstrable without a real pipeline running.

Once real detections exist and the API is restarted (or started fresh
after the pipeline has run), `is_demo_data` flips to `false` and every
number reflects real pipeline output. **The dashboard never silently
blends real and synthetic data in one response** — check the
`is_demo_data` field (visible in the System Health panel) before treating
any number as ground truth.

## 3. Reading an alert

Each alert carries:

- **Category + engine** — which detector fired (`threat-detection-engine`
  rule/behavior engine, or an AI-engine anomaly finding) and which of the
  10 threat categories it belongs to.
- **Severity + risk score** — a 0–100 score with a severity band
  (info/low/medium/high/critical) derived from it.
- **MITRE mapping** — one or more ATT&CK techniques with a per-technique
  confidence (low/medium/high) — see
  [`MITRE_ATTACK_MAPPING.md`](MITRE_ATTACK_MAPPING.md) for the full table
  this is drawn from.
- **Evidence** — the specific normalized events that triggered the
  detection, each with its own event ID and timestamp, so you can trace
  an alert back to raw telemetry.
- **AI summary** (when `ai-engine` ran with LLM summarization enabled) —
  a plain-English incident description generated from the evidence, not a
  template fill-in.
- **False-positive probability** — the classical ML layer's own estimate,
  where available; `null` when no trained model produced one (e.g., before
  `ai-engine train` has been run).

## 4. Generating real activity to watch the pipeline react

The fastest way to see the whole pipeline work end-to-end, rather than
demo-mode synthetic ticks, is the attack simulator:

```bash
cd services/attack-simulator
./run_all.sh
```

This runs all 9 simulations sequentially (port scan, ARP spoofing, DNS
tunneling, reverse shell, persistence, privilege escalation, credential
attack, ransomware behavior, data exfiltration) — each produces real,
observable local activity (real process launches, real loopback
connections, real sandboxed file writes under `~/AISOC-Simulations`)
while being structurally incapable of causing harm (see that service's
README for exactly how each one is made safe). Watch the dashboard's
alert feed populate in real time as `log-collection-engine` picks up the
activity and it flows through normalization and detection.

Run one simulation at a time instead, if you want to correlate a specific
alert to a specific action:

```bash
cd services/attack-simulator
./simulations/01_port_scan.sh
```

Always run `./cleanup.sh` afterward if you stopped a run partway through
— it verifies no simulated process, socket, or LaunchAgent survived.

## 5. Alerts outside the dashboard

`alert-engine` delivers the same detections through whichever channels
you've configured in `.env` (§`alert-engine` in
[`../.env.example`](../.env.example)):

- **Email** — SMTP, plain text + HTML.
- **Slack** / **Discord** — incoming webhook.
- **Generic webhook** — JSON POST, optionally HMAC-signed
  (`AISOC_ALERT_WEBHOOK_SECRET`) for the receiver to verify authenticity.
- **Desktop notification** — native macOS Notification Center (no-op
  inside a Linux container, by design — see that service's README).
- **SMS** — pluggable provider abstraction; `console` (log-only) by
  default, Twilio if credentials are set.

Repeated alerts for the same underlying condition are deduplicated and
grouped rather than spamming every channel per event; unacknowledged
critical alerts escalate through a configurable policy (e.g., email first,
then Slack, then SMS, if not acknowledged within N minutes). Acknowledge
or suppress an alert from the CLI:

```bash
cd services/alert-engine
python -m alert_engine.main ack --alert-id <id>
python -m alert_engine.main suppress --host <host> --category <category> --minutes 60
```

## 6. Looking up threat intelligence directly

Beyond automatic enrichment of detected indicators, you can query
`threat-intel-engine` directly for any IP, domain, URL, or file hash:

```bash
cd services/threat-intel-engine
python -m threat_intel.main enrich --indicator 1.2.3.4
python -m threat_intel.main enrich --indicator suspicious-domain.example
```

Results aggregate across whichever providers are configured (AbuseIPDB,
VirusTotal, AlienVault OTX, OpenPhish, URLHaus — OpenPhish alone needs no
API key) using a max-score aggregation across providers, with per-result
caching to respect each provider's rate limit.

## 7. Interpreting the MITRE heatmap and network graph

The **MITRE heatmap** aggregates every technique that has actually fired
at least once, sized by frequency — it is not a static reference chart,
it reflects your own alert history. A technique with zero alerts doesn't
appear.

The **network graph** draws one node per host/remote endpoint seen in
alert evidence and one edge per observed connection, with edges flagged
`suspicious` when they're the direct evidence for a network-related
alert (port scan, reverse shell, exfiltration, lateral movement). It's
built from alert evidence, not a full network topology scan — hosts that
generated no alerts don't appear.

## 8. Monitoring the stack itself (optional `monitoring` profile)

```bash
docker compose --profile monitoring up -d
open http://localhost:3000     # Grafana, default password in .env (change it — see DEPLOYMENT.md §11)
```

This is infrastructure health (container restarts, CPU/memory, Redis
throughput) — complementary to, not a replacement for, the security
alerting described above. Use it to answer "is the SOC itself healthy?"
separately from "what did the SOC detect?"
