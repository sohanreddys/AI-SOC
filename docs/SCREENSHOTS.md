# Screenshot Guide

This is a reproducible capture guide for the dashboard's 7 views, each
confirmed live in a real browser against the real containerized stack
(`docker compose up -d nginx soc-dashboard soc-dashboard-api redis
log-normalization-engine threat-detection-engine alert-engine
threat-intel-engine event-pipeline`, then `http://localhost` — demo mode,
since no pipeline data existed yet) — see [`ARCHITECTURE.md`](ARCHITECTURE.md)
for why these specific 7 services are the minimal set that produces a
working dashboard.

Binary image files aren't checked into this repo — capture them locally
with the steps below and drop the PNGs into `docs/screenshots/` using the
filenames listed, so any relative image links added to this doc later
resolve without further edits.

## 1. Overview (`overview.png`)

**Navigate:** default landing page, `http://localhost`.

**What it shows and why it matters:** 6 stat cards (Overall Risk, Total
Alerts, Critical, High, Avg Risk, Active Hosts), a 48-hour alert-volume
line chart, a severity-distribution donut, a top-categories bar chart, and
a system-health summary panel. Confirmed live: values genuinely tick
upward every ~8s in demo mode (`Total Alerts` moved 51 → 52 → 54 across
three successive captures in this session) — this is real periodic state
change, not a static mock. The **`DEMO DATA`** badge next to the search
bar is always visible when `is_demo_data: true`; screenshot it in this
state deliberately once, to document the honest-degradation behavior
described in [`USER_GUIDE.md` §2](USER_GUIDE.md#2-demo-mode-vs-live-mode),
then again after a real pipeline run once one is available, to show the
badge's absence.

## 2. Alerts (`alerts.png`)

**Navigate:** left nav → "Alerts".

**What it shows:** a filterable, paginated table — severity dropdown,
category free-text filter, and columns for severity badge, risk score,
title, and host. Confirmed live titles include realistic, specific
detection descriptions ("Privilege-granting command executed", "Large
outbound data transfer to a single destination", "Process masquerading as
a system process", "Reverse-shell-capable binary launched") — capture
with at least one row of each severity color (critical/high/low visible
in a single scroll position looks best).

## 3. Alert Detail (`alert_detail.png`)

**Navigate:** Alerts view → click any row.

**What it shows:** the full `Alert` record — MITRE technique chips,
evidence event list with timestamps, AI summary text (when present), and
false-positive probability. Capture one alert with a populated
`mitre_mapping` (most rows have one) to show the technique-chip rendering.

## 4. MITRE Heatmap (`mitre_heatmap.png`)

**Navigate:** left nav → "MITRE Heatmap".

**What it shows:** techniques grouped by tactic (Persistence, Execution,
Command and Control, Defense Evasion, ...), each cell colored by
frequency and labeled with its real technique ID and count. Confirmed
live: exact technique IDs shown (`T1547.011`, `T1059.004`, `T1071`,
`T1071.004`, `T1105`, `T1036`, ...) match
[`MITRE_ATTACK_MAPPING.md`](MITRE_ATTACK_MAPPING.md)'s documented tables
exactly — this view is a direct, faithful rendering of that mapping data,
not independently-invented labels. Scroll to capture at least 3 tactic
rows.

## 5. Network Graph (`network_graph.png`)

**Navigate:** left nav → "Network Graph".

**What it shows:** a force-directed graph, host nodes labeled with
realistic demo hostnames (`macbook-pro-eng`, `macbook-air-01`,
`workstation-finance-12`, `build-runner-03`, `laptop-intern-*`), edges
colored red where flagged suspicious. Let the layout settle for ~2 seconds
after navigating before capturing — the force simulation animates on
first render.

## 6. Top Attackers (`top_attackers.png`)

**Navigate:** left nav → "Top Attackers".

**What it shows:** hosts ranked by risk score with a horizontal bar,
alert count, "last seen" relative time, and category chips. Confirmed
live ranking in this session: `macbook-air-01` (risk 97, 12 alerts),
`workstation-finance-12` (risk 95, 11 alerts), `macbook-pro-eng` (risk 93,
13 alerts), `build-runner-03` (risk 86, visible below the fold) — capture
with at least the top 3 rows visible.

## 7. System Health (`system_health.png`)

**Navigate:** left nav → "System Health".

**What it shows:** one row per pipeline engine
(collection/normalization/detection/ai-engine/llm-security-analyst) with
a status dot (healthy/stale/unknown) and "events last hour" count. In a
fresh demo-mode stack every row reads `UNKNOWN` / "no data · 0/hr" — this
is the correct, honest state (no real pipeline has written anything yet),
not a bug. Capture once in this state, and again after a real
`attack-simulator` run (see
[`USER_GUIDE.md` §4](USER_GUIDE.md#4-generating-real-activity-to-watch-the-pipeline-react))
to show rows flipping to `HEALTHY` with nonzero event counts — the
contrast between the two captures is the most useful documentation of
this view's actual purpose.

## Optional: Grafana (`grafana_overview.png`)

**Navigate:** `docker compose --profile monitoring up -d`, then
`http://localhost:3000` (login `admin` / your configured
`GRAFANA_ADMIN_PASSWORD`) → the pre-provisioned "Infrastructure" dashboard.

**What it shows:** container CPU/memory (via cAdvisor), host metrics (via
node-exporter), and Redis throughput (via redis-exporter) — the
infrastructure-health complement to the security-alerting views above.

## Capture settings used in this session

- Viewport: 1600×900 (desktop preset), dark color scheme (the dashboard's
  only theme).
- Browser: the in-app preview browser via `preview_start` pointed at
  `http://localhost` (Docker Compose core profile running).
- No credentials or personal data appear in any of these views — every
  hostname, IP, and username in demo mode is synthetically generated by
  `soc-dashboard-api`'s demo data generator, not real user data.
