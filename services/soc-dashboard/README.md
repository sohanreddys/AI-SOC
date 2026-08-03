# AI-SOC Dashboard (Phase 7 — Frontend)

A single-page React operator console for the AI-SOC pipeline. It reads from
the [`soc-dashboard-api`](../soc-dashboard-api) FastAPI backend, which in
turn reads the JSONL output files produced by Phases 2–6 (log collection,
normalization, threat detection, AI engine, LLM analyst). This service adds
no state of its own — every number on screen is either polled from a REST
endpoint or pushed over the `/ws/live` WebSocket.

## Stack

React 18 + TypeScript + Vite + Tailwind CSS v3 + Chart.js (via
`react-chartjs-2`). No router, no state-management library, no data-fetching
library (React Query/SWR). See "Why so few dependencies?" below.

## Running it

```bash
npm install
npm run dev       # http://localhost:5173, expects the API at :8000
npm run build     # tsc -b && vite build -> dist/
npm run typecheck
```

Point at a non-default API with `VITE_API_BASE_URL` (see `src/api.ts`).

## Component tree

```
App
└─ Layout                     sidebar nav + topbar (search, demo/live badges)
   ├─ Overview section
   │  ├─ StatCards             6 KPI tiles (overall risk, totals, severities)
   │  ├─ AlertsTimeseriesChart Chart.js line — 48h alert volume
   │  ├─ SeverityDoughnut      Chart.js doughnut — severity mix
   │  ├─ CategoryBarChart      Chart.js horizontal bar — top categories
   │  └─ SystemHealth          per-service status list
   ├─ Alerts section
   │  ├─ AlertsTable           server-filtered/paginated table
   │  └─ AlertDetail           slide-over drawer, opened per row
   ├─ IncidentTimeline section vertical timeline of clustered incidents
   ├─ MitreHeatmap section     ATT&CK techniques grouped by tactic
   ├─ NetworkGraph section     canvas force-directed host/remote-IP graph
   ├─ TopAttackers section     ranked host list with risk bars
   └─ SystemHealth section     same widget as the Overview panel
```

`Badges.tsx` holds the small shared atoms (`SeverityBadge`, `CategoryBadge`,
`RiskScore`, `DemoDataBadge`, `LiveDot`, `MitreChip`) used across every
section above, so severity colors and formatting stay in one place.

## Data flow

Two independent freshness mechanisms, matching the two separate
requirements in the brief ("Live monitoring" and "Auto refresh") rather than
collapsing them into one:

- **`usePolling`** (`src/hooks.ts`) — every section's data comes from a
  5-second poll of a REST endpoint (`POLL_MS` in `App.tsx`, matching the
  backend's own `REFRESH_INTERVAL_SECONDS`). This is the resilient
  baseline: it works even if WebSockets are blocked by a proxy or firewall.
- **`useLiveSocket`** — a WebSocket to `/ws/live` that receives a message
  the instant the backend sees a new alert. `App.tsx` doesn't push that
  alert into local state directly; it just increments a `liveBumps` counter
  that every `usePolling` call has as a dependency, forcing an immediate
  refetch. This keeps a single source of truth (the REST response) instead
  of maintaining two divergent copies of "the alert list" — one from
  polling, one from socket pushes — that could disagree with each other.
  The socket has its own reconnect loop, so a dropped connection silently
  falls back to polling-only until it reconnects.

Filtering and search (`AlertsTable`) are server-side query parameters, not
client-side array filtering — see `api.ts`'s `listAlerts`. This keeps
results correct as the backend's alert volume grows past what's loaded into
the browser at any one time, and keeps the frontend/backend contract
identical to what a real SOC tool would need (pagination via
`limit`/`offset`).

## Design decisions worth flagging

- **`is_demo_data` drives a visible badge, not a hidden flag.** The backend
  auto-detects whether the Phase 2–6 pipeline has produced any real output
  yet; if not, it serves synthetic demo data so the dashboard is never
  empty. The frontend surfaces that honestly via the `DEMO DATA` badge in
  the topbar (`Layout.tsx`) rather than letting synthetic data masquerade
  as real findings.
- **`SystemHealth` renders "unknown" as its own neutral state**, never as
  fake "healthy." In demo mode there are no real per-service output files
  to check `mtime` on, and the backend says so explicitly — the UI mirrors
  that with a distinct gray/neutral style so "unknown" is never confused
  with "healthy" (green) at a glance.
- **The network graph is hand-rolled canvas physics, not a graph library.**
  The graph is small (dozens of nodes — see `data_store.py`'s
  `network_graph()`), so a ~150-line force-directed simulation
  (`NetworkGraph.tsx`) covers it completely without pulling in d3-force or
  vis-network. It runs for a fixed number of frames until the layout
  settles, then stops — no continuous animation loop burning CPU on an idle
  tab.
- **Alert selection is local component state, not a route.** Inspecting an
  alert means opening a drawer over whatever list produced it (filtered
  table, timeline cluster, attacker profile) — keeping that in `App.tsx`
  state avoids losing the surrounding context on navigation, which a routed
  `/alerts/:id` page would have to reconstruct.

## Why so few dependencies?

No router: this is a single operator console with seven sections, not a
multi-page app — `SectionId` state in `App.tsx` is simpler than wiring up
`react-router` for pages that never deep-link. No data-fetching library:
the app's needs are "poll a handful of GET endpoints on an interval," which
`usePolling` covers in about 30 lines; React Query would be solving caching
and invalidation problems this app doesn't have. If the surface area grows
past what a few hooks can hold clearly, that's the signal to revisit —
not before.

## Known issue

`npm audit` flags 2 vulnerabilities (moderate/high) in `esbuild`/`vite` —
a dev-server-only CORS advisory that doesn't affect the production build.
Deliberately not force-fixed: the remediation path is an unverified
breaking jump to Vite 8. Acceptable for local dev tooling; revisit before
deploying the dev server anywhere other than localhost.
