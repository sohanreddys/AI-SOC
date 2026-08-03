# API Documentation — `soc-dashboard-api`

FastAPI backend for the dashboard. Base URL: `http://localhost` (via the
nginx edge proxy, path-prefixed `/api/` and `/ws/`) in Docker, or
`http://localhost:8000` directly in local dev. Interactive OpenAPI docs
are available at `/docs` (Swagger UI) and `/redoc` on the API itself
whenever it's running — this document is the human-readable companion,
generated from the same router/schema source.

Every endpoint is **read-only** (`GET` or `WebSocket`) — there is no
endpoint that mutates alert state; acknowledgement/suppression happen
through `alert-engine`'s own CLI (see [`USER_GUIDE.md` §5](USER_GUIDE.md#5-alerts-outside-the-dashboard)),
not through this API.

Every response that reflects aggregate system state carries (directly or
via `/api/system/health`) an `is_demo_data` flag — see
[`USER_GUIDE.md` §2](USER_GUIDE.md#2-demo-mode-vs-live-mode) before
treating any number from this API as ground truth.

## Authentication

None. This API is designed to sit behind the nginx edge proxy on a
private network, matching the deployment topology in
[`ARCHITECTURE.md` §4](ARCHITECTURE.md#4-deployment-topology-docker-compose) —
every backend service (including this one) binds only to the internal
Docker network in production; `nginx` is the sole externally-reachable
port. If exposing this API beyond a trusted network, put an auth layer
(e.g. at the nginx tier) in front of it — this is noted as real follow-up
work, not implemented here.

---

## `GET /api/alerts`

List alerts, paginated and filterable.

**Query parameters**

| Param | Type | Default | Constraints |
|---|---|---|---|
| `severity` | string | — | `info`\|`low`\|`medium`\|`high`\|`critical` |
| `category` | string | — | any threat category (see [`MITRE_ATTACK_MAPPING.md`](MITRE_ATTACK_MAPPING.md)) |
| `host` | string | — | exact host match |
| `search` | string | — | free-text over title/description/host |
| `limit` | int | 50 | 1–500 |
| `offset` | int | 0 | ≥0 |

**Response** — `AlertListResponse`

```jsonc
{
  "items": [ /* Alert[] — see shape below */ ],
  "total": 142,
  "limit": 50,
  "offset": 0
}
```

## `GET /api/alerts/{alert_id}`

Fetch one alert by ID. `404` if the ID doesn't exist.

**Response** — `Alert`

```jsonc
{
  "id": "string",
  "timestamp": "2026-07-31T10:00:00Z",
  "host": "string",
  "user": "string | null",
  "process": { "...": "arbitrary process metadata, or null" },
  "category": "port_scanning | persistence | credential_attack | ...",
  "engine": "threat-detection-engine | ai-engine | ...",
  "rule_id": "string",
  "title": "string",
  "description": "string",
  "severity": "info | low | medium | high | critical",
  "risk_score": 0,
  "mitre_mapping": [
    { "technique_id": "T1046", "technique_name": "Network Service Discovery", "tactic": "Discovery", "confidence": "medium" }
  ],
  "evidence": [
    { "event_id": "string", "timestamp": "2026-07-31T10:00:00Z", "summary": "string" }
  ],
  "false_positive_probability": 0.0,
  "ai_summary": "string | null"
}
```

## `GET /api/stats/overview`

**Response** — `OverviewStats`

```jsonc
{
  "total_alerts": 0,
  "critical_count": 0,
  "high_count": 0,
  "medium_count": 0,
  "low_count": 0,
  "avg_risk_score": 0.0,
  "overall_risk_score": 0,
  "active_hosts": 0,
  "is_demo_data": true,
  "last_updated": "2026-07-31T10:00:00Z | null"
}
```

## `GET /api/stats/timeseries`

**Query parameters**

| Param | Type | Default | Constraints |
|---|---|---|---|
| `hours` | int | 48 | 1–720 (30 days) |
| `bucket_minutes` | int | 60 | 5–1440 |

**Response** — `TimeseriesPoint[]`

```jsonc
[ { "bucket": "2026-07-31T09:00:00Z", "count": 12, "avg_risk": 34.2 } ]
```

## `GET /api/stats/severity`

**Response** — `SeverityCount[]`

```jsonc
[ { "severity": "high", "count": 7 } ]
```

## `GET /api/stats/category`

**Response** — `CategoryCount[]`

```jsonc
[ { "category": "port_scanning", "count": 15 } ]
```

## `GET /api/mitre/heatmap`

**Response** — `MitreHeatmapCell[]`

```jsonc
[ { "technique_id": "T1046", "technique_name": "Network Service Discovery", "tactic": "Discovery", "count": 15 } ]
```

Only techniques that have actually fired at least once appear — this is
not a static reference chart of all ATT&CK techniques.

## `GET /api/network/graph`

**Response** — `NetworkGraph`

```jsonc
{
  "nodes": [ { "id": "string", "label": "string", "type": "host | remote", "risk": 0 } ],
  "edges": [ { "source": "string", "target": "string", "weight": 1, "suspicious": false } ]
}
```

Built from alert evidence only — hosts/endpoints with no alerts don't
appear as nodes.

## `GET /api/attackers/top`

**Query parameters**

| Param | Type | Default | Constraints |
|---|---|---|---|
| `limit` | int | 10 | 1–50 |

**Response** — `TopAttacker[]`

```jsonc
[ { "host": "string", "alert_count": 5, "max_risk_score": 88, "categories": ["port_scanning"], "last_seen": "2026-07-31T10:00:00Z" } ]
```

## `GET /api/incidents/timeline`

**Query parameters**

| Param | Type | Default | Constraints |
|---|---|---|---|
| `window_seconds` | float | 3600.0 | 60–86400 |

**Response** — `IncidentClusterSummary[]`

```jsonc
[
  {
    "cluster_id": "string",
    "host": "string",
    "start_time": "2026-07-31T10:00:00Z",
    "end_time": "2026-07-31T10:05:00Z",
    "categories": ["reverse_shell"],
    "max_severity": "critical",
    "max_risk_score": 95,
    "detection_count": 4,
    "alert_ids": ["id1", "id2"]
  }
]
```

Alerts on the same host within `window_seconds` of each other are
clustered into one incident — this groups a single attack's multiple
detections (e.g. a port scan followed by a reverse shell) into one
reviewable unit rather than N disconnected alerts.

## `GET /api/system/health`

**Response** — `SystemHealthResponse`

```jsonc
{
  "services": [
    { "service": "threat-detection-engine", "status": "healthy | stale | unknown", "last_event_at": "2026-07-31T10:00:00Z | null", "events_last_hour": 12 }
  ],
  "is_demo_data": true
}
```

`status` is derived from how recently each service last wrote to its
output file, not a liveness ping — a service that's running but idle
(genuinely no new events) is indistinguishable from one that's crashed
until enough time passes to flip it to `stale`; both are honestly
reported, never smoothed over into a fake "healthy."

## `WebSocket /ws/live`

Push-only from the server's side. On connect, the client starts receiving
JSON messages as new alerts occur:

```jsonc
{ "type": "new_alert", "data": { /* Alert, same shape as GET /api/alerts/{id} */ } }
```

The connection is kept open by the client periodically sending any text
frame (the server's `receive_text()` loop exists solely to detect
disconnects — it does not interpret client messages). See
[`ARCHITECTURE.md` §3](ARCHITECTURE.md#3-real-time-path--event-pipeline-and-websocket-fan-out)
for how this fans out correctly across multiple `soc-dashboard-api`
replicas via Redis pub/sub.

Minimal client example:

```python
import asyncio, json, websockets

async def main():
    async with websockets.connect("ws://localhost/ws/live") as ws:
        async for message in ws:
            alert = json.loads(message)
            print(alert["type"], alert["data"]["title"])

asyncio.run(main())
```

## Error format

Standard FastAPI/Pydantic error responses — a `404` with
`{"detail": "no alert with id '...'"}"` for an unknown alert ID, `422`
with FastAPI's standard validation-error body for out-of-range query
parameters (e.g. `limit=1000` against `/api/alerts`'s `le=500`
constraint).
