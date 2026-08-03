# Developer Guide

This guide is for extending or maintaining the codebase — where things
live, the conventions that recur across every service, and the concrete
steps to add a new rule, parser, alert channel, or threat-intel provider.
For system-wide design rationale see
[`ARCHITECTURE.md`](ARCHITECTURE.md); for per-service design decisions,
read that service's own `README.md` first — it explains *why*, not just
*what*, and this guide won't repeat it.

## 1. Repository conventions

- Every Python service is a **self-contained package** with its own
  `requirements.txt` and `.venv` — no shared monorepo-wide dependency
  file. This was a deliberate choice: each engine has a genuinely
  different dependency footprint (e.g. `ai-engine` needs `torch` via
  `sentence-transformers`; `log-normalization-engine` needs nothing beyond
  `pytest`), and a shared requirements file would force every service to
  install every other service's dependencies.
- Every service has a `tests/` directory and a real `pytest` suite —
  ~408 test functions across the project (see the table in the root
  [`README.md`](../README.md)). Tests run against real local dependencies
  where practical (a real local Redis/Postgres/Mongo/Elasticsearch, real
  HTTP servers, real trained models) rather than mocks standing in for the
  thing under test — see any service's test file for the pattern before
  adding a mock-based test that breaks it.
- File-watch, not polling, for anything in the hot path — `watchdog`
  (host agent) or `watchfiles` (Python engines watching JSONL output).
  If you're adding a new "wait for new data" loop, use one of these, not
  a `while True: sleep(N)` scan.
- Config values read from environment variables use
  `os.environ.get(KEY) or default_expr`, never `os.environ.get(KEY,
  default_expr)` — the latter evaluates `default_expr` eagerly even when
  `KEY` is set, which is a real, previously-shipped bug class in this
  codebase (see git history / `DEPLOYMENT.md`'s bug-fix notes) whenever
  `default_expr` has a side effect or is expensive (e.g. a filesystem
  path computed via `Path(__file__).resolve().parents[N]`).

## 2. Codebase map

```
agents/log-collection-engine/engine/collectors/   # 8 collector classes (host telemetry sources)
services/log-normalization-engine/normalizer/parsers/   # 8 source parsers → canonical schema
services/log-normalization-engine/normalizer/mitre.py   # lightweight per-event MITRE mapper
services/threat-detection-engine/detection/rules/       # 6 stateless, single-event detectors
services/threat-detection-engine/detection/behaviors/   # 6 stateful, sliding-window detectors
services/threat-detection-engine/detection/mitre.py      # per-category MITRE technique table
services/ai-engine/ai_engine/                            # feature engineering, 3 ML models, LLM summarizer
services/llm-security-analyst/analyst/                   # provider abstraction, prompt templates, 10 capabilities
services/event-pipeline/pipeline/{producers,consumers}/  # async event bus fan-out
services/alert-engine/alert_engine/channels/              # 6 notification channels
services/threat-intel-engine/threat_intel/providers/      # 5 threat-intel providers
services/storage-layer/storage/backends/                  # 5 storage backends behind one facade
services/attack-simulator/simulations/                    # 9 safe attack simulation scripts
services/dataset-pipeline/dataset_pipeline/                # collection → labeling → split → export
services/soc-dashboard-api/app/routers/                   # 8 FastAPI routers
services/soc-dashboard/src/components/                    # 10 React dashboard components
```

## 3. Adding a new host telemetry collector

Collectors live in `agents/log-collection-engine/engine/collectors/`
(existing: `unified_log`, `auth_log`, `crash_report`, `process_monitor`,
`network_monitor`, `file_monitor`, `packet_capture`, `zeek_collector`).
Each collector is a class the engine's `Supervisor` starts, monitors, and
restarts with exponential backoff on crash — study `process_monitor.py`
for the shape (a `run()` loop writing structured dicts to the shared
`Sink`) before adding a new one. Register it in the collector config
(`config/collectors.yaml` / `config/collectors.linux.yaml`) so it can be
enabled/disabled without a code change.

## 4. Adding a new log source parser

Parsers live in
`services/log-normalization-engine/normalizer/parsers/`. Each parser
implements the base parser interface (`base.py`) — takes one raw JSONL
record from a specific source, returns one canonical normalized event.
Steps:

1. Add `parsers/<source>.py` implementing the base interface.
2. Register it in the parser registry so the engine driver dispatches to
   it by source tag.
3. Add a corresponding `for_<source>()` method to
   `normalizer/mitre.py`'s `MitreMapper` if the new source carries
   MITRE-relevant signal — see that file's existing methods
   (`for_process`, `for_network`, `for_zeek_dns`, etc.) for the pattern:
   pattern-match on the event's fields, return zero or more
   `MitreTechnique` hits with an honestly conservative confidence.
4. Add tests in `tests/test_parsers.py` and `tests/test_mitre.py`
   covering both the parse and the MITRE mapping.

## 5. Adding a new detection rule or behavior

**Stateless rule** (fires from a single event, no memory across events):
add a module to `detection/rules/` following the shape of
`suspicious_download.py` or `dns_tunneling.py` — a pure function of one
normalized event to zero-or-one detection.

**Stateful behavior** (needs a sliding window across events — e.g.
"N failed logins within M seconds"): add a module to
`detection/behaviors/` following `credential_attack.py` or
`port_scan.py` — these carry explicit, typed state (never smuggle
cross-event memory into what should be a stateless rule; see that
module's own docstring on why this separation is enforced).

Either way:

1. Add (or reuse) a `ThreatCategory` enum value in `detection/models.py`.
2. Add the category's MITRE technique(s) to the `TECHNIQUES` table in
   `detection/mitre.py` — this is a curated lookup, not inferred, so a
   new category needs an explicit, deliberately-chosen technique list
   (see [`MITRE_ATTACK_MAPPING.md`](MITRE_ATTACK_MAPPING.md) for the
   existing 10-category table and the reasoning behind fixed-per-category
   mapping vs. content-inferred mapping).
3. Wire the new rule/behavior into the engine driver's dispatch list.
4. Add tests confirming both a true positive fires and an adjacent,
   similar-but-legitimate event does not (every existing rule/behavior
   test file follows this positive/negative pairing — copy the pattern).

## 6. Adding a new alert channel

Channels live in `services/alert-engine/alert_engine/channels/`, each
implementing `base.py`'s interface (`send(alert) -> DeliveryResult`).
Follow `webhook_channel.py` for the simplest reference implementation.
Register the new channel in the engine's routing config so it can be
enabled per severity/category without a code change, and make sure it
reports "not configured" (not an exception) when its required credentials
are absent — every existing channel does this; a channel that throws on
missing config would break `alert-engine run` for users who haven't set
up that specific channel.

## 7. Adding a new threat-intel provider

Providers live in
`services/threat-intel-engine/threat_intel/providers/`, each implementing
`base.py`'s interface (indicator type support, a `lookup()` method
returning a `ProviderVerdict`, and a `configured` property). Two real
lessons from the existing providers, worth re-checking for any new one:

- **Follow redirects explicitly** (`follow_redirects=True` on the httpx
  client) if the provider's feed endpoint might 302 — a missed redirect
  can silently corrupt a feed with an HTML error page instead of raising.
  This happened with OpenPhish's feed mirror redirect; see that
  provider's file for the exact comment.
- **Don't assume `configured = True` just because no key is documented**
  — verify against the provider's actual current API behavior (a real
  401/403 response), not just its historical docs. URLHaus's provider
  originally assumed no auth was needed and had to be corrected once the
  provider's API actually started requiring a key.

Register the new provider in `EnrichmentEngine`'s provider list; results
aggregate via max-score across all configured providers.

## 8. Adding a new storage backend or extending schemas

`storage-layer` defines 6 domain models (`RawLogRecord`,
`ParsedLogRecord`, `AlertRecord`, `EmbeddingRecord`, `SummaryRecord`,
`ThreatIntelRecord`) in `storage/models.py` and 6 repository ABCs in
`storage/backends/base.py`. A new backend implements those ABCs; the SQL
backends (SQLite + PostgreSQL) share **one** repository implementation
per domain, parameterized by a `SQLDialect` — prefer extending
`SQLDialect` over duplicating a repository class if the new backend is
also SQL-shaped. `storage/factory.py`'s `build_storage()` is the single
entry point consumers use — never construct a backend directly.

## 9. Frontend development

```bash
cd services/soc-dashboard
npm install
npm run dev
```

Components live in `src/components/`, one file per dashboard panel (see
the table in [`USER_GUIDE.md`](USER_GUIDE.md#1-the-dashboard)). The API
client (`src/api.ts`) resolves its base URL to `window.location.origin`
by default (correct behind nginx's same-origin reverse proxy in
production) and only needs `.env.development`'s
`VITE_API_BASE_URL=http://localhost:8000` override for local dev against
a separately-running API. `npm run build` does **not** load
`.env.development` (Vite convention — dev-only files apply only to `npm
run dev`), so don't rely on it for anything the production build needs.

## 10. Testing conventions

Run a single service's suite:

```bash
cd services/<service-name>
source .venv/bin/activate
pytest -v
```

CI (`.github/workflows/ci.yml`) runs:

- `test-python` — a matrix over 8 Python services on `ubuntu-latest`.
- `test-log-collection-engine` — separately, on `macos-14`, since its
  collectors are macOS-specific and can't run on a Linux CI runner.
- `test-soc-dashboard-api` — against a real Redis **service container**,
  not a mock, matching this project's live-Redis testing pattern.
- `test-storage-layer` — against real Postgres + Mongo + Elasticsearch
  service containers, all three simultaneously.
- `frontend` — `npm run build` + any configured lint/typecheck.
- `docker-build` — a matrix building all 10 Dockerfile contexts, catching
  Dockerfile breakage independent of whether the underlying code changed.

If you add a service, add it to the `test-python` matrix (or its own job,
if it needs a non-standard runner or service container) — a service
without a CI job is silently unverified on every future change.

## 11. Extending the dashboard API

New read-only endpoints go in `services/soc-dashboard-api/app/routers/`
as a new or existing `APIRouter` (see [`API.md`](API.md) for the current
8 routers and their prefixes), backed by a new method on `DataStore`
(`app/data_store.py`) — routers themselves stay thin (parse query params,
call one `DataStore` method, return it), all actual computation
(aggregation, filtering, enrichment) lives in `DataStore` so it's testable
without spinning up FastAPI. Add the response shape to `app/schemas.py`
as a Pydantic model before wiring the route — `response_model=` on every
existing route is what keeps the OpenAPI schema (`/docs`) accurate.

## 12. Local multi-service integration testing

To exercise more than one engine together without full Docker Compose,
point each engine's `--input-dir`/`--output-dir` at the same shared
`logs/` tree at the repo root (the default) and run them concurrently in
separate terminals — this is exactly what `dataset-pipeline`'s
`CollectionOrchestrator` automates for the collector → simulator
combination; read `dataset_pipeline/collection.py` for a working example
of orchestrating multiple long-running processes and recording their
timing.
