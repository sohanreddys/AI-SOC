# AI-SOC Storage Layer

A durable, pluggable persistence layer for everything the rest of AI-SOC
produces — the `libs/shared-schemas/` slot the Phase 0 architecture
reserved and every later phase's file-tailer docstrings kept pointing
back to ("noted here, not acted on"), finally filled in. Five real
database technologies, six data domains, one repository interface per
domain that every backend implements identically.

## Requirements → design mapping

| Requirement | Where |
|---|---|
| SQLite | `backends/sql/dialect.py::SQLiteDialect` — zero-config default |
| PostgreSQL | `backends/sql/dialect.py::PostgresDialect` — same schema, same repository code as SQLite |
| MongoDB | `backends/mongo_backend.py` — alerts, summaries, threat intel |
| Elasticsearch | `backends/elasticsearch_backend.py` — raw logs, parsed logs |
| Vector Database | `backends/vector_backend.py` (Chroma) — embeddings |
| Store raw logs / parsed logs / alerts / embeddings / AI summaries / threat intelligence | `models.py` — one dataclass per domain |
| Scalable schemas | see "Scale" section per backend below |
| Modular architecture | `backends/base.py` ABCs + `factory.py`'s config-driven backend selection |

## Which backend for which domain, and why

| Domain | Backends | Why |
|---|---|---|
| Raw logs | SQLite, PostgreSQL, **Elasticsearch** | Highest volume, append-only, benefits from ES's actual purpose (log search/analytics at scale) |
| Parsed logs | SQLite, PostgreSQL, **Elasticsearch** | Same as raw, now structured — same scale profile |
| Alerts | SQLite, PostgreSQL, **MongoDB** | Nested mitre_mapping/evidence arrays; Mongo's document model is the natural fit, SQL JSON columns the portable one |
| Summaries | SQLite, PostgreSQL, **MongoDB** | `content`'s shape varies by `summary_type` (incident summary vs. executive report vs. SOC comment look nothing alike) — genuinely document-shaped data |
| Threat intelligence | SQLite, PostgreSQL, **MongoDB** | `verdicts` is one sub-document per provider; also the durable cache backing threat-intel-engine's in-memory TTLCache |
| Embeddings | **Vector DB only** (Chroma) | The purpose-built store; not duplicated into SQL (see below) |

Every domain except embeddings can run on SQLite (the zero-config
default) or PostgreSQL (via one shared repository class per domain — see
"Why SQLite and PostgreSQL share one implementation" below) in addition
to its specialized backend. Nothing is SQLite-or-nothing; a fresh
checkout of this project works with zero services running, and every
domain has a documented upgrade path to a backend built for its actual
access pattern at scale.

### Why embeddings aren't duplicated into SQL

A vector column in Postgres needs the `pgvector` extension installed on
the server — an operational dependency this project can't assume, unlike
JSON/JSONB which is built in. Rather than half-support vectors-as-blobs in
SQL (no similarity search, just storage), embeddings live exclusively in
Chroma. SQL-backed domains that want to reference a vector store
`source_id`/`source_type` pointing back to their own record — e.g. an
`AlertRecord.id` — not the vector itself, so there's one source of truth
per embedding, addressable from either direction.

## Why SQLite and PostgreSQL share one implementation

`backends/sql/repositories.py` has exactly one class per SQL-backed
domain — `RawLogSQLRepository`, `AlertSQLRepository`, etc. — parameterized
by a `SQLDialect` (`backends/sql/dialect.py`) rather than duplicated per
backend. The dialect captures the only two things that actually differ:
placeholder style (`?` positional vs. `$1, $2, ...` numbered) and the JSON
column type (`TEXT` vs. `JSONB`, the latter needing an explicit
`::jsonb` cast since asyncpg doesn't auto-serialize Python dicts). Every
query, every index, every table definition is identical text generated
once. A schema change is one edit to `repositories.py`, verified against
both backends by the same test running twice (`tests/conftest.py`'s
`sql_dialect` fixture is parametrized over both) — not two files that can
silently drift apart.

## Scale, per backend

- **SQLite** — `PRAGMA journal_mode=WAL` enabled at connection open, so
  readers don't block the writer. This is the dev/single-node backend;
  it's not the answer for concurrent-writer production load, and nothing
  here pretends otherwise.
- **PostgreSQL** — indexes match this project's actual query patterns
  (`(host, timestamp)`, `(severity, timestamp)`, etc. — see
  `repositories.py`'s module docstring), not "index everything." At real
  scale (tens of millions of rows in `raw_logs`/`parsed_logs`), the
  documented next step is converting those two tables to native
  declarative partitioning (`PARTITION BY RANGE (timestamp)`, one
  partition per month) — an operational migration a running system
  performs once it needs it, not something a fresh schema should carry
  from day one.
- **MongoDB** — a unique compound index on
  `(indicator_type, indicator_value)` makes `threat_intel` an upsert-as-
  cache table (same fingerprint idea as `alerts.fingerprint`, just backed
  by a unique index instead of an app-level dedup check). Compound
  indexes on `(host, occurred_at)` / `(severity, occurred_at)` for alerts
  mirror the SQL layer's indexes exactly, so query performance
  characteristics don't surprise you when switching a domain's backend.
- **Elasticsearch** — index-per-month with a shared alias
  (`raw_logs-2026.07`, `raw_logs-2026.08`, ... under `raw_logs`), the
  standard ES time-series pattern — queries hit the `raw_logs-*` wildcard
  without needing to know which concrete index a document landed in,
  while old months can be closed/force-merged/deleted independently for
  retention. `payload`/`raw_log`/`mitre_mapping` are mapped as
  Elasticsearch's `flattened` type, not `object` — `object` mapping means
  every distinct JSON key across every collector source becomes its own
  mapped field forever (a well-known way to kill a cluster's mapping at
  scale, since raw payloads vary key-by-key per collector); `flattened`
  indexes the whole structure as searchable keyword terms under one field
  instead. A production deployment would attach an ILM policy for
  size-based rollover and automated retention on top of this naming
  scheme; that's a cluster-level operational concern this project
  implements the naming convention for but doesn't manage itself.
- **Vector DB (Chroma)** — runs embedded (on-disk, in-process, no server)
  via `PersistentClient`, which is genuinely production-viable up to a
  meaningful single-node vector count. Chroma's client-server mode (same
  client API, talking to a real Chroma server process) is the documented
  upgrade path once a deployment outgrows one embedded process — a
  deployment-topology change, not a code change, since this repository
  already only depends on the `EmbeddingRepository` ABC.

## Modular architecture in practice

`backends/base.py` defines six ABCs. `factory.py`'s `build_storage()`
reads `StorageConfig`'s five `*_backend` fields (`AISOC_RAW_LOGS_BACKEND`,
`AISOC_ALERTS_BACKEND`, etc.) and wires up whichever concrete repository
each field names — `RawLogRepository` might be a `RawLogSQLRepository`
backed by SQLite in dev and a `RawLogElasticsearchRepository` in
production, and no calling code anywhere needs to know which. Connections
are shared and lazy: if `raw_logs` and `parsed_logs` are both configured
for `postgres`, `build_storage()` opens one connection pool, not two
(verified in `test_factory.py`).

## Running it

```bash
python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt
```

Zero-config (SQLite + Chroma only, no services needed):

```python
from storage.factory import build_storage

storage = await build_storage()
await storage.alerts.insert(alert_record)
await storage.close()
```

Mixed backends, verified live in this environment:

```bash
export AISOC_RAW_LOGS_BACKEND=elasticsearch
export AISOC_PARSED_LOGS_BACKEND=elasticsearch
export AISOC_ALERTS_BACKEND=mongodb
export AISOC_SUMMARIES_BACKEND=mongodb
export AISOC_THREAT_INTEL_BACKEND=postgres
export AISOC_POSTGRES_DSN=postgresql://localhost:5432/aisoc
export AISOC_MONGO_URI=mongodb://localhost:27017
export AISOC_ELASTICSEARCH_HOSTS=http://localhost:9200
```

## Testing

```bash
./.venv/bin/python -m pytest -q
```

42 tests, all against real running services — **no database client is
ever mocked** in this suite:

- `test_sql_repositories.py` — every test parametrized across a real
  temp-file SQLite database *and* a real local PostgreSQL database (24
  test runs from 12 test functions), proving the shared repository
  implementation is correct against both, not just that each works in
  isolation.
- `test_mongo_backend.py` — alerts/summaries/threat-intel against a real
  local MongoDB, including upsert idempotency and nested-document content.
- `test_elasticsearch_backend.py` — raw/parsed logs against a real local
  Elasticsearch 7.17 cluster, including verifying that a write in January
  and a write in July land in two distinct concrete indices
  (`raw_logs-2026.01`, `raw_logs-2026.07`) while a single alias-wildcard
  query transparently spans both.
- `test_vector_backend.py` — real Chroma similarity search (nearest-first
  ranking verified against orthogonal vs. near-identical vectors),
  metadata filtering, and the flat-scalar-metadata JSON-encoding fallback.
- `test_factory.py` — the zero-config SQLite+Chroma path, shared-
  connection behavior, and clear errors on an unrecognized backend name.

Fixtures for PostgreSQL/MongoDB/Elasticsearch skip (not fail) when the
corresponding service isn't reachable, so this suite degrades gracefully
on a machine that only has SQLite/Chroma available. In this environment,
all three were installed and run for real via Homebrew (PostgreSQL 16,
MongoDB Community 7.0, Elasticsearch 7.17 — the 7.x line specifically,
since Elasticsearch 8.x's client requires either the newer server's
security-enabled-by-default handshake or extra configuration this
project's local dev setup doesn't need) — every test run in this
environment exercised zero skips, all 42 tests genuinely hit all five
real backends. Beyond the automated suite, `factory.py` was run by hand
wiring all five backends into one process simultaneously (raw/parsed logs
→ Elasticsearch, alerts/summaries → MongoDB, threat intel → PostgreSQL,
embeddings → Chroma) and round-tripped a record through each without
error, including graceful shutdown of every underlying connection.

## One environment note worth recording

Getting Elasticsearch running locally on this machine required two
non-obvious fixes, both left as comments in `elasticsearch_backend.py`'s
sibling setup rather than hidden: the bundled JDK reference in the
Homebrew formula was broken (worked around with a separately-installed
`openjdk@17` — ES 7.x's bundled Security Manager usage is incompatible
with JDK 24+, which permanently removed the Security Manager), and ES's
machine-learning native module fails its startup check in this sandboxed
environment (worked around with `xpack.ml.enabled: false`, since this
project never uses ES's ML features). Neither workaround affects the code
in this repository — both are local-environment `elasticsearch.yml`/
`JAVA_HOME` configuration, not application logic.
