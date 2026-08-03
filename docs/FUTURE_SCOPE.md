# Future Scope

This roadmap is scoped to realistic next steps that extend the existing
architecture, not a wishlist disconnected from what's actually built.
Each item names the specific gap in the current implementation it closes.

## 1. Full MITRE ATT&CK coverage via a dedicated mapper service

Both current MITRE mappers ([`MITRE_ATTACK_MAPPING.md`](MITRE_ATTACK_MAPPING.md))
are deliberately small, curated tables (26 techniques total) scoped to
what this project's own collectors can observe — not the full ~600-
technique STIX corpus. A standalone `mitre-mapper` service backed by the
real STIX 2.1 bundle, queried by technique/tactic/software, would let new
detectors reference the authoritative corpus directly instead of each
engine maintaining its own small lookup table.

## 2. Wire `storage-layer` into the live pipeline

`storage-layer` (SQLite/PostgreSQL/MongoDB/Elasticsearch/vector-DB facade)
is fully built and tested against 5 real live backends, and its
Elasticsearch/Postgres services are already provisioned in
`docker-compose.yml` — but no pipeline engine writes to it yet; every
engine still reads/writes raw JSONL. Wiring `threat-detection-engine` and
`ai-engine` to write through `storage-layer` instead of (or in addition
to) JSONL would unlock real historical querying, cross-host correlation
at scale, and the vector store's similarity search for "find alerts like
this one" — currently only exercised in tests, not in the live path.

## 3. Forward Wazuh alerts into the unified pipeline — partially closed

`agents/endpoint-telemetry-framework`'s `wazuh_bridge` plugin now tails a
real Wazuh **agent's** local `alerts.json` and re-emits each alert as a
`TelemetryEvent` (`source: "wazuh_alert"`) into the same `raw/*.jsonl`
contract every other collector writes to — closing the "alerts don't
flow into the unified pipeline" half of this gap. What's still open:
`wazuh_bridge` is disabled by default (needs a real Wazuh agent installed
and enrolled against `wazuh.manager` first — see that plugin's
docstring), the 7 new ETF sources including `wazuh_alert` still fall
through to `log-normalization-engine`'s `GenericNormalizer` rather than a
dedicated parser, and this bridges the **agent's** local output, not the
**manager's** alert API directly — so alerts Wazuh's manager correlates
across multiple enrolled agents centrally still aren't visible to this
project's dashboard, only what one agent sees locally. A dedicated
`wazuh_alert` normalizer plus a manager-API-polling variant (rather than
only agent-local tailing) would close the rest.

## 3a. Endpoint telemetry — closed on macOS, open on Windows/Linux

`agents/endpoint-telemetry-framework` (see its own
[`ARCHITECTURE.md`](../agents/endpoint-telemetry-framework/ARCHITECTURE.md))
replaced the single-purpose `log-collection-engine` with a 12-plugin,
platform-aware sensor plus persistence-chain correlation — but every
plugin except `wazuh_bridge` still declares
`supported_platforms=frozenset({"darwin"})`. `etf/plugins/registry.py`'s
`resolve_plugins(platform)` already filters by that declaration, so a
Windows backend (ETW-based `process_exec`, `Microsoft-Windows-Kernel-Process`)
or Linux backend (eBPF/auditd-based) is additive — new plugin files
registered under `supported_platforms = {"win32"}` / `{"linux"}` — not a
framework rewrite. `config/plugins.linux.yaml` documents this seam today
without pretending it's implemented.

## 4. Multi-host / fleet deployment

The current architecture assumes one `log-collection-engine` per
monitored host, with all engines downstream sharing one `aisoc_logs`
volume. Real fleet monitoring needs: a per-host agent that ships events to
a central ingestion point (rather than writing to a volume only reachable
from the same host), host identity/authentication for that ingestion
path, and per-host partitioning in the storage layer so one compromised
or noisy host's telemetry doesn't need to be manually filtered out of a
shared file at query time.

## 5. Kubernetes deployment (Helm chart)

The Docker Compose stack is single-host by design (see
[`ARCHITECTURE.md` §4](ARCHITECTURE.md#4-deployment-topology-docker-compose)).
A Helm chart wrapping the same set of container images would enable
multi-node scheduling, and the `soc-dashboard-api` replica model already
proven to work correctly (real Redis pub/sub fan-out, verified live with
3 replicas) ports directly — the harder parts are the pipeline engines,
which are currently single-instance-by-design file watchers and would
need either a `StatefulSet` with a shared `ReadWriteMany` volume or a
redesign around a message queue (Kafka/NATS) instead of the shared-JSONL
contract.

## 6. RBAC, SSO, and multi-tenancy for the dashboard

The dashboard API currently has no authentication layer at all (see
[`API.md`](API.md)'s Authentication section — intentionally deferred to
the network/nginx tier for a single-org deployment). Real multi-analyst
use needs: per-user login (OIDC/SSO), role-based access (who can
acknowledge/suppress vs. read-only), and audit logging of who
acknowledged or suppressed which alert — currently `alert-engine ack`/
`suppress` are unauthenticated CLI commands with no identity attached to
the action.

## 7. SOAR-style automated response playbooks

`llm-security-analyst` already generates root-cause analysis and can
draft a recommended response, but nothing executes a response
automatically. A playbook engine — e.g., "on a confirmed reverse-shell
detection, auto-suppress the source host's outbound network access via a
firewall API call, then escalate" — is a natural extension of
`alert-engine`'s existing escalation-policy engine, but crosses from
detection into active response and needs its own safety review (unlike
`attack-simulator`, which is deliberately loopback-only, a real SOAR
action affects live infrastructure and needs explicit operator
confirmation gates, not just good intentions).

## 8. UEBA (user and entity behavior analytics)

The current behavior engine detects *sequences* of suspicious events
within a single host/session window (credential attacks, lateral
movement, exfiltration volume). It has no concept of a per-user or
per-host behavioral *baseline* built over days/weeks — "this user has
never logged in from this host before" or "this workstation has never
made an outbound connection at 3am" are both real, valuable signals that
need a longer-horizon statistical model than the current sliding-window
detectors provide. `ai-engine`'s Isolation Forest is the natural place to
extend with per-entity historical features, once `storage-layer` (§2) is
actually the system of record and can supply that history efficiently.

## 9. Cloud-native log source collectors

`log-collection-engine`'s 8 collectors are all host-local (Unified
Logging, auth log, process/network/file monitors, Zeek, Wireshark). Cloud
deployments generate security-relevant telemetry the current agent has no
visibility into: AWS CloudTrail, GuardDuty findings, GCP Audit Logs,
Azure Activity Log, and Kubernetes audit logs. Each would be a new
collector following the same pattern documented in
[`DEVELOPER_GUIDE.md` §3](DEVELOPER_GUIDE.md#3-adding-a-new-host-telemetry-collector) —
poll or subscribe to the provider's log API, emit the same raw JSONL
shape the rest of the pipeline already consumes.

## 10. MLOps: continuous retraining and model versioning

`ai-engine train` is currently a manual, one-off command
(`docker compose run --rm ai-engine python main.py train ...`) run
against a point-in-time snapshot of `detections.jsonl`. Production use
needs: scheduled retraining as new labeled data accumulates (from either
weak supervision or `dataset-pipeline`'s simulation-driven ground truth),
model versioning with rollback if a new model's precision/recall regress
against a held-out set, and a model registry so `ai-engine run` can be
pointed at a specific model version rather than always the latest file on
disk.

## 11. GraphQL / gRPC API alongside REST

The dashboard API is REST-only today (see [`API.md`](API.md)). A GraphQL
layer would let dashboard clients request exactly the fields they need
per view instead of full fixed response shapes (relevant once the alert
volume and evidence payload sizes grow), and a gRPC interface would let
non-browser consumers (a future mobile app, a CLI triage tool, another
internal service) integrate without going through HTTP/JSON.

## 12. Mobile / on-call companion app

A lightweight mobile client subscribing to critical/high alerts via push
notification (using the same `/ws/live` WebSocket feed, or a dedicated
push-notification integration in `alert-engine`'s channel list — see
[`DEVELOPER_GUIDE.md` §6](DEVELOPER_GUIDE.md#6-adding-a-new-alert-channel))
would extend the existing desktop-notification/SMS/Slack channels to
where on-call analysts actually are outside working hours.

## 13. Expanded attack-simulator coverage

The current 9 simulations cover the 9 categories `dataset-pipeline` can
label. Realistic next additions, each following the same safety framework
(`lib/common.sh`'s macOS-only guard, loopback-only, no destructive
payloads): cloud credential exposure/misuse simulation, container escape
simulation (relevant now that the whole stack runs in Docker), supply-
chain/dependency-confusion simulation, and a multi-stage "kill chain"
simulation that chains several existing simulations in sequence (recon →
initial access → persistence → exfiltration) to generate labeled data for
the incident-timeline clustering feature specifically, rather than
isolated single-category events.
