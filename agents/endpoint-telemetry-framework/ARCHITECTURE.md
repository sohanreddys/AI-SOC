# Endpoint Telemetry Framework (ETF) — Architecture

**Author posture:** Staff Detection Engineer design review, CrowdStrike-style sensor architecture.
**Status:** Design approved for implementation. This document is deliverable 1 of 5 (architecture → folder structure → event schema → collector interfaces → implementation).

## 1. Where this sits in AI-SOC

ETF replaces `agents/log-collection-engine/` as the endpoint sensor, not as a
rewrite-from-scratch — 8 working, tested collectors and a proven Supervisor
pattern already exist there. ETF **formalizes** that code behind a real
plugin architecture and **adds** the telemetry sources the current engine
doesn't cover (USB, scheduled tasks, distinct login/app-launch signals,
persistence correlation, ESF, Wazuh agent bridging), while keeping the
downstream contract identical: JSONL written to the shared logs volume,
read by `log-normalization-engine` exactly as today.

```mermaid
flowchart LR
    subgraph ETF["Endpoint Telemetry Framework"]
        PM[PluginManager] --> P1[process_exec]
        PM --> P2[file_activity]
        PM --> P3[network_conn]
        PM --> P4[unified_log]
        PM --> P5[auth_log]
        PM --> P6[login_session]
        PM --> P7[app_launch]
        PM --> P8[launch_agent]
        PM --> P9[launch_daemon]
        PM --> P10[scheduled_task]
        PM --> P11[usb_device]
        PM --> P12[wazuh_bridge]
        P1 & P2 & P3 --> ESF[ESFClient abstraction]
        P8 & P9 & P10 --> PD[PersistenceDetector\ncorrelation module]
        PM --> DEDUP[Dedup gate]
        DEDUP --> SINK[TelemetrySink\nJSONL writer]
    end
    SINK -->|raw/*.jsonl, same contract as today| LNE[log-normalization-engine]
    WAZUH["Wazuh Agent\n(OS daemon, separate process)"] -->|local alerts.json| P12
```

This is strictly additive to the pipeline documented in
[`../../docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md) — everything
downstream of `raw/*.jsonl` is unchanged.

## 2. Design goals, mapped to requirements

| Requirement | How ETF satisfies it |
|---|---|
| macOS primary | Every collector below has a real macOS backend on day one |
| Windows / Linux future | `CollectorPlugin` declares `supported_platforms`; `PluginManager` resolves the right backend per OS at runtime. No macOS-specific code in the framework core — only inside macOS backend classes |
| Continuous 24/7 | Per-plugin supervised restart with exponential backoff (same proven pattern as `log-collection-engine`'s `Supervisor` and `event-pipeline`'s), plus a circuit breaker that stops retrying a plugin crash-looping past a threshold and reports it as `degraded` rather than burning CPU forever |
| Async collectors | The framework core (dedup, correlation, sink, plugin lifecycle) is `asyncio`-native. Individual OS APIs that are inherently blocking (ESF's callback loop, `log stream`'s subprocess) are bridged via `asyncio.to_thread` into an `asyncio.Queue` — the same bridge pattern `event-pipeline`'s `FileWatchProducer` already uses successfully. "Async collectors" describes the framework's orchestration, not a claim that every OS API is non-blocking, which none of the real ones are |
| Minimal CPU | Kernel/OS push over polling everywhere a push API exists (ESF is kernel-level event push by design; `log stream` is push; FSEvents via `watchdog` is push). Polling is the documented fallback only where no push API exists (USB polyfill, scheduled-task registry diffing) |
| Event dedup | A content-fingerprint gate between plugin output and the sink — catches the same real-world event surfacing from two overlapping sources (e.g., a process exec seen by both the ESF backend and a psutil-polling fallback running side-by-side during a phased rollout) |
| Event correlation | A `PersistenceDetector` module — the first concrete correlation consumer — links `launch_agent`/`launch_daemon`/`scheduled_task` write events to a subsequent process execution from the same artifact within a short window, and tags the resulting record with the matching MITRE persistence technique. Deliberately scoped to *raw-telemetry linking*, not general behavioral detection — that remains `threat-detection-engine`'s job downstream. See §6 |
| Automatic recovery | Same Supervisor concept, extended with per-plugin health state (`healthy`/`degraded`/`failed`) surfaced to `/api/system/health` via the existing dashboard contract |
| Modular plugin architecture | One plugin = one file, one manifest entry, one `CollectorPlugin` subclass. Enable/disable via YAML config, identical convention to today's `collectors.yaml`. No plugin imports another plugin |

## 3. Cross-platform strategy

ETF never asks "is this macOS?" in shared code. Instead, every plugin
**declares** what it needs, and the `PluginManager` decides what to load:

```
CollectorPlugin.supported_platforms = {"darwin"}          # macOS-only today
CollectorPlugin.requires_privilege = True | False          # root vs. user-level
CollectorPlugin.requires_esf = True | False                 # needs the ESF backend specifically
```

A Windows implementation of `process_exec` (backed by ETW —
`Microsoft-Windows-Kernel-Process`) or a Linux one (backed by eBPF/auditd)
is a **new file implementing the same `CollectorPlugin` interface**,
registered under `supported_platforms = {"win32"}` /
`{"linux"}`. The `PluginManager`, the dedup gate, the correlation module,
the sink, and the event schema do not change. This is the actual
enterprise pattern (Falcon's sensor has the same core-vs-platform-backend
split) — not a promise to "add Windows/Linux later" with no concrete seam
for it.

## 4. ESF abstraction — and an honest limitation

Apple's Endpoint Security Framework (`es_new_client`, `es_subscribe`) is
the real, kernel-adjacent source of truth for process/file/network events
on modern macOS — but a real ESF client requires a **signed system
extension** with the `com.apple.developer.endpoint-security.client`
entitlement, which Apple only grants to enrolled organizations, not
individual/free developer accounts. Pretending this project has that
would be exactly the kind of fabricated-success this codebase has
avoided everywhere else.

`ESFClient` is defined as a real Python protocol with two backends:

- **`PolyfillESFBackend`** (active by default, no entitlement required):
  built from the collectors that already work today —
  `psutil`-based process/network polling at a bounded interval, `watchdog`
  (FSEvents) for file activity. This is genuinely running, real telemetry
  — just userspace-polled instead of kernel-pushed, so latency and CPU
  cost are higher (documented, measured, not hidden).
- **`RealESFBackend`** (present as a real implementation stub with a
  clear extension point, inert unless the host has a valid entitlement
  and signed extension installed): wraps a small compiled Swift/ObjC
  helper (`esf_helper`, invoked as a subprocess emitting NDJSON on stdout
  — the same "compiled helper, JSON over a pipe" pattern already used
  for `log stream` in the existing `unified_log.py` collector) around
  `es_new_client`/`es_subscribe`. Selected automatically via
  `ESFClient.available_backend()` at startup, with the choice logged
  loudly (matching the project's "loud, honest degradation" convention —
  see `AISOC_API_TOKEN`'s startup warning in `soc-dashboard-api` as the
  precedent).

Every ESF-backed plugin (`process_exec`, `file_activity`, `network_conn`)
is written against the `ESFClient` interface, not against either backend
directly — so the day a real entitlement is available, swapping backends
requires zero changes to plugin logic.

## 5. Wazuh Agent integration

The Wazuh **manager/indexer** (server side) already exist in
`docker-compose.yml`'s `siem` profile. The **agent** is the missing
endpoint-side piece this phase adds: a real Wazuh agent installed as a
macOS `launchd`-managed service, enrolled against `wazuh.manager`,
running independently of ETF (it's Wazuh's own compiled binary, not
something this project reimplements).

ETF's `wazuh_bridge` plugin tails the agent's local queue
(`/Library/Ossec/queue/ossec/queue` equivalent output, or the agent's own
`alerts.log`) the same way every other tailer in this project works
(`FileTailer`, proven since Phase 2), and re-emits Wazuh's findings as
one more `TelemetryEvent` source. This gives two independent detection
surfaces feeding the same downstream pipeline — Wazuh's own signature/
rule engine, and this project's own detection engine — without merging
their logic, matching the separation already documented in
`DEPLOYMENT.md`'s Wazuh section.

## 6. Persistence detection — a correlation module, not a 13th collector

Persistence detection has no dedicated OS API to poll — it's a
**pattern across events already collected**: a LaunchAgent plist write
(`launch_agent` plugin) followed by a process execution whose binary path
matches that plist's `ProgramArguments` (`process_exec` plugin), within a
short correlation window. `PersistenceDetector` subscribes to the
`launch_agent`/`launch_daemon`/`scheduled_task` plugins' output streams
in-process, maintains a short-lived pending-artifact table (bounded, TTL-
evicted — the same memory-leak lesson already learned and fixed in
`alert-engine`'s `EscalationManager` this session), and emits a
`persistence_chain` event carrying the MITRE technique
(T1547.011/T1543.001/T1053, matching the existing curated table in
`threat-detection-engine/detection/mitre.py`) when a chain completes.

This intentionally duplicates none of `threat-detection-engine`'s job:
ETF's correlation is *evidence linking* ("these two raw events are the
same story"), not *severity/confidence scoring* — that judgment stays
downstream, exactly like the boundary `log-normalization-engine`'s own
docstring already draws between per-event mapping and multi-event
behavioral detection.

## 7. Collector inventory — reused vs. net-new

| # | Requirement | Plugin name | Status |
|---|---|---|---|
| 1 | Wazuh Agent | `wazuh_bridge` | **New** |
| 2 | Unified Logging | `unified_log`, `auth_log` | Wrapped from existing collectors |
| 3 | ESF abstraction | `ESFClient` + polyfill/real backends | **New** |
| 4 | LaunchAgent monitoring | `launch_agent` | New (formalizes today's `file_monitor` LaunchAgents-path special case into its own plugin with plist parsing) |
| 5 | LaunchDaemon monitoring | `launch_daemon` | **New** (root-scope path, distinct privilege requirement) |
| 6 | Process execution | `process_exec` | Wrapped from `process_monitor.py`, ESF-backed when available |
| 7 | File creation/modification | `file_activity` | Wrapped from `file_monitor.py`, ESF-backed when available |
| 8 | USB events | `usb_device` | **New** (`system_profiler SPUSBDataType -json` poll-and-diff, ~10s interval — a real IOKit push-notification helper is named follow-up work, not yet built; see the plugin's own docstring) |
| 9 | Network connections | `network_conn` | Wrapped from `network_monitor.py`, ESF-backed when available |
| 10 | Login events | `login_session` | **New**, distinct from `auth_log`: scoped specifically to session open/close (`loginwindow`, `com.apple.sessionagent`), not general authorization events |
| 11 | Application launches | `app_launch` | **New**: GUI app launches via Unified Log `com.apple.launchservices` subsystem — a different signal than raw process exec, useful for baselining normal user app usage |
| 12 | Scheduled tasks | `scheduled_task` | **New**: `launchd` periodic-trigger registrations + legacy `crontab`/`/etc/periodic` presence |
| 13 | Persistence detection | `PersistenceDetector` | **New**, correlation module (§6), not a collector |

7 of 13 requirements map to genuinely new code; 4 formalize existing,
tested collectors; the remaining 2 (ESF, persistence) are cross-cutting
infrastructure rather than a single source each.

## 8. What the next 4 deliverables cover

1. **Folder structure** — `agents/endpoint-telemetry-framework/` layout, plugin manifest format, config convention.
2. **Event schema** — `TelemetryEvent`: a versioned superset of today's `NormalizedEvent` (process ancestry, code-signing metadata, correlation id, dedup fingerprint) that stays backward-compatible with `log-normalization-engine`'s existing ingestion.
3. **Collector interfaces** — `CollectorPlugin` ABC, `ESFClient` protocol, `PluginManager` lifecycle contract.
4. **Complete implementation** — one file per turn, starting with the framework core (plugin manager, dedup gate, sink) before individual plugins.
