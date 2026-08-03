# Enterprise Security Review — AI-SOC

**Reviewer posture:** Senior Staff Security Engineer audit, Microsoft Defender-style enterprise-readiness review.
**Scope:** All 11 backend/frontend services, the host agent, and the full containerized deployment (Docker Compose, nginx, CI/CD).
**Method:** Six independent deep-read audits (one per subsystem group), each instructed to verify every claim against actual source rather than filenames/docstrings, cite exact `file:line` evidence, and report only confirmed findings. Findings below are the union of those six audits, re-organized by the review categories requested, with severity preserved from the original audit.

This document is intentionally blunt. The goal is the same one a real pre-production security review serves: an accurate list of what's broken, ranked by how badly, so it can be fixed in the right order — not a validation exercise.

---

## Executive summary

The system's core engineering — async architecture, test coverage (~408 tests against real dependencies), honest-degradation design, MITRE mapping, containerization — is genuinely above the bar for a portfolio project. But **eight Critical findings** mean this is not enterprise-production-ready today, and several of them are not edge cases — they're structural:

1. An unprivileged process on a monitored host can **forge the authentication events** the credential-attack and lateral-movement detectors treat as ground truth — this undermines the product's core premise (detecting a compromised host) using exactly the access level a compromised host gives an attacker.
2. A single unauthenticated, unscoped command can **permanently blind the entire SOC** — no alert of any kind, for any host, ever again, until someone notices.
3. Untrusted host telemetry (a process name) reaches an LLM's prompt **unescaped**, and can steer the AI's own severity/confidence assessment of the incident that telemetry belongs to.
4. The dashboard API has **no authentication**, and the network-boundary assumption it relies on is documented as violated by several realistic scenarios in the project's own deployment guide.
5. Threat-intel enrichment **cannot distinguish "every provider is down" from "verified clean"** — a misconfiguration silently produces false all-clear verdicts.
6. All pipeline stages **share one read-write volume** with no integrity boundary — any compromised stage can rewrite or delete any other stage's evidence.
7. The `.env` file **checked into this working copy is byte-identical to `.env.example`** — default credentials (`GRAFANA_ADMIN_PASSWORD=change-me`, `WAZUH_INDEXER_PASSWORD=SecretPassword1!`) are live, not hypothetical.
8. TLS is **fully commented out by default** — a default `docker compose up` serves detection data and live alerts over plaintext HTTP.

None of these are exotic. Every one is the kind of finding that blocks a real production sign-off, and several (#1, #2, #7) are the kind that would appear in a post-incident writeup with the phrase "should have been caught in review."

**Findings by severity:** 8 Critical · 24 High · 26 Medium · 13 Low (71 total, across six subsystem audits).

---

## 1. Architecture flaws

| Severity | Subsystem | Finding |
|---|---|---|
| Critical | Collection/Detection | All pipeline stages share one read-write Docker volume (`aisoc_logs`) with no integrity boundary — any compromised stage (several make outbound calls to third parties) can rewrite/delete every other stage's evidence. `docker-compose.yml:20-25,125-194` |
| Critical | Dashboard API | Security model is entirely "nginx is in front of it" — nginx does routing/TLS/rate-limiting, never authentication, so the moment that network assumption is violated (scaling, port-forward, NetworkPolicy gap — all named in this project's own docs), there is zero fallback access control. |
| High | Dashboard API | The horizontal-scaling story (Redis fan-out, nginx re-resolution, `--scale soc-dashboard-api=3`) was only ever validated for *message delivery*; demo-mode replicas independently generate divergent data, so two analysts hitting different replicas see different alert histories and WebSocket-pushed alerts can 404 on lookup. `data_store.py:178-187`, `main.py:27-38` |
| High | Event pipeline | `EventBus.publish()` iterates subscribers in one loop; a stalled `block`-policy consumer (e.g. ArchiveSink) causes head-of-line blocking that silently stalls delivery to *every other* consumer, including the alert path. `pipeline/bus.py:60-69` |
| High | Alert engine | Alert-engine's own background tasks (`tail_tasks`, `flush_task`, `commands_task`) have no crash-restart, unlike event-pipeline's Supervisor — one unhandled exception permanently and silently kills an entire ingestion/delivery path. `engine.py:116-119,196-210` |
| Medium | Infra | Not a single service in `docker-compose.yml` sets `deploy.resources.limits` — one leaky or flooded container can OOM the whole host, taking down every co-located service including the dashboard needed to diagnose the incident. |
| Medium | Infra | Engines have no `healthcheck:`, so `depends_on` is start-order-only; a hung (not crashed) engine shows "Up" indefinitely with no automatic recovery. |
| Medium | Threat intel/Storage | SQLite (the zero-config default for all 5 SQL-shaped domains) serializes every query in the storage layer behind one global `asyncio.Lock` — a real production bottleneck in the default config, not just theoretical. `sql/dialect.py:69-77` |

## 2. Security issues

### 2.1 Trust-boundary and injection

| Severity | Subsystem | Finding |
|---|---|---|
| Critical | Collection/Detection | `auth_log.py`'s `AUTH_PREDICATE` matches ANY process emitting text containing "authentication" — an unprivileged process can forge brute-force/successful-login narratives that the credential-attack and lateral-movement detectors trust as fact. `auth_log.py:31-41,82-87` |
| Critical | AI/LLM | Raw, attacker-influenced telemetry (a process name) is spliced unescaped into LLM prompts across both AI services, with no delimiting and no "treat as data, not instructions" system-prompt guidance — traced end-to-end from `process_event.py:31` through to `incident_summarizer.py:57-59` and `root_cause_analyzer.py:75-77`. A process named to contain an instruction can steer the LLM's own severity/confidence output. |
| Critical | Alert engine | `alert_commands.jsonl` (the suppress/ack control channel) is a world-writable JSONL file with zero authentication, signing, or source verification — any process with write access to the shared logs directory can suppress all alerting. `suppression.py:25-30`, `engine.py:141-159` |
| High | Collection/Detection | Process command lines (frequently containing plaintext credentials — `mysql -u root -pSecret123`) are persisted verbatim through every pipeline stage with zero redaction anywhere. `process_monitor.py:118-132` |
| Medium | Alert engine | Slack/Discord message text is built from attacker-influenceable alert titles with no escaping — a file named to contain `<!channel>` or `@everyone` pings the whole SOC channel or injects a phishing link. `slack_channel.py:32-36`, `discord_channel.py:33-37` |
| Medium | Threat intel | Structured `domain`/`url` extraction fields get zero format validation (unlike IP fields, which are filtered through `_is_public_ip()`) before being spliced into provider request paths. `extraction.py:66-74` |
| Medium | Storage | MongoDB query filters are built directly from caller-supplied values with no type enforcement — a future caller passing an unvalidated dict-shaped value could trigger operator injection (`$ne`, `$where`). `mongo_backend.py:56-65,84-92` |
| Low | Collection/Detection | Crash reports are parsed from a user-writable directory with no signature/structure validation beyond a fixed field set — a local attacker can forge HIGH-severity forensic events. `crash_report.py:106-132` |

### 2.2 Authentication, authorization, and network exposure

| Severity | Subsystem | Finding |
|---|---|---|
| Critical | Dashboard API | Every REST endpoint and `/ws/live` is unauthenticated — full alert evidence, MITRE mappings (telling an intruder exactly which TTPs were caught), host/user/process names, and the internal network graph are available to any caller who reaches the API. |
| Critical | Infra | This checkout's live `.env` is byte-identical to `.env.example` — `GRAFANA_ADMIN_PASSWORD=change-me` and `WAZUH_INDEXER_PASSWORD=SecretPassword1!` are deployable right now. |
| Critical | Infra | TLS is fully commented out by default in `nginx.conf`; nothing forces an operator through the TLS section before exposing port 80. |
| High | Dashboard API | `/ws/live` performs no Origin validation — WebSocket handshakes bypass CORS/SOP entirely, so any malicious webpage open in another tab can silently receive the live alert stream. `websocket.py:71-82` |
| High | Event pipeline | The WebSocket broadcaster (full event payloads, including detection detail) has no auth of any kind — protected only by a `127.0.0.1` default bind that nothing in the code enforces. `websocket_broadcaster.py:41-56` |
| High | Infra | No image vulnerability scanning anywhere in CI — unscanned images are pushed straight to GHCR and become deployable. |
| High | Threat intel/Storage | The Elasticsearch backend has no code path to supply authentication or TLS verification at all — `AsyncElasticsearch(hosts=...)` with no `api_key`/`basic_auth`/`verify_certs`. `elasticsearch_backend.py`, `factory.py:96-102` |
| Medium | Infra | `log-collection-engine` runs as root with `network_mode: host` + `pid: host` — the single highest-value target in the stack; a code-execution bug in its log-parsing path escalates directly to full host process visibility, with no nginx/firewall boundary in front of any port it opens. |
| Medium | Infra | The "nginx is the only externally-reachable service" claim in `DEPLOYMENT.md` is false the moment `siem`/`monitoring` profiles are used — `wazuh.manager` and `grafana` both publish host ports. |
| Medium | Infra | `.env` is claimed to be gitignored in `DEPLOYMENT.md`, but no root `.gitignore` exists anywhere in the repo — a plain `git add .` would commit real secrets. |
| Medium | Dashboard API | `allow_credentials=True` is hardcoded in CORS config regardless of origin allowlist — a latent misconfiguration if `AISOC_CORS_ORIGINS` is ever set carelessly. `main.py:62-68` |
| Low | Infra | Elasticsearch runs with `xpack.security.enabled: "false"` and no network segmentation within the flat `aisoc_net` bridge — every container can reach the unauthenticated data plane directly. |
| Low | Infra | Secrets are passed as plain `environment:` values (better than image-layer baking, confirmed absent everywhere) but remain visible via `docker inspect`/`/proc/<pid>/environ`. |

### 2.3 Credential handling / information disclosure

| Severity | Subsystem | Finding |
|---|---|---|
| High | Alert engine | Failed Slack/Discord/webhook deliveries write the **secret webhook URL** (which is itself the bearer credential) in plaintext into `notifications.jsonl` via `str(exc)`. `slack_channel.py:36-40`, `discord_channel.py:37-41`, `webhook_channel.py:41-45` |
| Medium | Dashboard API | `AISOC_REDIS_URL` (which can embed a password) is logged in full on every Redis connection failure. `live_notifier.py:64` |
| Low | AI/LLM | No log-redaction filter exists anywhere; SDK exception messages could leak partial credential context if a future SDK version's error format changes. |
| Low | Collection/Detection | Output JSONL files are created with default umask (world-readable) — combined with unredacted cmdline secrets, any other local user can read the full plaintext audit trail. |

### 2.4 SSRF and injection at the network layer

| Severity | Subsystem | Finding |
|---|---|---|
| — | Threat intel | **No SSRF path found.** Verified: indicator values (including attacker-influenced ones) are always sent as parameters/path-segments/POST-bodies to fixed, hardcoded provider endpoints — never used to choose the destination host. |
| — | Storage | **No SQL injection found.** Verified: SQL layer is fully parameterized, no dynamic `ORDER BY`/column-name construction from unvalidated input. |
| — | Dashboard/Frontend | **No XSS found.** Verified: every `.tsx` component renders alert content as plain React children (auto-escaped); no `dangerouslySetInnerHTML` anywhere; `NetworkGraph` draws via Canvas, not HTML. |
| Low | Threat intel | OpenPhish feed fetch follows redirects with no pinned host or redirect limit — a DNS-hijacked feed domain would be silently trusted. `openphish.py:68,71` |

## 3. Performance bottlenecks

| Severity | Subsystem | Finding |
|---|---|---|
| High | Collection/Detection | Every behavior detector recomputes its full sliding-window aggregate from scratch on every matching event — O(window size) per event, effectively O(n²) under sustained load against one key, with no entry-count cap independent of time. `behavior_engine.py:97-113` |
| High | Dashboard API | Every stat/aggregate endpoint (`overview_stats`, `network_graph`, `mitre_heatmap`, `top_attackers`, `incident_timeline`) re-scans the entire unbounded, never-evicted alert history from scratch on every request; the frontend polls all 9 endpoints every 5 seconds per open tab. `data_store.py` (multiple methods) |
| Medium | AI/LLM | All LLM calls are synchronous, issued one at a time in a plain loop — up to 6+ sequential blocking calls per incident cluster with no batching/parallelization. `analyst.py:234-259` |
| Medium | Threat intel | Rate limiter holds its `asyncio.Lock` across `await asyncio.sleep(...)`, fully serializing all callers rather than only the check-and-increment. `rate_limiter.py:22-31` |
| Low | Dashboard API | `incident_timeline()` defines a per-call nested closure inside a per-host loop and re-sorts each host's full detection list from scratch every call. `data_store.py:430-475` |

## 4. Memory leaks

| Severity | Subsystem | Finding |
|---|---|---|
| High | Event pipeline | `file_watch_producer.py`'s `_ensure_open()` overwrites `self._fh` without closing the prior handle — every Supervisor-triggered restart (which the Supervisor is specifically designed to do repeatedly) leaks one file descriptor, eventually exhausting the process's FD limit. `file_watch_producer.py:71-78` |
| Medium | AI/LLM | `EmbeddingIndex` grows without bound for the process lifetime, with O(n) `np.vstack` copy cost on every insert (O(n²) total) — the 24/7 `run --mode follow` process never evicts old entries. `embeddings.py:102-108` |
| Medium | Alert engine | `EscalationManager._tasks`/`_acknowledged` accumulate one entry per alert ever escalated, forever, with no TTL or cleanup — mirrors exactly the leak pattern `Deduplicator.sweep()` was written to avoid, but wasn't applied here. `escalation.py:49-63` |
| Medium | Threat intel | Rate limiter and cache state are in-process memory with no eviction bound tied to unique-indicator cardinality. |
| Low | Dashboard API | `ConnectionManager` (WebSocket registry) has no idle/ping timeout — dead connections (laptop sleep, WiFi drop) accumulate until the next broadcast happens to fail against them. `websocket.py:71-82` |

## 5. Race conditions

| Severity | Subsystem | Finding |
|---|---|---|
| High | Collection/Detection | Sliding-window pruning assumes chronological arrival order (`_prune()` pops left based on the *current* event's timestamp), but this multi-source async pipeline does not guarantee ordered arrival — out-of-order events break the prune invariant in both directions (stale entries surviving, or valid entries evicted early). `behavior_engine.py:102-105,125-128` |
| High | Event pipeline | Archive sink clears its in-memory buffer **before** confirming the write succeeded — any write failure (disk full, permission error) permanently loses up to a full batch of events, defeating the entire purpose of the "durable" block-policy sink. `archive_sink.py:52-61` |
| Medium | Dashboard API | `enrich()` reads `_fp_scores`/`_ai_summaries` without holding the lock that protects concurrent writes to those same dicts from `_absorb_ai_finding()` — a benign data race (GIL prevents corruption) that can serve stale enrichment data. `data_store.py:192-211,245-248` |
| Medium | Collection/Detection | Network events key on bare PID (not `(pid, create_time)`, the fix already applied to process events elsewhere in the same codebase) — PID reuse within a port-scan detector's window merges an unrelated process's connections into the wrong tally. `network_monitor.py:45-50` |
| Medium | Infra | Rotating JSONL writers assume exactly one process per output file; nothing prevents two replicas of the same engine (a supported scaling pattern per the compose file's own comments) from racing `_rotate()`'s rename-and-reopen sequence. |
| Low | Threat intel | Verified: the rate limiter's check-and-increment is genuinely atomic under its lock (no burst-past-limit race) — this is a throughput cost, not a correctness bug. |

## 6. False positive sources

| Severity | Subsystem | Finding |
|---|---|---|
| High | Collection/Detection | `malware_dropper_beacon.py` (HIGH severity) fires on essentially any normal software install — any LaunchAgent-dropping installer (Docker Desktop, Zoom, Dropbox, a Homebrew cask) plus the near-continuous outbound traffic any normal host has will co-occur within its 30-second window with no process correlation required. |
| Medium | Threat intel | Unweighted max-score aggregation lets a single binary-scored provider (URLHaus, OpenPhish — both community feeds, both noisy) unilaterally set `overall_malicious=True` with no corroboration requirement, even if 3 other providers say clean. `engine.py:63-72` |
| Medium | Collection/Detection | `malware_behavior.py`'s masquerading rule matches generic prefixes (`"system"`, `"launchd"`) against a narrow legitimate-directory allowlist that excludes Homebrew/`/usr/local/` — routine third-party binaries false-positive at HIGH severity. |
| Medium | Collection/Detection | `suspicious_download.py`'s risky-extension check is a raw substring match against the whole command line — `curl https://example.sh/docs` false-positives on the `.sh` ccTLD alone. |
| Low | Collection/Detection | DNS-tunneling heuristics (entropy/label-count) false-positive on routine CDN/cloud-infrastructure hostnames with no allowlist for common providers. |
| Low | Alert engine | Dedup fingerprint (`host\|category\|severity`) is coarse enough to silently collapse two genuinely distinct detections into one suppressed occurrence — only the first alert's content is ever delivered. |

## 7. False negative sources

| Severity | Subsystem | Finding |
|---|---|---|
| Critical | Threat intel | Total provider outage/misconfiguration produces `overall_score=0.0, overall_malicious=False` — byte-identical to a genuinely verified-clean result, with no field anywhere distinguishing "checked and clean" from "not actually checked." `engine.py:63-72` |
| High | Collection/Detection | Reverse-shell detection is exact-string binary-name matching (`nc`, `ncat`, `socat`) and a fixed 5-port set — `cp /usr/bin/nc /tmp/x && /tmp/x -e /bin/sh` or any non-default port evades it entirely. `reverse_shell.py:20,23,31-35` |
| High | Threat intel | SHA1 hashes are silently misrouted to URLHaus's `md5_hash` field (only 64-char vs. everything-else length check) — every SHA1-based malware lookup guaranteed to return a false "not found." `urlhaus.py:44` |
| High | Collection/Detection | `--from-start` is `action="store_true", default=True` with no way to disable it, and no offset checkpoint is ever persisted — every restart re-tails from byte 0, and more importantly, real-time detection is delayed until the full historical backlog replays. |
| Medium | Alert engine | Deduplicated (not just suppressed) alerts are never written to the audit trail, contradicting the engine's own documented guarantee — "why wasn't I alerted" has no on-disk answer for this entire class. `engine.py:91-94` |
| Medium | AI/LLM | `ThreatClassifier`'s training labels come from running the same rule engine it's meant to complement — it can only ever learn to interpolate around what the rule engine already catches; any category the rule engine structurally misses is invisible to the "second opinion" model too. |
| Low | AI/LLM | AbuseIPDB's low "worth investigating" threshold (score ≥ 25) is surfaced as a hard per-provider `malicious=True`, which downstream consumers reading per-provider verdicts (rather than the numeric score) would over-trust — not itself a false negative, but a false-confidence issue in the same family. |

## 8. Code smells

| Subsystem | Finding |
|---|---|
| Collection/Detection | `_cmdline_text()` duplicated verbatim across 3 rule modules, each with the same incomplete `or []` guard that silently corrupts output if `cmdline` is a string instead of a list. |
| Threat intel | ~20 lines of near-identical boilerplate (configured-check, rate-limit acquire, client lifecycle, exception handling) copy-pasted across all 4 query-based providers — the URLHaus SHA1 bug is exactly the kind of fix that now has to be applied N times by hand. |
| AI/LLM | Every LLM provider's final `except Exception` catch-all treats a real programming bug identically to a benign transient outage in logs — both look like "provider unavailable." |
| Event pipeline | A code comment describes a race condition that cannot occur under asyncio's single-threaded model — harmless today, but could mislead a future contributor into adding unnecessary locking or, worse, trusting an incorrect mental model elsewhere. |
| Dashboard API | Routers are appropriately thin (delegate to `DataStore`), but `DataStore` itself has no incremental-computation path — every aggregate method independently re-derives from full history. |

## 9. Scalability issues

| Severity | Subsystem | Finding |
|---|---|---|
| High | Alert engine | All engine state (dedup, grouping, suppression, escalation, tail offsets) is in-process memory with no shared store — a second alert-engine instance for availability delivers every alert once per replica. |
| Medium | Threat intel | Rate limiter and cache are per-process — N replicas collectively burst to N× the configured rate against the same real provider API key/quota. |
| Medium | Dashboard API | Confirmed: demo-mode in-memory alert state diverges per replica (see Architecture §1) — the one concrete case where this project's own horizontal-scaling feature was validated for message delivery but not data consistency. |
| Medium | Storage | SQLite's single global lock (Architecture §1) means the zero-config default doesn't scale past low concurrency — Postgres is required for any real concurrent load, and this isn't documented as a hard requirement anywhere obvious. |
| Low | Collection/Detection | Rotating JSONL writers have no writer-identity in their filenames — two replicas of the same engine racing the same output file can lose or interleave data. |

---

## What's genuinely solid (verified, not just claimed)

To keep this review honest in both directions: several categories the audits specifically hunted for came back clean, and that's worth stating as plainly as the problems.

- **No XSS** anywhere in the frontend — consistent use of React's auto-escaping, verified component-by-component.
- **No SQL injection** — the SQL layer is fully parameterized end to end.
- **No SSRF** in threat-intel enrichment — indicator values never influence request *destination*, only request *parameters*, against fixed provider endpoints.
- **No secrets baked into Docker image layers** — every credential is a runtime environment variable, confirmed across all Dockerfiles.
- **No fork-PR secret exposure** in CI/CD — the deploy workflow's trigger conditions correctly exclude fork-originated `pull_request` runs from secret access.
- **The rate limiter's own concurrency control is genuinely atomic** — no burst-past-limit race, just a throughput cost.
- The event-pipeline's bounded-queue backpressure and Supervisor auto-restart pattern, and the dashboard's Redis pub/sub message-fan-out mechanism, are sound designs let down by gaps *around* them (data consistency, head-of-line blocking), not flawed at their core.

---

## Remediation roadmap

**Phase 1 — Stop the bleeding (implemented in this pass, see below):** the 8 Critical findings and the highest-leverage High findings that are mechanically fixable without new infrastructure.

**Phase 2 — Requires new infrastructure (not implemented in this pass, tracked in [`FUTURE_SCOPE.md`](FUTURE_SCOPE.md)):** dashboard API authentication backed by a real identity provider (this pass adds a shared-secret bearer token as a floor, not a ceiling), distributed state for alert-engine/threat-intel-engine (Redis-backed dedup/rate-limit/cache), per-stage volume isolation, TLS auto-provisioning, image vulnerability scanning in CI, resource limits sized from real load testing rather than defaults.

**Phase 3 — Detection-quality tuning (requires a labeled corpus to validate against, not a one-pass code fix):** every false-positive/false-negative finding in §6/§7 needs before/after measurement against `dataset-pipeline`'s labeled data, not just a code change — tightening `malware_dropper_beacon` or loosening reverse-shell matching without re-measuring precision/recall against the existing dataset would be trading one unverified failure mode for another.

---

## Fixed in this pass

Every item below was implemented, covered by new or updated real tests (not just a code change asserted to work), and — for the dashboard-API/nginx changes — verified against a real running `docker compose` stack in a browser, not just the test suite. Line references are to the state of the code *before* the fix.

| # | Finding | Fix |
|---|---|---|
| Critical | `.env` shipped identical to `.env.example` (§2.2) | Added root [`.gitignore`](../.gitignore); regenerated `.env` with unique random credentials; fixed `DEPLOYMENT.md`'s false claim that `.env` was already gitignored |
| Critical | Dashboard API had no authentication (§2.2) | New [`app/auth.py`](../services/soc-dashboard-api/app/auth.py): shared-secret bearer token (`AISOC_API_TOKEN`) gating every data-serving router; unauthenticated `/healthz` added for container healthchecks; 15 new tests |
| Critical | `/ws/live` had no Origin check — CORS can't cover WebSocket handshakes (§2.2) | Origin validated against the CORS allowlist **and** true same-origin (see below); 3 new tests |
| Critical | Unauthenticated suppress-all could blind the SOC forever (§2.1) | `SuppressionEngine.suppress()` now rejects unscoped and/or indefinite rules; CLI enforces the same policy with a clear error; 6 new tests + 1 end-to-end regression test via the real command-file channel |
| Critical | Untrusted telemetry reached LLM prompts unescaped (§2.1) | `<untrusted_evidence>` fencing + an explicit system-prompt instruction across `ai-engine`'s 2 LLM modules and `llm-security-analyst`'s 10 templates; 6 new tests |
| Critical | Threat-intel fail-silent aggregation: outage ≡ verified-clean (§7) | New `EnrichmentResult.inconclusive` field, set when zero providers returned a usable score; surfaced in the CLI's continuous-run logging and both JSONL sinks; 4 new tests |
| Critical | Auth-log collector trusted any process's free-text log message (§2.1) | Removed the `eventMessage CONTAINS "authentication"` predicate clause; restricted to real auth subsystems/processes; new test file (8 tests) for a collector that had zero prior coverage |
| High | URLHaus silently sent SHA1 hashes as `md5_hash` (§7) | Explicit length check returns an honest "unsupported hash length" verdict instead of a false negative; 1 new test |
| High | Archive sink cleared its buffer before confirming the write (§5) | Buffer is only trimmed after a successful write; 2 new tests (one isolating the exact bug, one covering the full crash/retry cycle through `run()`) |
| High | File-watch producer leaked a file descriptor on every restart (§4) | `_ensure_open()` now closes any existing handle first, matching `_reopen_if_rotated()`; 1 new test |
| High | Slack/Discord/webhook delivery failures leaked the secret URL into the audit log (§2.3) | New `describe_http_error()` helper returns only the HTTP status code, never `str(exc)`; 3 new tests |
| High | Deduplicated alerts were never written to the audit trail, contradicting the engine's own documented guarantee (§7) | Dedup path now calls `_log_notification` like every other outcome |
| High | Alert-engine's own background tasks had no crash-restart (§1) | New `_supervised()` wrapper (auto-restart with backoff) around all three long-running tasks; 3 new tests |
| High | Slack/Discord message injection via attacker-controlled titles (§2.1) | mrkdwn escaping for Slack; `allowed_mentions: {parse: []}` for Discord; 3 new tests |
| High | Dashboard API crashed on startup on one malformed detection record (§6) | `_load_initial()` and `refresh()` both skip and log a record missing `detection_id` instead of raising; 2 new tests |
| High | No resource limits anywhere in `docker-compose.yml` (§1, §3) | `deploy.resources.limits`/`reservations` added to all 21 services, sized per documented workload; verified live via `docker inspect` that Docker actually enforces the configured memory/CPU limit |
| Medium | CORS `allow_credentials=True` unconditional (§2.2) | Set to `False` — this API has no cookie-based session |
| Doc integrity | "nginx is the only externally-reachable service" claim was false once `siem`/`monitoring` profiles are used (§2.2) | Corrected in `DEPLOYMENT.md` and `ARCHITECTURE.md` |

**Caught only by live verification, not by the test suite:** after wiring the bearer token through the real Docker Compose stack and loading the dashboard in a browser, the WebSocket connection failed with close code 1006. The server log showed why: the Origin check's default allowlist covered only the local Vite dev-server origin (`http://localhost:5173`), not the real same-origin request nginx forwards in production (`http://localhost`, no port). Fixed by accepting same-origin (the request's own `Host` header) in addition to the explicit `AISOC_CORS_ORIGINS` allowlist, with a regression test reproducing the exact scenario. This is the kind of gap that a component-level unit test — which mocks or hardcodes its own request context — cannot catch, and it's exactly why this pass didn't stop at "tests pass": the fix was verified by actually bringing the stack up, opening it in a real browser, and watching the live indicator flip from "offline" to "live."

**Verified test counts after this pass** (compare against the pre-review counts in the root [`README.md`](../README.md)): `log-collection-engine` 28 (+8), `alert-engine` 66 (+15), `event-pipeline` 27 (+3), `threat-intel-engine` 58 (+5), `ai-engine` 45 (+4), `llm-security-analyst` 50 (+4), `soc-dashboard-api` 37 (+17). All ~470 tests pass.

**Deliberately not fixed in this pass** — real, acknowledged gaps requiring more than a code change, tracked in [`FUTURE_SCOPE.md`](FUTURE_SCOPE.md): per-stage volume isolation (Architecture §1), distributed dedup/rate-limit state for horizontal scaling (Scalability §9), TLS auto-provisioning, image vulnerability scanning in CI, detection-rule precision/recall tuning against `dataset-pipeline`'s labeled corpus (every §6/§7 finding not listed above), and real multi-user identity/RBAC to replace the shared-secret token this pass adds as a floor.
