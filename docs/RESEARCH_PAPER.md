# AI-SOC: A Modular, Independently-Verifiable Architecture for AI-Augmented Security Operations

*Research-style writeup of the system's design, implementation, and evaluation.*

## Abstract

Commercial Security Operations Center (SOC) tooling and academic
intrusion-detection research share a common weakness: the former is
opaque (closed-source detection logic, vendor-controlled ML models) and
the latter is rarely evaluated as a deployable system (published on
static datasets like KDD-99/CICIDS, not integrated with live collection,
alerting, or an operator-facing interface). This work presents AI-SOC, an
open, modular SOC pipeline spanning host telemetry collection, log
normalization, rule- and behavior-based detection, classical ML anomaly
scoring, LLM-based incident summarization, multi-channel alerting, threat
intelligence enrichment, and a live operator dashboard — implemented as
eleven independently testable services connected by a shared append-only
log contract, containerized as a single deployable stack, and validated
with 408 automated tests executed against real dependencies (real
databases, real message brokers, real trained models) rather than mocks.
We additionally contribute a labeled dataset-generation pipeline that
pairs nine safe, reproducible attack simulations with an automatic,
deterministic time-window labeling scheme, addressing the common
practical obstacle to training detection models: the absence of ground-
truth labeled data for a specific environment. We describe the
architecture, the design decisions specific to each component, and the
live verification methodology used in place of purely synthetic testing.

## 1. Introduction

### 1.1 Motivation

A SOC's effectiveness rests on a pipeline, not a single algorithm:
telemetry must be collected continuously, normalized into a common
schema, evaluated against both known-bad patterns and statistical
anomaly, enriched with external context, surfaced to a human analyst with
enough evidence to act, and routed through the right notification channel
with appropriate urgency. Most published anomaly-detection research
addresses one stage of this pipeline (typically detection) in isolation,
evaluated on a fixed offline dataset. This leaves an open question this
work addresses directly: what does the *system-level* architecture look
like when every stage is built to interoperate, and how is such a system
validated when — unlike a single classifier — its correctness includes
operational properties (does the WebSocket fan-out survive horizontal
scaling? does a missing API key degrade gracefully or crash a container?)
that a confusion matrix cannot capture?

### 1.2 Contributions

1. A shared-file-contract architecture (§3) that lets each pipeline stage
   be developed, tested, and deployed independently while composing into
   one system, verified live rather than assumed correct from unit tests
   alone.
2. A three-layer MITRE ATT&CK mapping strategy (§4) — per-event pattern
   matching, per-category curated lookup, and simulation ground truth —
   each addressing a different confidence/coverage tradeoff, documented
   in [`MITRE_ATTACK_MAPPING.md`](MITRE_ATTACK_MAPPING.md).
3. A safe, reproducible attack-simulation and auto-labeling pipeline (§5)
   that generates a genuinely labeled training dataset from live,
   observable (but harmless-by-construction) attacker behavior, rather
   than requiring either hand-labeling or a static public dataset with
   unknown relevance to the deployment environment.
4. An empirical methodology for validating distributed-systems properties
   of a SOC pipeline (§6) — specifically, live verification of
   Redis-backed WebSocket fan-out across horizontally scaled API
   replicas, and cross-container shared-volume data flow — using real
   scaled deployment rather than mocked component tests alone.

## 2. Related work

Classical network intrusion detection research (e.g., work built on
KDD-99, NSL-KDD, CICIDS2017/2018) predominantly evaluates classifiers
offline against fixed, pre-labeled datasets, and rarely publishes the
surrounding collection/alerting/UI infrastructure needed to operate the
classifier in a live environment — a gap this project's dataset-pipeline
and detection-engine attempt to close by generating and consuming labels
from the same live environment the classifier will run in. Commercial
SIEM/XDR platforms (Splunk, Elastic Security, Wazuh — the latter directly
integrated here as an optional second detection surface, see
[`FUTURE_SCOPE.md` §3](FUTURE_SCOPE.md#3-forward-wazuh-alerts-into-the-unified-pipeline))
solve the operational integration problem but as closed or
semi-closed systems whose detection logic and ML components aren't
independently inspectable or extensible by a researcher. LLM-augmented
security tooling is an emerging area (LLM-based log summarization,
natural-language incident reports); this work treats the LLM layer as one
consumer of an existing structured detection pipeline — grounded in
concrete evidence records with a chained-provider fallback for
availability — rather than as the primary detection mechanism, avoiding
the well-documented reliability and hallucination risks of using an LLM
as a standalone detector.

## 3. System architecture

### 3.1 The shared-file contract

Every backend engine is a long-running, file-watching process rather than
an RPC server (see [`ARCHITECTURE.md` §2](ARCHITECTURE.md#2-data-flow--the-shared-volume-contract)).
Producers append newline-delimited JSON records to a well-known path;
consumers watch that path with event-driven notification
(`watchdog`/`watchfiles` — never polling) and process new records as they
arrive. This has three consequences we consider load-bearing design
choices, not incidental implementation detail:

- **Independent failure domains.** A crash in `ai-engine` does not
  interrupt `threat-detection-engine`'s writes; the former simply resumes
  consuming from where it left off (tracked via file offset) once
  restarted.
- **Zero-cost consumer addition.** A new consumer (a new alert channel, a
  new storage backend writer, a new dashboard feed) is added by pointing
  it at an existing, already-populated file — no producer-side change,
  no schema negotiation beyond the existing canonical event/detection
  record shape.
- **Environment-portable identically.** The same file-watch mechanism
  works whether the "file" is a path on a local disk (development) or a
  path inside a Docker named volume mounted into multiple containers
  (production) — the architecture does not distinguish between these
  cases.

The cost of this design is the one this paper's evaluation section
addresses directly: horizontal scaling of a *stateful, in-process*
component (the dashboard API's WebSocket connection registry) does not
fall out of the file-contract model for free, and required an explicit
secondary mechanism (§6.1).

### 3.2 Detection: rule, behavior, and statistical layers

`threat-detection-engine` separates **stateless rule detectors** (a
single-event, pure-function decision — e.g., a suspicious-download
pattern) from **stateful behavior detectors** (sliding-window decisions
over multiple events — e.g., N authentication failures within M seconds
constituting a credential attack). This separation is enforced at the
module level (`detection/rules/` vs. `detection/behaviors/`), not just by
convention, so that a reviewer or new contributor can determine a
detector's statefulness from its location alone. `ai-engine` adds a third
layer — unsupervised anomaly scoring (Isolation Forest) and supervised
classification (Random Forest, XGBoost) trained via weak supervision from
the rule engine's own historical output, plus embedding-based nearest-
neighbor search over historical incidents (`sentence-transformers`,
`all-MiniLM-L6-v2`) — providing a fallback detection surface for patterns
the hand-authored rules don't cover.

### 3.3 LLM integration as a downstream consumer, not a detector

`llm-security-analyst` and `ai-engine`'s incident summarizer both consume
**already-detected** incidents (structured evidence, MITRE mapping, risk
score) and produce natural-language summaries, root-cause hypotheses, and
draft remediation guidance — the LLM is never asked to decide whether an
event is malicious from raw logs. This design choice reflects a
deliberate scope boundary: LLM output is treated as an analyst-facing
aid, not a detection decision, so a hallucinated or degraded LLM response
(handled via a documented Claude → OpenAI → local-Ollama fallback chain,
falling back further to a generic non-LLM summary if all three providers
are unavailable) never silently suppresses or fabricates a detection —
the underlying structured alert exists and is delivered regardless of
LLM availability.

## 4. MITRE ATT&CK mapping strategy

We map detections to ATT&CK at three distinct layers (fully enumerated in
[`MITRE_ATTACK_MAPPING.md`](MITRE_ATTACK_MAPPING.md)), a design decision
driven by the observation that "how confident is this mapping" is not a
single answer across the pipeline:

1. **Per-event pattern mapping** (`log-normalization-engine`) — applied
   to every normalized event regardless of downstream detection status,
   using keyword/path/port pattern matching with an explicit, propagated
   confidence value (low/medium/high) that directly scales the resulting
   risk-score contribution, so an overconfident pattern cannot silently
   inflate scores project-wide.
2. **Per-category curated mapping** (`threat-detection-engine`) — once a
   rule or behavior detector has already classified an event into one of
   10 threat categories, its MITRE technique(s) are a fixed lookup, not
   re-inferred from content, since the category-to-technique
   relationship is fixed at detector-authoring time and re-inferring it
   would only introduce unnecessary uncertainty.
3. **Simulation ground truth** (`dataset-pipeline`) — the technique label
   attached to training data is the technique the corresponding attack
   simulation was explicitly designed to demonstrate, an explicit
   filename-to-technique table rather than inferred from the simulated
   traffic's content, since the mapping is a known fact about the
   simulator, not something to be (re-)discovered.

This yields 26 curated ATT&CK techniques across 12 tactics — deliberately
scoped to what the project's actual collectors (macOS Unified Logging,
auth log, process/network/file monitors, Zeek, Wireshark) can observe,
not a claim of exhaustive ATT&CK coverage (§8, Limitations).

## 5. Dataset generation methodology

`dataset-pipeline` addresses a common practical obstacle in applied
intrusion detection: the absence of a labeled dataset relevant to the
specific environment being monitored. Rather than relying on a static
public dataset (whose relevance to a given host's actual telemetry
characteristics is unknown) or manual labeling (expensive, slow, and
itself error-prone), we generate labels **deterministically from
collection-window overlap**:

1. `CollectionOrchestrator` starts `log-collection-engine` as a
   subprocess and records a normal-activity baseline window (wall-clock
   start/end).
2. It then runs each of `attack-simulator`'s 9 simulations sequentially,
   recording the exact wall-clock window each occupied.
3. Every event collected during the campaign is labeled by exact temporal
   overlap with one of these windows — an event is labeled `port_scan` if
   and only if it occurred during the recorded window in which
   `01_port_scan.sh` was actively running, `normal` otherwise.
4. Labeled events are feature-engineered, embedded, split
   (train/validation/test, stratified with an unstratified fallback for
   categories too rare to stratify), and exported in JSON, CSV, and
   embedding form.

This labeling scheme is exact and fully auditable (the window boundaries
are themselves recorded output, not assumed), at the cost of requiring a
live collection campaign rather than being retroactively applicable to
arbitrary pre-existing logs. The attack simulations themselves are
engineered to be safe by construction — loopback-only network activity,
sandboxed file writes under a dedicated directory, and no destructive
payload in any of the 9 scripts (verified in this project by running the
full suite and confirming zero surviving processes, sockets, or
persistence artifacts via `lsof`/`ps`/`launchctl` afterward) — a property
we consider necessary for a dataset-generation methodology to be
practically reusable without requiring an isolated lab network.

## 6. Evaluation and live verification methodology

Because this system's correctness includes distributed and operational
properties that unit tests over mocked dependencies cannot establish, we
adopt a live-verification methodology: constructing the real dependency
(a real local Redis, a real local Postgres/Mongo/Elasticsearch, a real
scaled multi-container deployment) and observing the system's actual
behavior against it, in addition to (not instead of) the project's 408
unit/integration tests run in CI.

### 6.1 Cross-replica WebSocket fan-out

The dashboard API's WebSocket connection registry is per-process; naively
scaling `soc-dashboard-api` to N replicas behind a load balancer would
leave a client connected to replica A unable to see an alert noticed only
by replica B. We introduced a Redis pub/sub bridge (`live_notifier.py`)
and validated it not by inspecting the code but by constructing the
actual failure condition: scaling to 3 live replicas, connecting a single
real WebSocket client through the real nginx edge proxy, and observing
message arrival over a 22-second window. The result — 9 distinct alert
IDs arriving in tight sub-second clusters of 3, once per ~8-second demo
tick interval — is only explainable if all 3 replicas' independent
per-process timers are reaching this one client, since any single
replica's own local timer could produce at most one message per interval.
This is, to our knowledge, a more direct validation methodology than
asserting the pub/sub code is "correct" from a unit test with a mocked
Redis client, which would not have caught the actual bug this
implementation shipped with once (§6.3).

### 6.2 Cross-container data flow

To validate the shared-volume contract (§3.1) under real container
isolation (not just local filesystem access in development), we wrote a
synthetic event into the Docker-managed `aisoc_logs` volume via a
throwaway container and confirmed the independently-running
`log-normalization-engine` container observed and normalized it within
seconds — direct evidence the file-watch mechanism functions correctly
across container boundaries, not only within one process's local
filesystem view.

### 6.3 Bugs found only through live verification

Six distinct, previously-latent bugs were found exclusively by attempting
genuine live execution rather than by code review or unit testing alone,
including: a Redis subscribe-before-publish race condition (a unit test
against a mocked Redis client would not exercise the actual timing
window that exposed it); an `IndexError` from a directory-depth
assumption (`Path(__file__).resolve().parents[3]`) that held in every
service's local development layout but not inside its container image's
different directory depth; and an eager-default-evaluation bug
(`os.environ.get(KEY, expensive_expr)` evaluates `expensive_expr`
regardless of whether `KEY` is set) duplicated silently across five
services' configuration modules, surfaced only when the eagerly-evaluated
expression itself began raising inside a container. We consider this
evidence for a broader claim: for a system whose correctness depends on
deployment topology (container directory layout, horizontal scaling,
environment-variable presence), testing exclusively against local,
single-instance execution understates real deployment risk regardless of
unit-test coverage.

## 7. Results summary

| Property | Result |
|---|---|
| Backend services with independent test suites | 11 |
| Total automated test functions | ~408 |
| MITRE ATT&CK techniques mapped | 26, across 12 tactics |
| Threat categories detected | 10 |
| Attack simulations (safe, reproducible) | 9 |
| Threat-intel providers integrated | 5 |
| Alert delivery channels | 6 |
| Storage backends behind one facade | 5 (SQLite, PostgreSQL, MongoDB, Elasticsearch, vector DB) |
| Cross-replica WebSocket fan-out | Verified live at 3 replicas, zero message loss observed |
| Bugs found only via live (not unit) verification | 6, across container-layout, race-condition, and eager-evaluation classes |

## 8. Limitations

- **Curated, not exhaustive, ATT&CK coverage.** 26 techniques reflects
  what the current collectors can observe, not a claim of comprehensive
  detection (§4; see [`FUTURE_SCOPE.md` §1](FUTURE_SCOPE.md#1-full-mitre-attck-coverage-via-a-dedicated-mapper-service)).
- **Single-host telemetry scope.** The host agent covers one machine at a
  time; multi-host fleet correlation is unimplemented (§9 below,
  [`FUTURE_SCOPE.md` §4](FUTURE_SCOPE.md#4-multi-host--fleet-deployment)).
- **Weak-supervision training labels for the live ML path.** `ai-engine`'s
  models, when trained from live pipeline output rather than
  `dataset-pipeline`'s simulation-based ground truth, inherit whatever
  systematic bias exists in the rule engine's own detections — a
  structurally unavoidable property of weak supervision, mitigated but
  not eliminated by the ground-truth alternative in §5.
- **No production-scale evaluation.** The live-verification methodology
  (§6) validates architectural correctness (does cross-replica fan-out
  work at all) at small scale (3 replicas, a synthetic single-event test)
  — it does not constitute a throughput or latency benchmark under
  realistic production alert volume.
- **No authenticated access control on the dashboard API** at present
  (see [`FUTURE_SCOPE.md` §6](FUTURE_SCOPE.md#6-rbac-sso-and-multi-tenancy-for-the-dashboard)) —
  deferred to the network/reverse-proxy tier for a single-tenant
  deployment, a real gap for any multi-analyst or multi-tenant use.

## 9. Conclusion

AI-SOC demonstrates that a fully open, independently-verifiable SOC
pipeline — spanning collection through LLM-assisted analyst tooling — can
be built as a set of loosely coupled services sharing a simple file-based
contract, without sacrificing the operational rigor (real horizontal
scaling, real cross-container data flow, honest degraded-state reporting)
expected of production security infrastructure. The dataset-generation
methodology (§5) offers a template for producing environment-relevant
labeled training data without requiring either a pre-existing public
dataset of uncertain relevance or expensive manual labeling. The live-
verification methodology (§6) is offered as a broader methodological
point: for systems whose correctness depends on deployment topology, unit
tests against mocked dependencies are necessary but insufficient, and
deliberately constructing the real failure condition — a real scaled
deployment, a real container boundary — surfaced defects that would
otherwise have shipped silently.

## References

This work integrates with, and is informed by, the following external
systems and standards (not academic citations, but the concrete
dependencies this system builds on):

- MITRE ATT&CK® — [attack.mitre.org](https://attack.mitre.org)
- Zeek Network Security Monitor — [zeek.org](https://zeek.org)
- Wazuh open-source XDR — [wazuh.com](https://wazuh.com)
- `sentence-transformers` / `all-MiniLM-L6-v2` embedding model
- AbuseIPDB, VirusTotal, AlienVault OTX, OpenPhish, URLHaus threat-intel
  feeds
- Anthropic Claude, OpenAI, and Ollama (local Llama) as the LLM provider
  chain
