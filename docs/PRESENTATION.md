# Presentation Talking Points

Slide-by-slide notes for demoing this project — to a technical audience
(engineering review, thesis defense, interview presentation) or a mixed
technical/non-technical audience (portfolio review, hiring panel). Each
slide lists the core message, supporting detail, and — where useful — the
live-demo action to pair with it.

---

## Slide 1 — Title

**"AI-SOC: A Complete, Self-Hosted Security Operations Center"**

Say: *"This isn't a demo of one algorithm — it's a full pipeline, from a
host telemetry collector all the way to a live dashboard, with every
stage built and independently tested, not simulated."*

---

## Slide 2 — The problem

**Most "AI SOC" projects are either all-simulation or all-wrapper.**

- Talking point: a lot of security-AI demos either fabricate the whole
  pipeline with canned JSON, or bolt an LLM onto an existing commercial
  SIEM and call the integration the whole project.
- This project instead builds the unglamorous 80% — real collection, real
  detection logic with documented false-positive tradeoffs, a real
  labeled-dataset pipeline — and treats the LLM as one more *consumer* of
  that pipeline's output, not the whole system.

---

## Slide 3 — Architecture at a glance

*(Show the top-level flowchart from [`ARCHITECTURE.md` §1](ARCHITECTURE.md#1-system-overview).)*

- Talking point: one architectural decision explains almost everything
  else — every engine is a **file-watching process**, not an RPC server.
  Producers append to a shared JSONL log; consumers watch it with
  `watchfiles`/`watchdog`, event-driven, never polling.
- Why it matters: any engine can crash and restart independently, new
  consumers cost zero producer-side changes, and the same mechanism works
  identically in local dev and inside Docker.

---

## Slide 4 — Live demo: the dashboard

*(Switch to the browser, `http://localhost`.)*

- Show the Overview page — point out the `DEMO DATA` badge and explain
  the honesty design: every response is flagged `is_demo_data`, and the
  system never silently blends real and synthetic numbers.
- Click through Alerts → click one alert → show MITRE mapping + evidence
  + AI summary in the detail view.
- Click MITRE Heatmap — point out the technique IDs are real, pulled
  directly from the detection engine's curated mapping table, not
  fabricated for the UI.

---

## Slide 5 — Detection: three layers, not one

- **Rule engine** — stateless, single-event, pure-function detectors (6
  of them).
- **Behavior engine** — stateful, sliding-window detectors across
  multiple events (6 of them) — e.g. "5 failed logins in 90 seconds."
- **AI layer** — Isolation Forest + Random Forest + XGBoost, trained via
  weak supervision, for patterns the hand-authored rules don't cover.
- Talking point: the separation between stateless and stateful is
  enforced by module location, not just convention — a reviewer can tell
  a detector's statefulness from its file path alone.

---

## Slide 6 — Live demo: watch an attack get detected

*(Run `cd services/attack-simulator && ./simulations/04_reverse_shell_sim.sh` in a terminal, dashboard visible.)*

- Say: *"This is a real reverse-shell connect-back — real process launch,
  real loopback socket — but stdin/stdout are never wired to the socket,
  so it's structurally incapable of actually giving anyone control."*
- Watch the alert appear live in the dashboard over the WebSocket feed,
  no manual refresh.

---

## Slide 7 — MITRE ATT&CK mapping: three layers, one honest confidence model

- Per-event pattern mapping (every event, keyword/path/port matching).
- Per-category curated mapping (once a detector fires, a fixed lookup).
- Simulation ground truth (dataset labels tied to a known simulation).
- Talking point: confidence values aren't decorative — they feed directly
  into risk scoring, so an overconfident pattern can't silently inflate
  scores project-wide. 26 techniques, 12 tactics — curated to match what
  the collectors can actually see, not a padded claim of full coverage.

---

## Slide 8 — The dataset problem, solved with real simulated attacks

- Talking point: training data for intrusion detection is usually either
  a stale public dataset of unknown relevance, or expensive manual
  labeling. This project generates its own: 9 safe attack simulations,
  each with a recorded wall-clock window, and every collected event is
  labeled by **exact time-window overlap** — deterministic, auditable,
  no classifier guessing the label.
- Safety: loopback-only, sandboxed file writes, zero destructive payload
  — verified after a full run by checking zero processes/sockets/
  LaunchAgents survived.

---

## Slide 9 — Scaling it for real: the Redis fan-out story

*(This is the strongest "we actually tested this" slide — use it.)*

- Talking point: the dashboard API's WebSocket registry is per-process.
  Scale to 3 replicas naively and a client on replica A never sees an
  alert noticed by replica B.
- The fix: Redis pub/sub bridges replicas.
- The proof, not just the claim: scaled to 3 real containers, connected
  one real WebSocket client through nginx, watched **9 distinct alerts
  arrive in clusters of 3, every ~8 seconds** — only explainable if all 3
  replicas' independent timers are reaching that one client.
- Say: *"I didn't just unit-test this with a mocked Redis client — I
  built the actual failure condition and watched it not fail."*

---

## Slide 10 — Live verification found real bugs

- Redis subscribe-before-publish race condition — a timing window a
  mocked-Redis unit test would never exercise.
- An `IndexError` from a hardcoded directory-depth assumption that held
  in local dev but not inside a container's different layout.
- The same eager-default-evaluation bug (`os.environ.get(KEY, expr)`
  evaluates `expr` even when `KEY` is set) silently duplicated across 5
  services' config files — found by grepping the whole codebase once,
  after the first instance broke a container.
- Talking point: for a system whose correctness depends on deployment
  topology, unit tests against mocks are necessary but not sufficient —
  building the real thing and watching it run surfaced defects code
  review alone didn't catch.

---

## Slide 11 — Containerized, full stack, one command

- `docker compose up -d` → nginx, dashboard, API, Redis, Elasticsearch,
  every pipeline engine.
- Optional profiles: `siem` (Wazuh + Zeek), `monitoring` (Prometheus +
  Grafana), `agent` (host-mode collector for Linux fleets).
- CI/CD: GitHub Actions test matrix across 8 Python services + a
  macOS-specific job for the host agent + Docker build matrix across all
  10 images, gated deploy to GHCR behind manual approval.

---

## Slide 12 — What's next

Pick 2–3 from [`FUTURE_SCOPE.md`](FUTURE_SCOPE.md) most relevant to your
audience:

- For a security audience: full ATT&CK coverage, Wazuh alert forwarding,
  UEBA.
- For a platform/infra audience: Kubernetes/Helm, multi-host fleet
  ingestion, MLOps retraining pipeline.
- For a product audience: RBAC/SSO, mobile on-call companion, SOAR
  playbooks.

---

## Slide 13 — Close

**"~408 tests, all backend services, 26 real MITRE techniques mapped, one
`docker compose up` — and every claim in this deck was verified live, not
asserted from a design doc."**

Leave the dashboard open on the Overview page as the closing visual.

---

## Timing guide

| Section | Suggested time |
|---|---|
| Slides 1–3 (problem + architecture) | 3 min |
| Slide 4 (dashboard tour) | 2 min |
| Slides 5–6 (detection + live attack demo) | 4 min |
| Slides 7–8 (MITRE + dataset) | 3 min |
| Slides 9–10 (scaling proof + bugs found) | 4 min — this is the differentiator, don't rush it |
| Slide 11 (containerization) | 1 min |
| Slides 12–13 (roadmap + close) | 2 min |
| **Total** | **~19 min + Q&A** |

For a 5-minute lightning version: Slides 1, 3, 4 (demo only, skip
narration), 9, 13.
