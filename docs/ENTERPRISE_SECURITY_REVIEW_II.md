# Enterprise Security Review II — AI-SOC (Post-SOAR)

**Reviewer posture:** Principal Security Engineer audit, Microsoft Defender-style enterprise-readiness review — second pass.
**Scope:** Everything added since [`docs/ENTERPRISE_SECURITY_REVIEW.md`](ENTERPRISE_SECURITY_REVIEW.md) ("Round 1"): the Detection Engineering Platform, the Threat Intel expansion (STIX 2.1/TAXII 2.1/MISP/OpenCTI), the UEBA Engine, the SOAR Engine, and the cross-cutting `docker-compose.yml`/CI-CD changes that shipped with them. Round 1's findings are not re-litigated here except as explicit regression checks (§10). This review evaluates all fifteen categories the engagement scoped: architecture, scalability, fault tolerance, observability, performance, security, maintainability, code quality, AI robustness, LLM security, supply-chain security, container security, API security, identity and access management, and secrets management.
**Method:** Direct source verification against the actual current codebase — every finding below cites `file:line` and was confirmed by reading the cited code, not inferred from filenames, docstrings, or the architecture documents these services ship with. Where a round-1 fix was regression-checked, the check performed is stated explicitly.

---

## Executive summary

The four new subsystems are, engineering-wise, the strongest work in the project: Detection Engineering Platform (201 tests, a real recursive-descent condition parser, a caught-and-fixed temporal-bucketing bug with a permanent regression test), the Threat Intel expansion (real STIX/TAXII/MISP/OpenCTI wire formats, not stubs), UEBA (a real online EWMA baseline, a real per-entity-type Isolation Forest), and SOAR (nine actions with real command construction, a resumable approval-gated state machine, honest reversibility classification). All four ship with genuinely comprehensive, dependency-free-where-possible test suites.

But **SOAR Engine introduces one Critical finding that is more severe than anything in Round 1**: its own API has no authentication, is the only backend service given a host-facing port in `docker-compose.yml`, and controls actions — killing a process, disabling an account, isolating a host from the network — that Round 1's most severe finding (the dashboard API's own missing default authentication) never had to worry about, because nothing in this project could previously *act*. Everything before SOAR was read-only. That property changed, and the access-control model did not catch up. This is not a defense-in-depth gap sitting behind another layer — for a caller that reaches port 8010 directly, it is the *only* layer, and it is absent.

**Findings by severity:** 1 Critical · 6 High · 4 Medium · 3 Low (14 total, this pass). Round 1's 8 Critical findings remain fixed on spot-check (§10) with one caveat noted there.

| # | Severity | Finding | Category |
|---|---|---|---|
| C1 | **Critical** | soar-engine's API has no authentication and is host-exposed | API security / IAM |
| H1 | High | `quarantine_file` performs unvalidated filesystem moves from templated, attacker-influenced input, with no approval gate | Security |
| H2 | High | No actor-identity binding or self-approval prevention in the approval workflow | IAM |
| H3 | High | Jira/ServiceNow credentials are persisted in plaintext inside `step_executions.result`, retrievable via the run-detail API | Secrets management |
| H4 | High | `notify_teams` has no markdown-injection escaping (`notify_slack` does) | LLM/telemetry-injection security |
| H5 | High | 3 new services (360 tests, ~27% of the suite) have zero CI/CD coverage | Supply-chain / maintainability |
| H6 | High | No rate limiting on soar-engine's API compounds C1 into an amplification vector | API security |
| M1 | Medium | Playbook templating silently no-ops on unsupported nested fields; the shipped `quarantine-malware-file` sample doesn't function as authored | Code quality |
| M2 | Medium | Approval expiry is a process-wide constant, not playbook-configurable | Maintainability |
| M3 | Medium | Open-range dependency pins, no lockfile, across all four new services | Supply-chain security |
| M4 | Medium | Worker thread crash is invisible to the container health check | Fault tolerance / Observability |
| L1 | Low | SOAR CORS is wildcarded even independent of C1 | API security |
| L2 | Low | No structured metrics/tracing from any of the four new services | Observability |
| L3 | Low | `expire_stale_approvals()` full-table-scans `approval_requests` every sweep | Performance/Scalability |

---

## 1. Architecture

The pattern established across all four additions is consistent and, on its own terms, sound: each service is self-contained (own venv, own SQLite store, own test suite), reads real upstream artifacts (`Detection` JSONL, normalized events) rather than re-deriving them, and reuses established conventions verbatim where one already existed — `detection-engineering-platform`'s immutable-version + audit-log schema was copied into `soar_engine/store.py` field-for-field; `ueba-engine`'s `FileTailer` became SOAR's, now a sixth copy of the same utility with an honestly-updated docstring each time.

The one architectural inconsistency this pass introduces: every prior backend service that isn't purely on-demand compute (`explainable-ai`) or purely read-only (`model-monitor`, `ueba-engine`, both reached by the dashboard over a shared read-only volume) has never needed its own network-reachable write surface. SOAR is the first service in this codebase whose entire job is to *mutate state outside itself* — the network, an account, a file, a third-party ticketing system — and the architecture decision to expose it as a directly-reachable FastAPI service (rather than, say, a command-queue file the dashboard API alone can append to, mirroring `alert-engine`'s own `_apply_command` pattern for its lower-stakes acknowledge/suppress actions) was made without a corresponding increase in that surface's access control. §2 (Security) and §12 (API security) cover the consequence in detail.

## 2. Security — C1: soar-engine's API has no authentication, and is host-exposed

**Evidence:**
- `services/soar-engine/soar_engine/service.py` — grep for `Depends`, `auth`, `Bearer`, `require_` across the entire file returns nothing except unrelated `author` field names. No route has an auth dependency. `app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])` (line 111) accepts requests from any origin.
- `docker-compose.yml:261-262` — `soar-engine` is the *only* backend service in the entire compose file with a `ports:` mapping to the host (`"${AISOC_SOAR_ENGINE_PORT:-8010}:8010"`). Confirmed by grep: `explainable-ai`, `model-monitor`, and `ueba-engine` — the three prior backend services with their own FastAPI/HTTP surface — all have zero `ports:` entries; they are reachable only inside the Docker network, by design (`explainable-ai`'s own compose comment states this explicitly: *"Proxied on demand... not in this service's depends_on because a request for an explanation before explainable-ai is ready degrades to a 503 from that one route, not a startup failure here"* — the design intent for every prior service was "internal only, dashboard-api is the sole entry point"). `soar-engine` breaks that pattern.

**Impact:** Anyone who can reach the Docker host's port 8010 — which, depending on the deployment's network posture (a cloud VM with a permissive security group, a shared dev box, a misconfigured firewall — exactly the scenarios Round 1's DEPLOYMENT.md already documents as realistic), can, without any credential:
- `POST /runs` to trigger any enabled playbook against a fabricated detection payload, executing `kill_process`, `block_ip`, `isolate_endpoint`, or `disable_account` for real.
- `POST /steps/{id}/approve` on any pending approval-gated step, self-declaring any `actor` name, completing an action a human was supposed to review.
- `POST /playbooks` to author a *new* playbook — including one whose `notify_slack`/`notify_teams` step sets an attacker-chosen `webhook_url` (`notify_slack.py`/`notify_teams.py` both accept a per-call `webhook_url` override), turning this into an SSRF primitive against any address the container can reach, or an exfiltration channel for whatever the playbook's `message` template pulls from a `Detection`.
- `GET /audit`, `GET /runs`, `GET /playbooks` to read the full history of what SOAR has done.

This is strictly worse than Round 1's dashboard-API-has-no-default-auth finding (which was itself Critical): that finding governed *read* access to alert data behind a documented "internal network only" assumption the deployment guide flagged as fragile. This finding governs *write* access to real destructive capability, on a path that bypasses the one auth layer (`soc-dashboard-api`'s bearer token) this project already built and enabled for every other write-adjacent route.

## 3. API security

Beyond C1 itself:

- **H6 — no rate limiting.** Nothing in `service.py` bounds request rate or concurrent runs per caller. Even after C1 is fixed with authentication, a single compromised or over-privileged credential can trigger unbounded real actions — `kill_process` against every PID an attacker can enumerate, `block_ip` against every address in a supplied list — with no circuit breaker. Compare `threat-intel-engine`'s own `RateLimiter` (built in Round 1's scope), which exists specifically because unbounded outbound calls were recognized as a real risk for that service; SOAR's *inbound* surface needs the same discipline and doesn't have it.
- **L1 — wildcard CORS independent of C1.** `allow_origins=["*"]` on a service with any mutating route is a bad default even once auth exists, since a bearer token stored in a browser's memory (once the dashboard's own token-based pattern is extended here, per the remediation plan) becomes readable by any origin that can trick a user's browser into calling this API. Should be pinned to the dashboard's own origin(s), matching `soc-dashboard-api`'s own `allowed_origins()` convention (`app/config.py`) rather than a hardcoded wildcard.
- The `soc-dashboard-api` proxy layer itself (`app/routers/soar.py`) is correctly gated behind `require_bearer_token` (confirmed: `app/main.py`'s `app.include_router(soar.router, dependencies=_auth)`) and correctly forwards upstream error status codes without swallowing them (`_forward()`'s `if response.status_code >= 400: raise HTTPException(...)`). The proxy is not the problem; the thing it proxies to is also directly reachable.

## 4. Identity and access management

- **H2 — no actor-identity binding, no self-approval prevention.** `DecisionRequest.actor` (`service.py`) and `ApprovalRequest.decided_by` are free-text strings the caller supplies with every request — there is no session, no mapping to an authenticated principal, anywhere in `soar_engine`. Even in a world where C1 is fixed and every caller must present a valid credential, nothing stops the credential-holder who *triggered* a run from also being the one who *approves* its own approval-gated step (`engine.py`'s `approve_step()` performs no check that `actor` differs from whoever started the run). The entire reason a SOAR platform gates `kill_process`/`block_ip`/`isolate_endpoint`/`disable_account` behind approval is a four-eyes control; today that control is enforceable only by social convention, not by the platform.
- The dashboard's own approver UI (`soc-dashboard/src/components/SOAR.tsx`) reinforces this: the "Your name" field is a plain, unauthenticated `<input>` persisted to `localStorage` — a UX nicety for a demo, not an identity mechanism. It should not be mistaken for one in a production posture assessment.

## 5. Secrets management — H3: plaintext credentials in the audit trail

**Evidence:** `open_jira_ticket.py:82` — `rollback_token={"issue_key": ..., "base_url": config["base_url"], "email": config["email"], "api_token": config["api_token"]}`. `generate_servicenow_incident.py:70` — same pattern with `"password": config["password"]`. This `rollback_token` becomes `ActionResult.rollback_token`, which `engine.py`'s `_execute_step()` writes verbatim into `step.result["rollback_token"]`, which `store.py`'s `update_step_execution()` JSON-serializes into the `step_executions.result` column, which `service.py`'s `_step_dict()` returns unfiltered from `GET /runs/{run_id}`.

**Impact:** The real Jira API token and the real ServiceNow password — the same credentials configured via `AISOC_SOAR_JIRA_API_TOKEN` / `AISOC_SOAR_SERVICENOW_PASSWORD` — are retrievable in plaintext by any caller (today: anyone per C1; post-fix: any authenticated dashboard user) who views a run that opened a ticket, and are stored in plaintext at rest in `soar.db`. This is the design reason rollback needs the credential *at rollback time*, but it should be re-read from the live env-var config at rollback time (exactly like `execute()` already does via `jira_config()`/`servicenow_config()`), not smuggled through a field that a viewer-facing API serializes back out.

Every other action's `rollback_token` is free of this problem — `block_ip`/`isolate_endpoint` carry only the IP/host they acted on, `quarantine_file` carries only paths, `notify_slack`/`notify_teams` carry `None`. This is specific to the two ticketing actions.

## 6. LLM/telemetry-injection security — H4: `notify_teams` lacks `notify_slack`'s escaping

**Evidence:** `notify_slack.py:27` defines `_escape_slack_mrkdwn()`, applied before every send, with its own docstring explaining exactly why: *"unescaped `&`, `<`, `>` in Slack mrkdwn render as real mentions/links; a playbook's notification text can embed attacker-influenced detection fields."* `notify_teams.py` has no equivalent function anywhere in the file — the `message` field goes into the MessageCard's `text` field verbatim, and Teams' MessageCard format *does* render a documented Markdown subset (links, bold, italics) inside `text`.

**Impact:** A playbook step like the shipped `credential-attack-response.yaml`'s `notify_teams` call templates `{{detection.user}}`/`{{detection.host}}` directly into the message. Per this project's own established threat model (the exact reasoning `notify_slack.py` itself cites, inherited from `alert-engine`'s Round-1-hardened `slack_channel.py`), a compromised host's reported username/hostname/process fields are attacker-influenced. An attacker who can influence what a compromised host reports as its own username could inject a rendered Markdown link into a SOC's Teams channel via this path — the same phishing-via-alert-channel scenario Round 1's `docs/ENTERPRISE_SECURITY_REVIEW.md` §2.1 already documented and fixed for Slack, now unfixed for Teams' equivalent capability.

This isn't strictly "AI robustness" or "LLM security" in the narrow sense (no LLM is involved in this path — see §7), but it's the same class of untrusted-telemetry-into-a-rendering-surface issue those categories cover elsewhere in this project, and belongs in the same finding family.

## 7. AI robustness and LLM security

None of the four new services (`detection-engineering-platform`, `threat-intel-engine`'s expansion, `ueba-engine`, `soar-engine`) call an LLM or embed a model whose output influences a security decision — `detection-engineering-platform`'s rule engine is deterministic condition evaluation; `ueba-engine`'s only model is a per-entity-type `IsolationForest`, an unsupervised classical model with no adversarial-prompt surface; `soar-engine` has no ML component at all. This round therefore introduces **no new LLM attack surface**, and the LLM-touching services from Round 1 (`ai-engine`, `llm-security-analyst`, `explainable-ai`'s LLM explainer) are unchanged.

**Regression check performed:** `services/llm-security-analyst/tests/test_templates.py` and `services/ai-engine/tests/test_llm.py` — both still present and still reference the Round-1 prompt-injection-hardening behavior (untrusted telemetry fields are sanitized before reaching a prompt template). Not re-run end-to-end as part of this pass; presence of the tests and the sanitization call sites they exercise is the regression signal checked here.

The one place this round *does* touch AI robustness properly is UEBA's `EntityAnomalyModel` (§9 of `docs/UEBA_ARCHITECTURE.md`): `MIN_TRAINING_WINDOWS = 10` before a model will fit at all, and `compromised_account` findings require a real trained model rather than degrading to a fabricated score — consistent with this project's honest-degradation posture. No change recommended there.

## 8. Supply-chain security

- **H5 — three new, heavily-tested services are absent from CI and CD.** `grep -n "soar-engine\|ueba-engine\|detection-engineering-platform" .github/workflows/*.yml` returns nothing. `.github/workflows/ci.yml`'s test matrix (`services/log-normalization-engine` … `services/threat-intel-engine`, 8 entries) and `cd.yml`'s Docker build matrix (same 8, plus `soc-dashboard`/`soc-dashboard-api`) both predate this round's additions and were never extended. Concretely: 201 (`detection-engineering-platform`) + 87 (`ueba-engine`) + 72 (`soar-engine`) = **360 tests — over a quarter of the project's ~1337-test suite — never run in CI.** `docker-compose.yml` references `build: ./services/soar-engine` etc., so a `docker compose up` deploys images that have never been built or tested by the pipeline that's supposed to gate what ships. This gap existed for six services before this round (`feature-store`, `model-monitor`, `explainable-ai`, `storage-layer`, `attack-simulator`, `dataset-pipeline`, per direct grep against the same workflow files) and has grown, not shrunk, with every phase since.
- **M3 — open-range pins, no lockfile.** Every `requirements.txt` added or touched this round (`soar-engine`: `fastapi>=0.110,<1`, `httpx>=0.27,<1`, `pyyaml>=6.0,<7`; `ueba-engine`: `scikit-learn>=1.4,<2`, `numpy>=1.26,<3`) follows the same range-pin convention as the rest of the project — unchanged from Round 1's own finding on this topic, just covering more surface now (scikit-learn and PyYAML are new to the dependency graph). No `requirements.lock`, `poetry.lock`, or hash-pinned `pip-compile` output exists anywhere in the repository.

## 9. Container security

- Both new backend Dockerfiles do the right thing on the one axis Round 1 flagged repeatedly: `services/soar-engine/Dockerfile:9` — `RUN useradd --create-home --uid 1000 aisoc` / `USER aisoc` — runs unprivileged, matching every other service's Dockerfile. `docker-compose.yml`'s `soar-engine` entry does not set `privileged: true` or add `cap_add: [NET_ADMIN]` — the compose file's own comment (`docker-compose.yml:277-286`, added alongside the entry) explicitly documents this as a deliberate choice: the three `pf`/`dscl`-backed actions will honestly report "insufficient privileges" rather than the container silently having real host-network-mutation capability by default. This is a genuinely good default, and worth calling out as such rather than only cataloguing problems.
- The flip side of that same design: an operator who *does* need `isolate_endpoint`/`block_ip`/`disable_account` to work for real has no documented, scoped way to grant exactly the capability needed (`CAP_NET_ADMIN` for `pf`, nothing narrower exists for `dscl` account mutation short of running as root) — the architecture doc's §12 states the tradeoff but doesn't give an operator a path forward. Covered in the remediation plan (§13.3).
- Resource limits are present and reasonable for `soar-engine` (`cpus: "0.5", memory: 256M`) — consistent with sibling services, not a finding.

## 10. Regression check on Round 1's Critical findings

Spot-checked (not a full re-audit) against the eight Round-1 Critical findings:

- **`.env` checked in identical to `.env.example`:** no longer true — `diff` confirms the two files now differ (the Round-1 fix holds).
- **Dashboard API has no default authentication:** the mechanism (`app/auth.py`'s `require_bearer_token`, opt-in via `AISOC_API_TOKEN`) is still present and still gates every data router including the new `soar.router`. The *underlying* design choice (opt-in, not mandatory) is unchanged from Round 1 and was already flagged there as still-a-risk-if-left-unset; not re-scored here since it's unchanged.
- **TLS commented out by default:** unchanged — still commented out in `docker/nginx/nginx.conf`, still documented in `DEPLOYMENT.md` as an operator-enabled step. No regression; also no improvement.

Full re-verification of the remaining five Round-1 Critical findings (forgeable auth events, unauthenticated pipeline-blinding command, LLM prompt injection, threat-intel silent-failure aggregation, shared read-write volume) was out of scope for this pass and should be part of the next full audit cycle, not assumed clean on the strength of this spot-check.

## 11. Scalability, fault tolerance, observability, performance

- **M4 — worker thread death is invisible.** `TriggerWorker._tail_loop()` (`worker.py`) wraps *per-detection* processing in `try/except Exception: logger.exception(...)`, but the outer `for line in tailer.lines(self._stop.is_set):` itself is unprotected — if `FileTailer.lines()` raises (a permission error on file reopen, an `OSError` mid-stream), the daemon thread dies silently. `service.py`'s `/health` endpoint checks only that the FastAPI process is alive (`{"status": "ok"}`, no worker-liveness check) — a Docker healthcheck against `/health` would report this container healthy indefinitely after its trigger worker has died, meaning detections silently stop auto-triggering playbooks with no signal anywhere. This is the same *class* of silent-failure risk Round 1's Critical finding #2 was about (a single failure permanently and invisibly disables a core function) — scoped smaller here (SOAR-only, not the whole pipeline), rated High-adjacent but kept at Medium because the CLI (`main.py simulate`) and manual triggering (`POST /runs`) remain available as a fallback path a Round-1-style total blind spot didn't have.
- **L3 — `expire_stale_approvals()` scans the full `approval_requests` table** (`list_pending_approvals(limit=10_000)`, called every 30s by `_expiry_loop`) rather than an indexed query filtered by `expires_at <= now`. `idx_approvals_status` exists but isn't range-queried against `expires_at`. Immaterial at current scale (a real SOC's pending-approval count is bounded by human review throughput, not automation volume), worth a one-line query change before this is relied on at higher playbook-authoring volume.
- **L2 — no structured metrics or tracing** from any of the four new services (`grep -rn "prometheus\|opentelemetry\|StatsD"` across all four returns nothing) — consistent with the rest of the project (no service anywhere emits metrics beyond log lines), so not a regression, but SOAR specifically is the service where "how many playbook runs failed in the last hour, broken down by action" is exactly the kind of operational signal a real SOC would need before trusting it, and today that requires querying the SQLite store directly or reading logs.
- No performance issues were found that are specific to this round at any realistic scale — SQLite with WAL mode, one connection shared across two daemon threads plus FastAPI's request handlers via `check_same_thread=False`, is appropriate for the request/data volumes these four services are designed for (matching every prior SQLite-backed service in this project).

## 12. Maintainability and code quality — M1: the shipped `quarantine-malware-file` sample doesn't work as authored

**Evidence:** `playbooks/quarantine_malware_file.yaml` sets `path: "{{detection.process}}"`. `Detection.process` (`threat-detection-engine/detection/models.py:102`) is typed `dict[str, Any] | None` — a structured sub-object (`{"name": ..., "pid": ..., "exe": ..., "cmdline": ...}`), not a string. `soar_engine/engine.py`'s `_resolve_params()` / `_TEMPLATE_RE` only supports single-level `detection.<field>` substitution; there is no dotted-path traversal into a nested field. `_sub()`'s fallback (`return str(value) if value is not None else match.group(0)`) means this template resolves to Python's dict-repr string (e.g. `"{'name': 'curl', 'pid': 1234, ...}"`) — which then reaches `quarantine_file.execute()` as a `path`, and correctly fails with `no such file: {'name': 'curl', ...}` (the action's own not-found handling degrades honestly rather than crashing, which is the one thing working correctly in this chain). The playbook, as shipped, will never successfully quarantine anything; `tests/test_sample_playbooks.py` verifies every sample *parses*, but nothing verifies a sample's params actually resolve to a usable value against a realistic `Detection`, so this shipped-but-non-functional sample passed the existing test suite.

This is also the mechanism behind H1 (§2): whichever *single-level* field a playbook author does correctly reference for a real file path (there currently isn't one on `Detection` — `evidence[].summary` is the closest, and it's a list, also nested) would carry attacker-influenced content straight into an unvalidated `shutil.move()` with no approval gate.

## 13. Remediation plan

Ordered by the sequence in which fixes unblock each other — several later items depend on earlier ones existing first.

### 13.1 Immediate (before this stack is reachable from anything but `localhost`)

1. **Fix C1.** Two changes, both required:
   - Remove `soar-engine`'s `ports:` mapping from `docker-compose.yml` (it does not need to be host-reachable; `soc-dashboard-api`'s proxy already provides the only intended entry point, over the internal Docker network, exactly like `explainable-ai`/`model-monitor`/`ueba-engine`).
   - Add authentication to `soar_engine/service.py` itself, not only to the proxy in front of it — defense in depth for the case where the port mapping is later re-added for legitimate debugging, or the Docker network boundary is weaker than assumed (Round 1's own finding #4 on the dashboard API already established that this project's own deployment guide documents scenarios where that boundary doesn't hold). Reuse `soc-dashboard-api/app/auth.py`'s exact opt-in-bearer-token pattern rather than inventing a second scheme — see §14.1 for the concrete diff.
2. **Fix H3** (credential-in-response): re-read Jira/ServiceNow config from the environment at rollback time instead of carrying it through `rollback_token`. See §14.2.
3. **Fix H4** (Teams escaping): port `_escape_slack_mrkdwn`'s reasoning to a Teams-appropriate escaper. See §14.3.

### 13.2 Before any real (non-simulated) playbook run against production infrastructure

4. **Fix H2** (self-approval): reject an approval decision where `actor` matches the run's own triggering actor, once C1's auth work makes `actor` a verified identity rather than a free-text string — sequencing matters here, since enforcing this against unauthenticated free text is security theater.
5. **Fix H1** (`quarantine_file` path confinement): constrain `path` to a configured allowlist of base directories (e.g., paths under the reporting host's evidence-collection root) before the move is attempted, and reject absolute paths outside it. Independent of the IAM fix — this is input validation on the action itself.
6. **Fix M1**: either extend `_resolve_params()` to support one level of dotted nesting (`{{detection.process.name}}`) with a loud failure (not a silent repr-string fallback) when a referenced field genuinely doesn't resolve, or fix the sample playbook to reference a field that actually exists as a flat string on `Detection` today (`host`, for a host-scoped quarantine action, is the honest fix if nested access isn't added) — and add a test that asserts every shipped sample's templated params resolve to non-placeholder values against a realistic `Detection` fixture.
7. **Fix H6/L1**: add per-caller rate limiting (a token bucket keyed by the authenticated identity from #1) and pin CORS to the dashboard's actual origin(s) via the same `allowed_origins()` config pattern `soc-dashboard-api` already uses.

### 13.3 Before this is relied on for real detection response, not just demo/simulation

8. **Fix H5**: add all pending services (`soar-engine`, `ueba-engine`, `detection-engineering-platform`, and the six from Round 1) to both `ci.yml`'s test matrix and `cd.yml`'s build matrix. This is mechanical — the same job template every existing entry uses — and is the highest-leverage single change in this whole plan relative to effort required.
9. **Fix M3**: adopt `pip-compile` (or equivalent) to generate hash-locked requirement files for every service, checked in alongside the existing range-pinned `requirements.txt` (kept as the human-edited source of truth, with the lockfile as the CI/build-time input) — matches how this finding was already scoped in Round 1, now extended to the new dependency surface.
10. **Fix M4**: wrap `_tail_loop`'s outer iteration in the same try/except-and-continue discipline already applied per-detection, and add a worker-liveness check to `/health` (e.g., a heartbeat timestamp the loop updates each iteration, checked against a staleness threshold) so a dead trigger worker degrades the container's reported health instead of hiding behind a process-liveness-only check.
11. **Document, don't yet implement, a capability-grant path for real `isolate_endpoint`/`block_ip`/`disable_account` execution** — a deployment note in `DEPLOYMENT.md` covering exactly what `cap_add`/root requirement each action needs and the operational tradeoff of granting it, so an operator turning off simulation mode for real is making an informed choice rather than discovering the requirement via a runtime privilege error.
12. **Fix M2, L2, L3** as capacity allows — none block a production decision on their own.

## 14. Code improvements

### 14.1 — C1: authenticate soar-engine's own API

```python
# services/soar-engine/soar_engine/auth.py (new file, mirrors
# soc-dashboard-api/app/auth.py's exact opt-in-bearer-token shape)
import hmac
import logging
import os

from fastapi import HTTPException, Request

logger = logging.getLogger("soar_engine.auth")
_TOKEN_ENV_VAR = "AISOC_SOAR_ENGINE_TOKEN"


def warn_if_unauthenticated() -> None:
    if not os.environ.get(_TOKEN_ENV_VAR):
        logger.warning(
            "%s is not set -- soar-engine is running with NO authentication. "
            "Every playbook run, approval decision, and audit record is "
            "reachable by anyone who can reach this API.", _TOKEN_ENV_VAR,
        )


def require_bearer_token(request: Request) -> None:
    expected = os.environ.get(_TOKEN_ENV_VAR)
    if not expected:
        return
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer ") or not hmac.compare_digest(header[7:], expected):
        raise HTTPException(status_code=401, detail="invalid or missing bearer token")
```

```python
# services/soar-engine/soar_engine/service.py -- wire it in
from fastapi import Depends
from .auth import require_bearer_token, warn_if_unauthenticated

# in lifespan(), before yield:
warn_if_unauthenticated()

# replace the single CORSMiddleware line's allow_origins=["*"] with a real
# allowlist (see 14.4), and gate every router function:
_auth = [Depends(require_bearer_token)]
# FastAPI route decorators don't take a shared dependency list the way
# include_router does when routes are declared directly on `app` -- add
# `dependencies=_auth` to the `APIRouter()` this file should be refactored
# to use (grouping routes under one router, matching every other service's
# `routers/` convention), or pass `dependencies=[Depends(require_bearer_token)]`
# to each @app.get/@app.post call individually if that refactor is deferred.
```

```yaml
# docker-compose.yml -- remove host exposure, add the token
soar-engine:
  <<: *python_service_defaults
  build: ./services/soar-engine
  # ports: entry removed -- internal-network-only, matching
  # explainable-ai/model-monitor/ueba-engine
  environment:
    AISOC_SOAR_ENGINE_TOKEN: ${AISOC_SOAR_ENGINE_TOKEN:?soar-engine controls destructive actions -- a token is required, not optional, unlike the dashboard API's own opt-in default}
    # ... existing vars unchanged
```

Note the compose-level `:?` required-variable syntax rather than `:-` with an empty default — unlike the dashboard API (Round 1 made that one opt-in deliberately, for a read-only service, with a loud startup warning as the compensating control), a service that can kill processes and disable accounts should not have a "just don't set the token" escape hatch baked into the default compose file. `soc-dashboard-api`'s own `AISOC_SOAR_ENGINE_URL` client then needs `Authorization: Bearer` added to its forwarded requests in `app/routers/soar.py`'s `_forward()`.

### 14.2 — H3: stop persisting credentials through `rollback_token`

```python
# services/soar-engine/soar_engine/actions/open_jira_ticket.py
# BEFORE (execute()):
rollback_token={"issue_key": body.get("key"), "base_url": config["base_url"],
                 "email": config["email"], "api_token": config["api_token"]},

# AFTER -- carry only the non-secret reference; rollback() re-reads config live:
rollback_token={"issue_key": body.get("key")},

def rollback(self, params: dict[str, Any], rollback_token: dict[str, Any] | None) -> RollbackResult:
    token = rollback_token or {}
    issue_key = token.get("issue_key")
    if not issue_key:
        return RollbackResult(success=False, message="no Jira issue key recorded to comment on")
    config = jira_config()  # re-read live config, same as execute() does
    if not all(config.get(k) for k in ("base_url", "email", "api_token")):
        return RollbackResult(success=False, message="Jira no longer configured; cannot comment on rollback")
    with httpx.Client(timeout=10.0, auth=(config["email"], config["api_token"])) as client:
        ...
```

The identical change applies to `generate_servicenow_incident.py` (carry only `sys_id`, re-read `servicenow_config()` in `rollback()`). This also improves correctness, not just secrecy: today, if credentials rotate between ticket creation and rollback, rollback silently uses the *stale* token captured at creation time instead of the current one.

### 14.3 — H4: escape Teams MessageCard text

```python
# services/soar-engine/soar_engine/actions/notify_teams.py
def _escape_teams_markdown(text: str) -> str:
    """MessageCard `text` renders a Markdown subset -- unescaped `[`, `]`,
    `(`, `)`, `*`, `_` let attacker-influenced detection fields (a host or
    user name) render as a clickable link or styled text. Same threat
    model notify_slack.py's own _escape_slack_mrkdwn() documents."""
    for ch in ("\\", "[", "]", "(", ")", "*", "_", "`"):
        text = text.replace(ch, f"\\{ch}")
    return text

# in execute(): card["text"] = _escape_teams_markdown(message)
```

### 14.4 — L1: pin CORS instead of wildcarding it

```python
# services/soar-engine/soar_engine/config.py -- add, mirroring
# soc-dashboard-api/app/config.py's allowed_origins()
def allowed_origins() -> list[str]:
    raw = os.environ.get("AISOC_SOAR_CORS_ORIGINS", "")
    return [o.strip() for o in raw.split(",") if o.strip()]

# service.py
app.add_middleware(CORSMiddleware, allow_origins=allowed_origins(),
                    allow_credentials=False, allow_methods=["*"], allow_headers=["*"])
```

## 15. Architecture improvements

1. **Move worker-liveness into the health contract.** `TriggerWorker` should expose a `last_heartbeat: float` the FastAPI `/health` route reads and compares against a staleness threshold, turning M4 from a silent failure into an observable one — the minimum bar for a service whose job is reacting to events, not just serving requests.
2. **Group SOAR's routes under an `APIRouter`, matching every other service's `routers/` convention.** Today `service.py` declares every route directly on `app`, which is why 14.1's auth-wiring note above has to explain a workaround instead of a one-line `dependencies=` addition on `include_router()`. This is the same shape `soc-dashboard-api` already uses across `alerts.py`/`stats.py`/etc. — worth conforming to before this file grows further.
3. **Give playbooks a declared capability/blast-radius tier**, surfaced in the YAML schema (`risk_tier: low|high`, say) and enforced by the engine independent of `requires_approval` — today "does this step need a human" and "how dangerous is this action" are conflated into one boolean per step, set entirely at the playbook author's discretion (nothing stops an author from shipping `kill_process` with `requires_approval: false`, even though `tests/test_sample_playbooks.py::test_kill_process_step_always_requires_approval` enforces it for the five *shipped* samples — that test doesn't and can't constrain playbooks authored later via `POST /playbooks`). A schema-level minimum-approval-requirement per `ActionName` (`kill_process`, `disable_account`, `isolate_endpoint` always require approval, full stop, validated at `parse_playbook_yaml()` / `save_playbook()` time) would make that a platform guarantee instead of a sample-playbook convention.
4. **Extend the CI/CD matrix as part of this project's own definition of "done," not a follow-up.** Nine of seventeen backend services are untested by the pipeline that's supposed to be the gate. The remediation plan (§13.3) treats this as mechanical because it is — the fact that it's mechanical and still didn't happen four services in a row is itself worth calling out as a process gap, not just a checklist item: whatever step in this project's own workflow adds a new service should include "add it to `ci.yml`/`cd.yml`" in the same breath as "write its Dockerfile," the way `README.md`'s testing-total narrative already gets updated every time.

## 16. Roadmap to production readiness

| Phase | Scope | Exit criteria |
|---|---|---|
| **0 — Stop the bleeding** (§13.1) | C1, H3, H4 | soar-engine unreachable except via the authenticated dashboard proxy; no plaintext credential leaves the ticketing actions' own module; Teams parity with Slack's escaping |
| **1 — Safe to run for real** (§13.2) | H1, H2, H6, L1, M1 | Self-approval rejected; `quarantine_file` path-confined; rate limiting live; CORS pinned; every shipped sample playbook verified to resolve real, non-placeholder param values in a test |
| **2 — Safe to depend on** (§13.3) | H5, M3, M4 | All 17 backend services in CI + CD; lockfiles for the four new services; worker-liveness reflected in `/health` |
| **3 — Operationally mature** | M2, L2, L3, architecture items 1-3 | Per-playbook approval-timeout config; basic metrics (runs/approvals/failures per action, per hour) exported somewhere queryable; a schema-enforced minimum-approval floor per action, independent of playbook-author discretion |

Phases 0 and 1 are the ones that matter before this touches anything real. Phase 2 is what separates "impressive portfolio project" from "something a team could actually operate." Phase 3 is polish that a real deployment would want but that doesn't block a go-live decision on its own.

---

*Findings in this document were verified against the source at the time of writing via direct file reads and targeted greps, not the services' own architecture docs or docstrings. Where a finding references round 1, see [`docs/ENTERPRISE_SECURITY_REVIEW.md`](ENTERPRISE_SECURITY_REVIEW.md) for the original.*
