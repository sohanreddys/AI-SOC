# SOAR Engine

Security Orchestration, Automation, and Response for AI-SOC: automated
playbooks (isolate endpoint, kill process, block IP, disable account,
quarantine file, notify Slack, notify Teams, open Jira ticket, generate
ServiceNow incident) triggered off real detections, with approval
workflows, simulation mode, rollback, an append-only audit log, and
playbook versioning.

See [`../../docs/SOAR_ARCHITECTURE.md`](../../docs/SOAR_ARCHITECTURE.md)
for the full design writeup — why three of the nine actions default to
simulation and are never exercised destructively by this project's own
tests, the reversibility classification per action, the run/step state
machine, and why `soc-dashboard-api`'s `/api/soar/*` proxy is the first
write-capable route in that codebase. This document covers running it
and the decisions specific to this service's own code.

## Local development

```bash
cd services/soar-engine
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q tests/
```

72 tests, all real computation: a real disposable subprocess spawned and
actually killed, a real file quarantined and restored byte-for-byte, real
HTTP round trips against a local test server for every notification/
ticketing action, a real FastAPI `TestClient` exercising full playbook
YAML → run-completed flows, and a real end-to-end scenario where a
detection appended to a tailed file auto-triggers a playbook through the
actual background worker thread. The three `pf`/`dscl`-backed actions
(`isolate_endpoint`, `block_ip`, `disable_account`) are verified through
simulation mode and their honest-degradation-without-privilege path —
see the architecture doc's §1 and §12 for why this project's own tests
never exercise their real-privileged-execution path.

## Running it

```bash
# Full service: FastAPI app (playbook CRUD, approvals, runs) + the
# background worker that tails detections and expires stale approvals.
python -m soar_engine.main serve --port 8010

# One-off operations without the HTTP layer:
python -m soar_engine.main create-playbook playbooks/block_scanner_ip.yaml --author alice
python -m soar_engine.main list-playbooks
python -m soar_engine.main simulate block-scanner-ip --detection-file detection.json
python -m soar_engine.main pending-approvals
python -m soar_engine.main approve <step_execution_id> --actor alice
python -m soar_engine.main reject <step_execution_id> --actor alice --reason "too risky"
python -m soar_engine.main rollback <run_id> --actor alice
```

`playbooks/` has five sample playbooks covering all nine actions —
`isolate_compromised_host.yaml`, `block_scanner_ip.yaml`,
`privilege_escalation_response.yaml`, `credential_attack_response.yaml`,
`quarantine_malware_file.yaml`.

## Configuration

All env vars are optional; every action degrades honestly (not silently)
when its config is missing.

| Variable | Purpose |
|---|---|
| `AISOC_SOAR_ENGINE_DB` | SQLite path (default `data/soar.db`) |
| `AISOC_SOAR_ENGINE_QUARANTINE_DIR` | Quarantine destination (default `data/quarantine`) |
| `AISOC_SOAR_DETECTIONS_PATH` | Detections stream to tail (default `../../logs/detections/detections.jsonl`) |
| `AISOC_SOAR_SLACK_WEBHOOK_URL` / `AISOC_SOAR_TEAMS_WEBHOOK_URL` | Notification webhooks |
| `AISOC_SOAR_JIRA_BASE_URL` / `_EMAIL` / `_API_TOKEN` / `_PROJECT_KEY` | Jira Cloud REST v3 |
| `AISOC_SOAR_SERVICENOW_INSTANCE_URL` / `_USERNAME` / `_PASSWORD` | ServiceNow Table API |

## File layout

| File | Role |
|---|---|
| `soar_engine/models.py` | `ActionName`, `Reversibility`, run/step/approval state machines, `AuditEntry` |
| `soar_engine/conditions.py` | Trigger condition evaluator against real `Detection` fields |
| `soar_engine/playbook_yaml.py` | Parses + validates playbook YAML |
| `soar_engine/actions/` | The nine actions + the shared privilege-wall helper |
| `soar_engine/store.py` | `SOARStore` — SQLite persistence, immutable playbook versioning |
| `soar_engine/engine.py` | `PlaybookEngine` — trigger matching, resumable run/step execution, approvals, rollback |
| `soar_engine/worker.py` | `TriggerWorker` — background threads: detection tailing, approval expiry |
| `soar_engine/service.py` | FastAPI app (mirrors `soc-dashboard-api`'s own lifespan+background-task shape) |
| `soar_engine/file_tail.py` | `FileTailer` (6th copy of this project's shared tailer; see its own docstring) |
| `main.py` | CLI: `serve`, `create-playbook`, `list-playbooks`, `simulate`, `approve`, `reject`, `pending-approvals`, `rollback` |

## Wiring into the dashboard

`soc-dashboard-api`'s `app/routers/soar.py` proxies `/api/soar/*` to this
service's own FastAPI app over HTTP — not a shared-volume read, since
this is the first *write*-capable integration in that codebase (approving/
rejecting a step, triggering a run are real mutations). The dashboard's
SOAR section (pending approvals with real approve/reject buttons, a
playbook list, a per-run step timeline, and the audit log) is
`soc-dashboard/src/components/SOAR.tsx`.
