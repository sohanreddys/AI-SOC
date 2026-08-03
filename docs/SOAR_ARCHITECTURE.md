# Security Orchestration, Automation, and Response (SOAR) Architecture

## 1. Scope and the one constraint that shaped every decision

The brief: automated playbooks for isolate endpoint, kill process, block IP,
disable account, quarantine file, notify Slack, notify Teams, open Jira
ticket, generate ServiceNow incident — with approval workflows, simulation
mode, rollback, audit logging, and playbook versioning.

Three of those nine actions (`isolate_endpoint`, `block_ip`,
`disable_account`) are real macOS system mutations — a firewall rule, an
account's login state. Building them as fabricated no-ops that always
report success would be dishonest; actually exercising them destructively
against the real host as part of *building* the software would be its own
mistake, for reasons distinct from why the code itself is careful. That
distinction is the one constraint every design decision below traces back
to:

- Every action's real, correct command construction is implemented —
  `pfctl` anchors for network isolation, `dscl` `AuthenticationAuthority`
  toggling for account disable. This is real SOAR, not a demo.
- Every action defaults to **simulation** (`simulate=True`), matching
  `attack-simulator`'s "structural default, not a flag someone has to
  remember" philosophy — see that service's own README.
- The three privileged actions run through `run_privileged()`
  (`actions/_privileged.py`), which uses `sudo -n` (non-interactive) so a
  missing password fails immediately with a clear message instead of
  hanging on a prompt that will never arrive in an automated pipeline —
  and this project's own live verification of these three actions never
  attempts the real mutation path with elevated privilege, only the
  honest-degradation-without-privilege path and full `simulate=True`
  coverage. `kill_process` and `quarantine_file` need no elevated
  privilege against processes/files the caller already owns and *are*
  fully exercised for real in this project's own test suite.

## 2. Nine actions, honestly classified by reversibility

`models.py`'s `Reversibility` enum, applied to every action:

| Action | Reversibility | Why |
|---|---|---|
| `isolate_endpoint` | REVERSIBLE | `pfctl -a <anchor> -F all` restores normal access |
| `block_ip` | REVERSIBLE | `pfctl -T delete` removes the table entry |
| `disable_account` | REVERSIBLE | removing the `;DisabledUser;` marker re-enables the account |
| `quarantine_file` | REVERSIBLE | move back + restore original permission bits |
| `kill_process` | **IRREVERSIBLE** | no operation un-kills a process |
| `notify_slack` / `notify_teams` | BEST_EFFORT | can't unsend a message, but a correction can be posted |
| `open_jira_ticket` / `generate_servicenow_incident` | BEST_EFFORT | can't un-create a ticket, but a comment/resolve is real |

`kill_process.rollback()` exists (the `BaseAction` contract requires every
action to implement it) and always returns `success=False` with an honest
explanation — not a fabricated no-op success. Every sample playbook using
`kill_process` requires approval on that step regardless of trigger
severity, enforced by a permanent test
(`tests/test_sample_playbooks.py::test_kill_process_step_always_requires_approval`).

## 3. Playbooks are YAML, versioned the same way rules already are

`playbook_yaml.py` parses a playbook (`playbook_id`, `name`,
`trigger_match: all|any`, `conditions`, `steps`) with real validation —
an unknown action name, a duplicate `step_id`, or an unsupported condition
operator fails loudly at parse time, not as a `KeyError` deep in the
engine mid-run.

`store.py`'s versioning is a direct copy of
`detection-engineering-platform/store.py`'s scheme (see that service's own
docs for the original reasoning): `playbooks` is a live pointer
(`latest_version`, `status`); `playbook_versions` is immutable history —
every edit inserts a new row, never an in-place update; `rollback_playbook()`
inserts *another* new version copying an old one's content rather than
rewriting history. An audit trail that can be edited after the fact isn't
an audit trail.

## 4. Trigger conditions match real `Detection` fields

`conditions.py` evaluates a playbook's conditions against the exact JSON
shape `threat-detection-engine/detection/models.py`'s `Detection.to_json()`
writes to `logs/detections/detections.jsonl`: `category`, `severity`
(rank-compared, `info < low < medium < high < critical`), `host`, `user`,
`risk_score`, `engine`, `rule_id`, and the special `mitre_technique` field
(does any `mitre_mapping[]` entry have this `technique_id`). Empty
conditions never match — a playbook with no real trigger doesn't fire on
every detection by accident.

## 5. The action contract and the privilege wall

Every action implements `BaseAction.execute(params, *, simulate) ->
ActionResult` and `.rollback(params, rollback_token) -> RollbackResult`,
registered explicitly in `actions/__init__.py` (not decorator-based
auto-registration — the same explicit-registry convention this project's
prior services already use). `execute()` must never raise for an expected
failure (missing config, insufficient privilege, unreachable target) —
those are `ActionResult(success=False, ...)`, only a genuine programming
error should raise.

`actions/_privileged.py`'s `run_privileged()` is shared by the three
`pf`/`dscl`-backed actions: `sudo -n` when not already root, so an
unconfigured deployment fails fast (`insufficient_privilege=True`) instead
of hanging.

## 6. `PlaybookEngine`: a resumable run/step state machine

A run advances one step at a time (`advance_run()`) and genuinely pauses
at an approval-gated step — it returns as soon as it hits `AWAITING_
APPROVAL`, persisting all state to `SOARStore`. Calling `advance_run()`
again after `approve_step()`/`reject_step()` picks up exactly where it
left off by reading persisted `StepExecution` rows, not an in-memory
continuation — a playbook run survives this process restarting mid-approval.

A step failure does not abort the rest of the run: a `block_ip` step
hitting the privilege wall still lets a later `notify_slack` step run —
the analyst needs the notification *because* the automated action didn't
go through. The run's own final status (`FAILED` if any step failed)
still surfaces that something went wrong.

The one templating feature a playbook step needs — `{{detection.host}}`
pulling a field off the triggering detection into a param — is the only
substitution `_resolve_params()` supports; not a general expression
language.

## 7. Approval workflow: real expiry, fails safe

Every approval-gated step gets a real `ApprovalRequest` with an
`expires_at` (default 1 hour, configurable). `expire_stale_approvals()`
(called periodically by the background worker) marks a stale request
`EXPIRED`, its step `EXPIRED`, and the run `EXPIRED` — **never
auto-approved**. A SOAR whose default failure mode for "nobody responded
in time" is "run it anyway" defeats the entire point of an approval gate.

## 8. Rollback

`rollback_run()` walks a run's steps in reverse, calling `.rollback()` on
every step that reached `EXECUTED` (a real, non-simulated success —
`SIMULATED` steps never touched anything real, so there's nothing to
undo). For `kill_process`, this always honestly reports failure. For the
`BEST_EFFORT` notification/ticketing actions, it posts a real correction.

## 9. Persistence

`store.py`: `playbooks` + `playbook_versions` (immutable), `playbook_runs`,
`step_executions`, `approval_requests`, `audit_log` (append-only). One
held-open WAL-mode SQLite connection, `check_same_thread=False` so the
background worker threads and FastAPI's request handlers can share it
safely.

## 10. FastAPI service + background worker

`service.py` mirrors `soc-dashboard-api/app/main.py`'s own lifespan-managed-
background-task shape — the one prior precedent in this codebase for a
FastAPI app that is *also* a continuously-running engine, not purely
on-demand compute like `explainable-ai`. `worker.py`'s `TriggerWorker` runs
two plain daemon threads (not asyncio tasks, since the engine is fully
synchronous): one tails `logs/detections/detections.jsonl` via the sixth
copy of this project's own `FileTailer` utility and starts matching
playbook runs; the other periodically sweeps for expired approvals.

`soc-dashboard-api`'s `/api/soar/*` router
(`app/routers/soar.py`) is **the first write-capable proxy** in that
codebase — every other router there is GET-only (confirmed by grepping
for POST/PUT/PATCH/DELETE across that directory before adding this one).
Approving or rejecting a pending step, or manually triggering a run, is a
real mutation forwarded to soar-engine's own endpoints, not duplicated
into a second, independently-maintained implementation.

## 11. Verification

72 tests in `services/soar-engine/tests/`, all real computation: a real
disposable subprocess spawned and actually killed (with a permanent
regression test for a real zombie-process bug live testing caught — a
killed child stays visible to `os.kill(pid, 0)` until reaped); a real file
quarantined and restored byte-for-byte with original permissions; real
HTTP round trips against a local test server for Slack/Teams/Jira/
ServiceNow (including a real mrkdwn-injection escaping check); a real
FastAPI `TestClient` exercising the full playbook-YAML-in to run-completed
flow; and a real end-to-end scenario where a detection appended to a
tailed file auto-triggers a playbook through the actual background worker
thread. Plus 12 more tests in `soc-dashboard-api/tests/test_soar_router.py`
verifying the proxy layer itself.

## 12. Honest scope

The three privileged actions' real-execution-with-elevated-privilege path
is verified by code review and by their honest-degradation-without-
privilege path — not by this project actually mutating a live host's
firewall or account state, for the reasons in §1. An operator deploying
this for real, with real privilege (root, or a container granted
`NET_ADMIN`), is exercising a path this codebase constructs correctly but
does not itself execute destructively. `docker-compose.yml`'s `soar-engine`
entry does not run privileged by default, for the same reason.
