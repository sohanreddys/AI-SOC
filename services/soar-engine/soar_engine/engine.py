"""`PlaybookEngine`: trigger matching -> run creation -> step-by-step
execution with approval gating, simulation, and rollback.

Design decision — a run advances one step at a time and can genuinely
pause: `advance_run()` walks a run's steps in order and returns as soon
as it hits a step that needs a human decision (`AWAITING_APPROVAL`) or
runs out of steps. This makes a run resumable by construction — calling
`advance_run()` again after `approve_step()`/`reject_step()` just picks
up where it left off, reading the persisted `StepExecution` state
rather than needing an in-memory continuation. That's what makes a
playbook's approval-gated step survive this process restarting.

Design decision — a step failure doesn't abort the rest of the run: a
playbook step failing (e.g. `block_ip` hitting the privilege wall) still
lets a later `notify_slack` step run -- a SOC analyst needs the
notification precisely *because* the automated action didn't go
through. The run's own final status (`FAILED` if any step failed,
`COMPLETED` otherwise) still surfaces that something went wrong; it
just doesn't get to silently swallow the rest of the response.

Design decision — approval requests carry a real expiry, and expiring
one fails safe: `expire_stale_approvals()` (called by the background
loop in `service.py`) marks a stale request `EXPIRED`, its step
`EXPIRED`, and the run `EXPIRED` -- never auto-approved. A SOAR whose
default failure mode for "nobody responded in time" was "run it
anyway" would defeat the entire point of an approval gate.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any

from .actions import ACTIONS
from .actions.base import BaseAction
from .conditions import evaluate_trigger
from .models import (
    ActionName,
    ApprovalRequest,
    ApprovalStatus,
    AuditEntry,
    Playbook,
    PlaybookRun,
    PlaybookStatus,
    RunStatus,
    StepExecution,
    StepStatus,
)
from .store import SOARStore

logger = logging.getLogger("soar_engine.engine")

DEFAULT_APPROVAL_TIMEOUT_SECONDS = 3600.0
# File 12: the captured group is now a dotted PATH ("host", or
# "process.pid"), not a single field -- one or more identifier segments
# joined by literal dots. Still no bracket/index syntax and no operators,
# so this stays a lookup path, not an expression language.
_TEMPLATE_RE = re.compile(r"\{\{\s*detection\.([a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*)\s*\}\}")

_TERMINAL_STEP_STATUSES = (StepStatus.SIMULATED, StepStatus.EXECUTED, StepStatus.FAILED, StepStatus.ROLLED_BACK, StepStatus.EXPIRED)


def _append_audit_safe(store: SOARStore, entry: AuditEntry, *, consequential: bool = False) -> None:
    """Best-effort audit write -- matches the convention File 3/4/9
    already established in auth.py/service.py (_record_denial,
    _deny_if_self_approval, _append_audit_safe): a database error
    writing an audit row must never propagate up and turn an
    already-real outcome into a confusing, misleading response.

    Design decision (this file, extending that convention) --
    `consequential=True` for events that follow a REAL, already-taken
    action (a step that actually executed or rolled back with
    simulate=False, a run that included one) vs `consequential=False`
    for purely informational lifecycle markers (run_started,
    step_started, awaiting_approval, an approval decision that hasn't
    been executed yet). Both tiers use the same non-raising, log-and-
    continue behavior -- silently swallowing failures identically would
    hide exactly the case that matters most (a destructive action
    happened and now has no audit trail), so `consequential` events log
    at a level/message that says so explicitly, while informational
    ones log a plain warning. This project has no logger.critical
    precedent anywhere (grepped) -- both tiers use logger.exception
    (already this codebase's convention for "recoverable but
    noteworthy"), differing in message text, not log level."""
    try:
        store.append_audit(entry)
    except Exception:
        if consequential:
            logger.exception(
                "AUDIT WRITE FAILED for a real, already-executed action (event_type=%s, run_id=%s, step_execution_id=%s) "
                "-- the action itself already happened and is recorded in step_executions regardless; only this "
                "audit_log entry is missing. Continuing rather than turning an already-real outcome into a 500.",
                entry.event_type, entry.run_id, entry.step_execution_id,
            )
        else:
            logger.exception("audit write failed for event_type=%s -- continuing", entry.event_type)


def _resolve_template_path(detection: dict[str, Any], path: str) -> Any:
    """Safe, dict-only traversal for one dotted path (e.g. "host" or
    "process.pid"): each segment is looked up with plain `dict.get()`,
    never `getattr`/`eval`/any other Python-object traversal -- there is
    no way from here to reach outside a plain JSON-shaped dict structure
    into object internals or arbitrary code execution (File 12's
    security constraint).

    A missing key, a `None` value at any point, or a non-dict value
    encountered before the path is exhausted (e.g. `process.pid.x` where
    `pid` is an int, or a sample YAML author guessing at a path deeper
    than the real Detection schema goes) all resolve to `None`
    uniformly -- "fail safe, no crash, no exception". The caller
    (`_resolve_params`'s `_sub`) already treats `None` as "leave the
    template's literal text alone", exactly matching this module's
    pre-existing behavior for the single-flat-field case, so an
    unsupported/unresolvable path degrades to inert text in the param
    rather than ever raising into the engine's execution path."""
    current: Any = detection
    for segment in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(segment)
        if current is None:
            return None
    return current


def _resolve_params(params: dict[str, Any], detection: dict[str, Any] | None) -> dict[str, Any]:
    """The one templating feature a playbook step actually needs: pull a
    field off the triggering detection into a param string
    (`{{detection.host}}` -> the real host value, `{{detection.process.
    pid}}` -> one level into the nested `process` dict -- see
    _resolve_template_path). Not a general expression language -- no
    list indexing, no operators, no attribute traversal; unmatched or
    unresolvable placeholders pass through untouched, and recurses into
    nested dict/list param values (not just top-level string params) so
    a template inside a nested params structure is resolved the same
    way a top-level one is."""
    if not detection:
        return dict(params)

    def _sub(match: re.Match) -> str:
        value = _resolve_template_path(detection, match.group(1))
        return str(value) if value is not None else match.group(0)

    def _resolve_value(value: Any) -> Any:
        if isinstance(value, str):
            return _TEMPLATE_RE.sub(_sub, value)
        if isinstance(value, dict):
            return {k: _resolve_value(v) for k, v in value.items()}
        if isinstance(value, list):
            return [_resolve_value(v) for v in value]
        return value

    return {k: _resolve_value(v) for k, v in params.items()}


class PlaybookEngine:
    def __init__(self, store: SOARStore, actions: dict[ActionName, BaseAction] | None = None, *, approval_timeout_seconds: float = DEFAULT_APPROVAL_TIMEOUT_SECONDS) -> None:
        self._store = store
        self._actions = actions if actions is not None else ACTIONS
        self._approval_timeout_seconds = approval_timeout_seconds

    # -- trigger matching -----------------------------------------------------

    def find_matching_playbooks(self, detection: dict[str, Any]) -> list[Playbook]:
        matches = []
        for summary in self._store.list_playbooks(status=PlaybookStatus.ENABLED):
            playbook = self._store.get_playbook(summary["playbook_id"])
            if playbook is not None and evaluate_trigger(detection, playbook.conditions, playbook.trigger_match):
                matches.append(playbook)
        return matches

    # -- run lifecycle ---------------------------------------------------------

    def start_run(self, playbook: Playbook, *, detection: dict[str, Any] | None, simulate: bool, actor: str = "engine") -> PlaybookRun:
        trigger_detection_id = (detection or {}).get("detection_id")
        run = PlaybookRun(playbook_id=playbook.playbook_id, version=playbook.version, trigger_detection_id=trigger_detection_id, simulate=simulate)
        created = self._store.create_run(run)
        if not created:
            # File 13: create_run() returning False means idx_runs_dedup
            # rejected this exact (playbook_id, trigger_detection_id)
            # pair -- a redelivered/duplicate detection (Kafka
            # at-least-once, or a concurrent double-dispatch), not a
            # genuinely new one. Never silently drop it (the caller still
            # gets a real, already-existing run back) and never start a
            # second one -- no new step_executions, no second run_started,
            # just an audit record that this was recognized as a repeat.
            existing = self._store.get_run_by_trigger_detection(playbook.playbook_id, trigger_detection_id)
            _append_audit_safe(self._store, AuditEntry(
                event_type="duplicate_detection_skipped", actor=actor,
                run_id=existing["id"] if existing else None, playbook_id=playbook.playbook_id,
                detail={"trigger_detection_id": trigger_detection_id, "existing_run_id": existing["id"] if existing else None},
            ))
            if existing is None:
                # Rows are never deleted in this store, so this should be
                # unreachable -- but returning a fabricated run here would
                # be worse than a clear failure.
                raise RuntimeError(f"duplicate run rejected for playbook={playbook.playbook_id!r} trigger_detection_id={trigger_detection_id!r}, but no existing run could be found")
            # Deliberately read-only: an earlier version of this branch
            # called advance_run(existing["id"]) to auto-resume a run left
            # mid-flight by a crash before its own redelivery. That
            # introduced a real hazard File 13's own concurrency test
            # caught -- every losing thread/consumer in a duplicate race
            # resolves to the SAME existing run, so multiple callers could
            # end up calling advance_run() concurrently against the one
            # run_id, which was never designed to be re-entered by more
            # than one caller at a time (unlike approve_step/reject_step,
            # each of which only ever advances a run they just, uniquely,
            # transitioned). Simply returning the existing run's current
            # state is unconditionally safe; resuming a genuinely crashed
            # mid-flight run is a real gap, but the correct fix for that
            # is a dedicated, single-caller recovery sweep (comparable to
            # expire_stale_approvals()), not something to bolt onto the
            # concurrent duplicate-detection path.
            return self._get_run(existing["id"])
        for index, step in enumerate(playbook.steps):
            step_exec = StepExecution(
                run_id=run.id, step_index=index, step_id=step.step_id, action=step.action,
                params=_resolve_params(step.params, detection), requires_approval=step.requires_approval, simulate=simulate,
            )
            self._store.create_step_execution(step_exec)
        _append_audit_safe(self._store, AuditEntry(
            event_type="run_started", actor=actor, run_id=run.id, playbook_id=playbook.playbook_id,
            detail={"trigger_detection_id": trigger_detection_id, "simulate": simulate, "version": playbook.version},
        ))
        return self.advance_run(run.id, actor=actor)

    def advance_run(self, run_id: str, *, actor: str = "engine") -> PlaybookRun:
        run_row = self._store.get_run(run_id)
        if run_row is None:
            raise ValueError(f"no such run: {run_id}")
        playbook_id = run_row["playbook_id"]

        any_failed = False
        for step in self._store.list_step_executions(run_id):
            if step.status in _TERMINAL_STEP_STATUSES:
                any_failed = any_failed or step.status in (StepStatus.FAILED, StepStatus.EXPIRED)
                continue

            if step.status == StepStatus.REJECTED:
                self._store.update_run_status(run_id, RunStatus.REJECTED, completed_at=time.time())
                _append_audit_safe(self._store, AuditEntry(event_type="run_rejected", actor=actor, run_id=run_id, playbook_id=playbook_id, detail={"step_id": step.step_id}))
                return self._get_run(run_id)

            if step.status == StepStatus.AWAITING_APPROVAL:
                return self._get_run(run_id)  # still paused

            if step.status == StepStatus.PENDING:
                if step.requires_approval and not step.simulate:
                    self._pause_for_approval(step, actor=actor, playbook_id=playbook_id)
                    return self._get_run(run_id)
                self._execute_step(step, actor=actor, playbook_id=playbook_id)
                any_failed = any_failed or step.status == StepStatus.FAILED
                continue

            if step.status == StepStatus.APPROVED:
                self._execute_step(step, actor=actor, playbook_id=playbook_id)
                any_failed = any_failed or step.status == StepStatus.FAILED
                continue

        final_status = RunStatus.FAILED if any_failed else RunStatus.COMPLETED
        self._store.update_run_status(run_id, final_status, completed_at=time.time())
        # consequential=True: this run may have included real,
        # non-simulated destructive steps -- this is the closing record
        # of that.
        _append_audit_safe(self._store, AuditEntry(event_type=f"run_{final_status.value}", actor=actor, run_id=run_id, playbook_id=playbook_id, detail={}), consequential=True)
        return self._get_run(run_id)

    def _pause_for_approval(self, step: StepExecution, *, actor: str, playbook_id: str) -> None:
        # `actor` here is whatever started this run (start_run's own
        # `actor` param, threaded through advance_run) -- for an
        # HTTP-triggered run that's now the authenticated principal
        # service.py resolves (see soar_engine.auth.current_principal),
        # not a client-supplied body field; for TriggerWorker it's the
        # fixed system principal. Recorded here, at creation time, so
        # self-approval prevention (service.py's approve_step/
        # reject_step) has a trusted value to compare the approver
        # against -- never derived at decision time from anything the
        # approve/reject caller supplies.
        approval = ApprovalRequest(run_id=step.run_id, step_execution_id=step.id, expires_at=time.time() + self._approval_timeout_seconds, requested_by=actor)
        self._store.create_approval_request(approval)
        step.status = StepStatus.AWAITING_APPROVAL
        self._store.update_step_execution(step)
        self._store.update_run_status(step.run_id, RunStatus.WAITING_APPROVAL)
        _append_audit_safe(self._store, AuditEntry(
            event_type="awaiting_approval", actor=actor, run_id=step.run_id, step_execution_id=step.id, playbook_id=playbook_id,
            detail={"step_id": step.step_id, "action": step.action.value, "expires_at": approval.expires_at},
        ))

    def _execute_step(self, step: StepExecution, *, actor: str, playbook_id: str) -> None:
        # File 9: completes the RUN_STARTED -> STEP_STARTED ->
        # STEP_COMPLETED/FAILED -> RUN_COMPLETED/FAILED lifecycle --
        # previously this engine only ever audited a step's *outcome*,
        # never that it began, so a step that hung or crashed before
        # producing any result left no trace it had even started.
        _append_audit_safe(self._store, AuditEntry(
            event_type="step_started", actor=actor, run_id=step.run_id, step_execution_id=step.id, playbook_id=playbook_id,
            detail={"step_id": step.step_id, "action": step.action.value},
        ))
        action = self._actions.get(step.action)
        if action is None:
            step.status, step.error, step.executed_at = StepStatus.FAILED, f"no action registered for {step.action.value}", time.time()
            self._store.update_step_execution(step)
            return

        try:
            result = action.execute(step.params, simulate=step.simulate)
        except Exception as exc:  # a programming error in the action, not an expected failure mode
            step.status, step.error, step.executed_at = StepStatus.FAILED, f"action raised: {exc}", time.time()
            self._store.update_step_execution(step)
            # consequential=True: the action may have partially run
            # before raising -- its real-world side effects, if any, are
            # unknown, so this is treated as consequential to be safe.
            _append_audit_safe(self._store, AuditEntry(event_type="step_failed", actor=actor, run_id=step.run_id, step_execution_id=step.id, playbook_id=playbook_id, detail={"error": step.error}), consequential=True)
            return

        step.result = {
            "success": result.success, "simulated": result.simulated, "message": result.message,
            "detail": result.detail, "rollback_token": result.rollback_token, "reversible": result.reversible,
        }
        step.executed_at = time.time()
        step.status = StepStatus.SIMULATED if result.simulated else (StepStatus.EXECUTED if result.success else StepStatus.FAILED)
        if not result.success:
            step.error = result.message
        self._store.update_step_execution(step)
        # consequential=True only when this was a REAL action (not
        # simulate=True) -- a simulated step never had a real side
        # effect to lose track of.
        _append_audit_safe(self._store, AuditEntry(
            event_type=f"step_{step.status.value}", actor=actor, run_id=step.run_id, step_execution_id=step.id, playbook_id=playbook_id,
            detail={"action": step.action.value, "success": result.success, "message": result.message},
        ), consequential=not result.simulated)

    # -- approval decisions -----------------------------------------------------

    def approve_step(self, step_execution_id: str, *, actor: str, reason: str | None = None) -> StepExecution:
        return self._decide_step(step_execution_id, approve=True, actor=actor, reason=reason)

    def reject_step(self, step_execution_id: str, *, actor: str, reason: str | None = None) -> StepExecution:
        return self._decide_step(step_execution_id, approve=False, actor=actor, reason=reason)

    def _decide_step(self, step_execution_id: str, *, approve: bool, actor: str, reason: str | None) -> StepExecution:
        step = self._store.get_step_execution(step_execution_id)
        if step is None:
            raise ValueError(f"no such step execution: {step_execution_id}")

        now = time.time()
        # One atomic conditional UPDATE, not read-status-then-write: two
        # concurrent decisions on the same step (two /approve calls, or
        # an approve racing a reject) can now never both succeed -- see
        # SOARStore.decide_pending_step's own docstring. The loser gets
        # exactly the same "not awaiting approval" error a caller would
        # already see for a step decided moments earlier.
        if not self._store.decide_pending_step(step_execution_id, approve=approve, decided_by=actor, reason=reason, now=now):
            current = self._store.get_step_execution(step_execution_id)
            status = current.status.value if current is not None else "unknown"
            raise ValueError(f"step {step_execution_id} is not awaiting approval (status={status})")

        run_row = self._store.get_run(step.run_id)
        _append_audit_safe(self._store, AuditEntry(
            event_type="step_approved" if approve else "step_rejected", actor=actor, run_id=step.run_id,
            step_execution_id=step.id, playbook_id=run_row["playbook_id"] if run_row else None, detail={"reason": reason},
        ))
        self.advance_run(step.run_id, actor=actor)
        return self._store.get_step_execution(step_execution_id)

    def record_ingestion_rejection(self, *, source: str, reason: str, actor: str) -> None:
        """File 13: a detection event a DetectionSource could not decode
        never reaches find_matching_playbooks/start_run at all -- this is
        the only place worker.py touches the store for that case, so the
        rejection isn't a silent gap in the audit trail. `reason` is
        expected to already be a safe, generic description (e.g. an
        exception type name, matching worker.py's/bootstrap.py's own
        `_safe_error` convention) -- never the raw undecodable payload,
        which is exactly the thing that failed to parse/validate and so
        cannot be trusted to be safe to serialize."""
        _append_audit_safe(self._store, AuditEntry(
            event_type="detection_ingestion_rejected", actor=actor, detail={"source": source, "reason": reason},
        ))

    def expire_stale_approvals(self, *, actor: str = "engine") -> int:
        now = time.time()
        expired_count = 0
        for approval in self._store.list_pending_approvals(limit=10_000):
            if approval.expires_at is None or approval.expires_at > now:
                continue
            approval.status, approval.decided_at, approval.decided_by = ApprovalStatus.EXPIRED, now, actor
            self._store.update_approval_request(approval)

            step = self._store.get_step_execution(approval.step_execution_id)
            if step is not None and step.status == StepStatus.AWAITING_APPROVAL:
                step.status = StepStatus.EXPIRED
                self._store.update_step_execution(step)
                run_row = self._store.get_run(step.run_id)
                self._store.update_run_status(step.run_id, RunStatus.EXPIRED, completed_at=now)
                _append_audit_safe(self._store, AuditEntry(
                    event_type="approval_expired", actor=actor, run_id=step.run_id, step_execution_id=step.id,
                    playbook_id=run_row["playbook_id"] if run_row else None, detail={"step_id": step.step_id},
                ))
            expired_count += 1
        return expired_count

    # -- rollback ------------------------------------------------------------

    def rollback_run(self, run_id: str, *, actor: str) -> list[dict[str, Any]]:
        run_row = self._store.get_run(run_id)
        playbook_id = run_row["playbook_id"] if run_row else None
        results = []
        for step in reversed(self._store.list_step_executions(run_id)):
            if step.status != StepStatus.EXECUTED:
                continue  # only real (non-simulated), successfully-executed steps have anything to undo
            action = self._actions.get(step.action)
            if action is None:
                continue
            # File 9: same RUN_STARTED->STEP_STARTED reasoning as
            # _execute_step above, for the rollback side of the
            # lifecycle -- STEP_ROLLBACK_STARTED before the (possibly
            # slow, possibly failing) real HTTP/subprocess call, not
            # only STEP_ROLLBACK_COMPLETED/FAILED after.
            _append_audit_safe(self._store, AuditEntry(
                event_type="step_rollback_started", actor=actor, run_id=run_id, step_execution_id=step.id, playbook_id=playbook_id,
                detail={"step_id": step.step_id, "action": step.action.value},
            ))
            # rollback_token may (for historical, pre-File-8 rows) still
            # contain raw credential fields internally -- action.
            # rollback() itself never reads them (it re-fetches live
            # config, see open_jira_ticket.py/generate_servicenow_
            # incident.py's own File 8 docstrings), and this value is
            # never itself written into an audit entry -- only result.
            # message (a plain string) is, below, and that goes through
            # _append_audit_safe -> store.append_audit -> redact() at
            # the write boundary (File 9) regardless.
            rollback_token = (step.result or {}).get("rollback_token")
            result = action.rollback(step.params, rollback_token)
            step.rolled_back_at = time.time()
            if result.success:
                step.status = StepStatus.ROLLED_BACK
            self._store.update_step_execution(step)
            # consequential=True: a real rollback attempt just ran
            # (successfully or not) against a step that itself
            # genuinely executed.
            _append_audit_safe(self._store, AuditEntry(
                event_type="step_rolled_back" if result.success else "step_rollback_failed", actor=actor,
                run_id=run_id, step_execution_id=step.id, playbook_id=playbook_id, detail={"message": result.message},
            ), consequential=True)
            results.append({"step_id": step.step_id, "action": step.action.value, "success": result.success, "message": result.message})
        # File 9 (audit follow-up): a single run-level summary closing
        # the rollback lifecycle, matching RUN_STARTED/RUN_COMPLETED's
        # own shape -- previously rollback_run only ever audited
        # per-step events, with no run-level record that "this run was
        # rolled back" at all.
        _append_audit_safe(self._store, AuditEntry(
            event_type="run_rolled_back", actor=actor, run_id=run_id, playbook_id=playbook_id,
            detail={"steps_attempted": len(results), "steps_succeeded": sum(1 for r in results if r["success"])},
        ), consequential=True)
        return results

    def _get_run(self, run_id: str) -> PlaybookRun:
        row = self._store.get_run(run_id)
        return PlaybookRun(
            playbook_id=row["playbook_id"], version=row["version"], trigger_detection_id=row["trigger_detection_id"],
            simulate=bool(row["simulate"]), id=row["id"], status=RunStatus(row["status"]),
            started_at=row["started_at"], completed_at=row["completed_at"],
        )
