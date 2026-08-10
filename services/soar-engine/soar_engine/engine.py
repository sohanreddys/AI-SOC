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

DEFAULT_APPROVAL_TIMEOUT_SECONDS = 3600.0
_TEMPLATE_RE = re.compile(r"\{\{\s*detection\.([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}")

_TERMINAL_STEP_STATUSES = (StepStatus.SIMULATED, StepStatus.EXECUTED, StepStatus.FAILED, StepStatus.ROLLED_BACK, StepStatus.EXPIRED)


def _resolve_params(params: dict[str, Any], detection: dict[str, Any] | None) -> dict[str, Any]:
    """The one templating feature a playbook step actually needs: pull a
    field off the triggering detection into a param string
    (`{{detection.host}}` -> the real host value). Not a general
    expression language -- non-string params and unmatched placeholders
    pass through untouched."""
    if not detection:
        return dict(params)

    def _sub(match: re.Match) -> str:
        value = detection.get(match.group(1))
        return str(value) if value is not None else match.group(0)

    return {k: (_TEMPLATE_RE.sub(_sub, v) if isinstance(v, str) else v) for k, v in params.items()}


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
        self._store.create_run(run)
        for index, step in enumerate(playbook.steps):
            step_exec = StepExecution(
                run_id=run.id, step_index=index, step_id=step.step_id, action=step.action,
                params=_resolve_params(step.params, detection), requires_approval=step.requires_approval, simulate=simulate,
            )
            self._store.create_step_execution(step_exec)
        self._store.append_audit(AuditEntry(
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
                self._store.append_audit(AuditEntry(event_type="run_rejected", actor=actor, run_id=run_id, playbook_id=playbook_id, detail={"step_id": step.step_id}))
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
        self._store.append_audit(AuditEntry(event_type=f"run_{final_status.value}", actor=actor, run_id=run_id, playbook_id=playbook_id, detail={}))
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
        self._store.append_audit(AuditEntry(
            event_type="awaiting_approval", actor=actor, run_id=step.run_id, step_execution_id=step.id, playbook_id=playbook_id,
            detail={"step_id": step.step_id, "action": step.action.value, "expires_at": approval.expires_at},
        ))

    def _execute_step(self, step: StepExecution, *, actor: str, playbook_id: str) -> None:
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
            self._store.append_audit(AuditEntry(event_type="step_failed", actor=actor, run_id=step.run_id, step_execution_id=step.id, playbook_id=playbook_id, detail={"error": step.error}))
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
        self._store.append_audit(AuditEntry(
            event_type=f"step_{step.status.value}", actor=actor, run_id=step.run_id, step_execution_id=step.id, playbook_id=playbook_id,
            detail={"action": step.action.value, "success": result.success, "message": result.message},
        ))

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
        self._store.append_audit(AuditEntry(
            event_type="step_approved" if approve else "step_rejected", actor=actor, run_id=step.run_id,
            step_execution_id=step.id, playbook_id=run_row["playbook_id"] if run_row else None, detail={"reason": reason},
        ))
        self.advance_run(step.run_id, actor=actor)
        return self._store.get_step_execution(step_execution_id)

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
                self._store.append_audit(AuditEntry(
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
            rollback_token = (step.result or {}).get("rollback_token")
            result = action.rollback(step.params, rollback_token)
            step.rolled_back_at = time.time()
            if result.success:
                step.status = StepStatus.ROLLED_BACK
            self._store.update_step_execution(step)
            self._store.append_audit(AuditEntry(
                event_type="step_rolled_back" if result.success else "step_rollback_failed", actor=actor,
                run_id=run_id, step_execution_id=step.id, playbook_id=playbook_id, detail={"message": result.message},
            ))
            results.append({"step_id": step.step_id, "action": step.action.value, "success": result.success, "message": result.message})
        return results

    def _get_run(self, run_id: str) -> PlaybookRun:
        row = self._store.get_run(run_id)
        return PlaybookRun(
            playbook_id=row["playbook_id"], version=row["version"], trigger_detection_id=row["trigger_detection_id"],
            simulate=bool(row["simulate"]), id=row["id"], status=RunStatus(row["status"]),
            started_at=row["started_at"], completed_at=row["completed_at"],
        )
