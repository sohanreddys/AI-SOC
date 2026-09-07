"""Core SOAR types: the nine real response actions, the playbook/run/step
state machine, approval requests, and the append-only audit trail.

Design decision — playbook versioning mirrors `detection-engineering-
platform/store.py`'s exact schema shape: a `playbooks` row is a live
pointer (`latest_version`, `status`), `playbook_versions` is immutable
history (one row per edit, never an in-place update), and rollback to
an older version is implemented as *inserting a new version* that
copies the old content rather than rewriting history — the same
reasoning that store gives (an audit trail that can be edited after
the fact isn't an audit trail).

Design decision — every action is honestly classified by whether it
can actually be undone, not just given a `rollback()` method and left
to look uniformly reversible:

- **REVERSIBLE** (`isolate_endpoint`, `block_ip`, `disable_account`,
  `quarantine_file`) — the action's side effect is state that can be
  put back: a firewall rule removed, an account re-enabled, a file
  moved back to its original path. `rollback()` does real work.
- **IRREVERSIBLE** (`kill_process`) — there is no operation that
  un-kills a process. `rollback()` for this action is a real function
  that returns `RollbackResult(success=False, ...)` with an honest
  explanation, not a fabricated no-op success. This mirrors this
  project's established "honest degradation over fabricated success"
  convention (see `ueba-engine/models.py`'s impossible-travel exclusion
  for the same principle applied to a detection instead of a response).
- **BEST_EFFORT** (`notify_slack`, `notify_teams`, `open_jira_ticket`,
  `generate_servicenow_incident`) — sending a message can't be
  unsent, but a *correction* is possible: a follow-up "this action was
  reverted" message, or closing/commenting on a ticket. `rollback()`
  attempts this and reports honestly whether the correction succeeded.

Design decision — the destructive actions in this module (`isolate_
endpoint`, `block_ip`, `disable_account`) construct real macOS `pfctl`/
`dscl` commands and, when run with the necessary privileges, execute
them for real — this is a real SOAR engine, not a demo that pretends.
But building this code is a different thing from an agent actually
mutating a live host's firewall or account state as part of its own
"does this work" verification: modifying system/security settings on a
real machine is exactly the class of action this project's own safety
policy reserves for the machine's own operator, run deliberately with
real privileges they hold — not something to be exercised as a side
effect of building the software. Every action here is therefore
designed to *default to simulation* (matching `attack-simulator`'s
"structural default," not a flag someone has to remember to pass) and
to degrade honestly, with a clear message and no partial state change,
when it lacks the privilege to act for real.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


def _new_id() -> str:
    return str(uuid.uuid4())


def _now() -> float:
    return time.time()


class ActionName(str, Enum):
    ISOLATE_ENDPOINT = "isolate_endpoint"
    KILL_PROCESS = "kill_process"
    BLOCK_IP = "block_ip"
    DISABLE_ACCOUNT = "disable_account"
    QUARANTINE_FILE = "quarantine_file"
    NOTIFY_SLACK = "notify_slack"
    NOTIFY_TEAMS = "notify_teams"
    OPEN_JIRA_TICKET = "open_jira_ticket"
    GENERATE_SERVICENOW_INCIDENT = "generate_servicenow_incident"


class Reversibility(str, Enum):
    REVERSIBLE = "reversible"
    IRREVERSIBLE = "irreversible"
    BEST_EFFORT = "best_effort"


REVERSIBILITY: dict[ActionName, Reversibility] = {
    ActionName.ISOLATE_ENDPOINT: Reversibility.REVERSIBLE,
    ActionName.BLOCK_IP: Reversibility.REVERSIBLE,
    ActionName.DISABLE_ACCOUNT: Reversibility.REVERSIBLE,
    ActionName.QUARANTINE_FILE: Reversibility.REVERSIBLE,
    ActionName.KILL_PROCESS: Reversibility.IRREVERSIBLE,
    ActionName.NOTIFY_SLACK: Reversibility.BEST_EFFORT,
    ActionName.NOTIFY_TEAMS: Reversibility.BEST_EFFORT,
    ActionName.OPEN_JIRA_TICKET: Reversibility.BEST_EFFORT,
    ActionName.GENERATE_SERVICENOW_INCIDENT: Reversibility.BEST_EFFORT,
}


class RunStatus(str, Enum):
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"
    REJECTED = "rejected"
    EXPIRED = "expired"


class StepStatus(str, Enum):
    PENDING = "pending"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    SIMULATED = "simulated"
    EXECUTED = "executed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    EXPIRED = "expired"


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


class PlaybookStatus(str, Enum):
    ENABLED = "enabled"
    DISABLED = "disabled"


@dataclass(frozen=True)
class PlaybookStep:
    step_id: str
    action: ActionName
    params: dict[str, Any] = field(default_factory=dict)
    requires_approval: bool = False
    description: str = ""


@dataclass(frozen=True)
class TriggerCondition:
    """One field/operator/value comparison against a real `Detection`
    field -- see `conditions.py` for the evaluator and the exact set of
    supported fields/operators."""

    field: str
    operator: str
    value: Any


@dataclass(frozen=True)
class Playbook:
    playbook_id: str
    name: str
    description: str
    trigger_match: str  # "all" | "any" -- how `conditions` combine
    conditions: tuple[TriggerCondition, ...]
    steps: tuple[PlaybookStep, ...]
    version: int
    status: PlaybookStatus = PlaybookStatus.ENABLED


@dataclass(frozen=True)
class ActionResult:
    success: bool
    simulated: bool
    message: str
    detail: dict[str, Any] = field(default_factory=dict)
    rollback_token: dict[str, Any] | None = None
    reversible: bool = True


@dataclass(frozen=True)
class RollbackResult:
    success: bool
    message: str
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class StepExecution:
    run_id: str
    step_index: int
    step_id: str
    action: ActionName
    params: dict[str, Any]
    requires_approval: bool
    simulate: bool
    status: StepStatus = StepStatus.PENDING
    id: str = field(default_factory=_new_id)
    result: dict[str, Any] | None = None
    error: str | None = None
    approved_by: str | None = None
    approved_at: float | None = None
    executed_at: float | None = None
    rolled_back_at: float | None = None


@dataclass
class ApprovalRequest:
    run_id: str
    step_execution_id: str
    id: str = field(default_factory=_new_id)
    status: ApprovalStatus = ApprovalStatus.PENDING
    requested_at: float = field(default_factory=_now)
    expires_at: float | None = None
    decided_by: str | None = None
    decided_at: float | None = None
    reason: str | None = None
    # The authenticated principal that triggered the run this approval
    # belongs to (soar_engine.auth.principal_from_role(...), or
    # SYSTEM_TRIGGER_WORKER_PRINCIPAL for an automated run) -- never a
    # client-supplied `actor` string. None for rows created before this
    # field existed (see store.py's migration) or when authorization was
    # fully unconfigured at request time; self-approval comparison
    # treats None as "cannot be proven to be the same principal," not as
    # a wildcard match, matching the brief's instruction not to invent
    # historical identities.
    requested_by: str | None = None


@dataclass
class PlaybookRun:
    playbook_id: str
    version: int
    trigger_detection_id: str | None
    simulate: bool
    id: str = field(default_factory=_new_id)
    status: RunStatus = RunStatus.RUNNING
    started_at: float = field(default_factory=_now)
    completed_at: float | None = None


@dataclass(frozen=True)
class AuditEntry:
    event_type: str
    actor: str
    detail: dict[str, Any]
    run_id: str | None = None
    step_execution_id: str | None = None
    playbook_id: str | None = None
    id: str = field(default_factory=_new_id)
    created_at: float = field(default_factory=_now)
