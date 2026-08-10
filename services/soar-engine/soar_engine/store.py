"""SQLite persistence for SOAR: playbooks + immutable version history,
run/step execution state, approval requests, and an append-only audit
log. Same shape `detection-engineering-platform/store.py` and
`ueba-engine/ueba_engine/store.py` already established for this
project: one held-open WAL-mode connection, `CREATE TABLE IF NOT
EXISTS` schema run once at startup, no migration framework, epoch-float
timestamps, JSON-serialized nested fields in `TEXT` columns.

Design decision — playbook versioning is a direct copy of `detection-
engineering-platform`'s scheme: `playbooks` is a live pointer
(`latest_version`, `status`); `playbook_versions` is immutable history
(one row per edit, `PRIMARY KEY (playbook_id, version)`, full
`source_yaml` per row); `rollback_playbook()` inserts a *new* version
copying an old one's content rather than rewriting history -- an audit
trail that can be edited after the fact isn't an audit trail. See that
service's own `store.py` for the precedent this mirrors.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .config import default_db_path
from .models import (
    ActionName,
    ApprovalRequest,
    ApprovalStatus,
    AuditEntry,
    Playbook,
    PlaybookRun,
    PlaybookStatus,
    PlaybookStep,
    RunStatus,
    StepExecution,
    StepStatus,
    TriggerCondition,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS playbooks (
    playbook_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    latest_version INTEGER NOT NULL,
    status TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS playbook_versions (
    playbook_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    trigger_match TEXT NOT NULL,
    conditions TEXT NOT NULL,
    steps TEXT NOT NULL,
    source_yaml TEXT NOT NULL,
    author TEXT NOT NULL,
    change_note TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (playbook_id, version)
);

CREATE TABLE IF NOT EXISTS playbook_runs (
    id TEXT PRIMARY KEY,
    playbook_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    trigger_detection_id TEXT,
    simulate INTEGER NOT NULL,
    status TEXT NOT NULL,
    started_at REAL NOT NULL,
    completed_at REAL
);
CREATE INDEX IF NOT EXISTS idx_runs_playbook ON playbook_runs (playbook_id, started_at);
CREATE INDEX IF NOT EXISTS idx_runs_status ON playbook_runs (status, started_at);

CREATE TABLE IF NOT EXISTS step_executions (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    step_id TEXT NOT NULL,
    action TEXT NOT NULL,
    params TEXT NOT NULL,
    requires_approval INTEGER NOT NULL,
    simulate INTEGER NOT NULL,
    status TEXT NOT NULL,
    result TEXT,
    error TEXT,
    approved_by TEXT,
    approved_at REAL,
    executed_at REAL,
    rolled_back_at REAL
);
CREATE INDEX IF NOT EXISTS idx_steps_run ON step_executions (run_id, step_index);

CREATE TABLE IF NOT EXISTS approval_requests (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    step_execution_id TEXT NOT NULL,
    status TEXT NOT NULL,
    requested_at REAL NOT NULL,
    expires_at REAL,
    decided_by TEXT,
    decided_at REAL,
    reason TEXT,
    requested_by TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approval_requests (status, requested_at);
CREATE INDEX IF NOT EXISTS idx_approvals_step ON approval_requests (step_execution_id, requested_at);

CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    detail TEXT NOT NULL,
    run_id TEXT,
    step_execution_id TEXT,
    playbook_id TEXT,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_run ON audit_log (run_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_playbook ON audit_log (playbook_id, created_at);
"""


def _conditions_to_json(conditions: tuple[TriggerCondition, ...]) -> str:
    return json.dumps([{"field": c.field, "operator": c.operator, "value": c.value} for c in conditions])


def _conditions_from_json(raw: str) -> tuple[TriggerCondition, ...]:
    return tuple(TriggerCondition(field=c["field"], operator=c["operator"], value=c["value"]) for c in json.loads(raw))


def _steps_to_json(steps: tuple[PlaybookStep, ...]) -> str:
    return json.dumps([
        {"step_id": s.step_id, "action": s.action.value, "params": s.params, "requires_approval": s.requires_approval, "description": s.description}
        for s in steps
    ])


def _steps_from_json(raw: str) -> tuple[PlaybookStep, ...]:
    return tuple(
        PlaybookStep(step_id=s["step_id"], action=ActionName(s["action"]), params=s["params"], requires_approval=s["requires_approval"], description=s["description"])
        for s in json.loads(raw)
    )


class SOARStore:
    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path is not None else default_db_path()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        # check_same_thread=False (module docstring) makes it legal to
        # call this connection from another thread, but Python's sqlite3
        # module keeps non-thread-safe bookkeeping around a connection's
        # implicit transaction state -- two threads concurrently inside
        # a `with self._conn:` block on the *same* connection object can
        # raise "bad parameter or other API misuse", independent of
        # whatever the SQL itself says. This lock serializes Python-level
        # access to the one place that actually matters for File 4's
        # concurrency requirement (decide_pending_step's approve/reject
        # race) without changing the one-shared-connection architecture
        # every other method here already relies on.
        self._decision_lock = threading.Lock()
        with self._conn:
            self._conn.executescript(_SCHEMA)
            self._migrate()

    def _migrate(self) -> None:
        """No migration framework in this project (see module docstring)
        -- `CREATE TABLE IF NOT EXISTS` handles brand-new databases, and
        this handles the one case that can't: a column added to a table
        that may already exist with real rows in it. `requested_by` was
        added to `approval_requests` after this table was already
        shipping; a plain `ALTER TABLE` would fail on a fresh DB where
        the CREATE above already included the column, and `DROP`/
        recreate would destroy real approval history, which the brief
        explicitly rules out. `PRAGMA table_info` + a conditional ALTER
        is idempotent and safe to run on every startup."""
        columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(approval_requests)")}
        if "requested_by" not in columns:
            with self._conn:
                self._conn.execute("ALTER TABLE approval_requests ADD COLUMN requested_by TEXT")

    def close(self) -> None:
        self._conn.close()

    # -- playbooks + versioning -------------------------------------------

    def save_playbook(self, playbook: Playbook, *, source_yaml: str, author: str, change_note: str) -> Playbook:
        """Inserts a new immutable version and advances `playbooks.
        latest_version` -- never an in-place update to an existing
        version row."""
        now = _now()
        with self._conn:
            row = self._conn.execute("SELECT latest_version FROM playbooks WHERE playbook_id = ?", (playbook.playbook_id,)).fetchone()
            next_version = (row["latest_version"] + 1) if row else 1
            self._conn.execute(
                """INSERT INTO playbook_versions
                   (playbook_id, version, name, description, trigger_match, conditions, steps, source_yaml, author, change_note, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (playbook.playbook_id, next_version, playbook.name, playbook.description, playbook.trigger_match,
                 _conditions_to_json(playbook.conditions), _steps_to_json(playbook.steps), source_yaml, author, change_note, now),
            )
            if row is None:
                self._conn.execute(
                    "INSERT INTO playbooks (playbook_id, name, latest_version, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (playbook.playbook_id, playbook.name, next_version, playbook.status.value, now, now),
                )
                event_type = "created"
            else:
                self._conn.execute(
                    "UPDATE playbooks SET name = ?, latest_version = ?, updated_at = ? WHERE playbook_id = ?",
                    (playbook.name, next_version, now, playbook.playbook_id),
                )
                event_type = "updated"
            self._insert_audit(event_type, author, {"version": next_version, "change_note": change_note}, playbook_id=playbook.playbook_id)
        return self.get_playbook(playbook.playbook_id, version=next_version)

    def get_playbook(self, playbook_id: str, *, version: int | None = None) -> Playbook | None:
        if version is None:
            meta = self._conn.execute("SELECT latest_version, status FROM playbooks WHERE playbook_id = ?", (playbook_id,)).fetchone()
            if meta is None:
                return None
            version = meta["latest_version"]
            status = PlaybookStatus(meta["status"])
        else:
            meta = self._conn.execute("SELECT status FROM playbooks WHERE playbook_id = ?", (playbook_id,)).fetchone()
            if meta is None:
                return None
            status = PlaybookStatus(meta["status"])
        row = self._conn.execute(
            "SELECT * FROM playbook_versions WHERE playbook_id = ? AND version = ?", (playbook_id, version),
        ).fetchone()
        if row is None:
            return None
        return Playbook(
            playbook_id=playbook_id, name=row["name"], description=row["description"], trigger_match=row["trigger_match"],
            conditions=_conditions_from_json(row["conditions"]), steps=_steps_from_json(row["steps"]),
            version=row["version"], status=status,
        )

    def list_playbooks(self, *, status: PlaybookStatus | None = None) -> list[dict[str, Any]]:
        query = "SELECT playbook_id, name, latest_version, status, created_at, updated_at FROM playbooks"
        params: list[Any] = []
        if status is not None:
            query += " WHERE status = ?"
            params.append(status.value)
        query += " ORDER BY updated_at DESC"
        return [dict(r) for r in self._conn.execute(query, params).fetchall()]

    def list_playbook_versions(self, playbook_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT version, author, change_note, created_at FROM playbook_versions WHERE playbook_id = ? ORDER BY version DESC",
            (playbook_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def set_playbook_status(self, playbook_id: str, status: PlaybookStatus, *, actor: str) -> None:
        with self._conn:
            self._conn.execute("UPDATE playbooks SET status = ?, updated_at = ? WHERE playbook_id = ?", (status.value, _now(), playbook_id))
            self._insert_audit(status.value, actor, {}, playbook_id=playbook_id)

    def rollback_playbook(self, playbook_id: str, *, to_version: int, author: str) -> Playbook | None:
        old = self.get_playbook(playbook_id, version=to_version)
        if old is None:
            return None
        new = self.save_playbook(old, source_yaml=self._source_yaml_for(playbook_id, to_version), author=author, change_note=f"rollback to version {to_version}")
        with self._conn:
            self._insert_audit("rolled_back", author, {"to_version": to_version, "new_version": new.version}, playbook_id=playbook_id)
        return new

    def _source_yaml_for(self, playbook_id: str, version: int) -> str:
        row = self._conn.execute("SELECT source_yaml FROM playbook_versions WHERE playbook_id = ? AND version = ?", (playbook_id, version)).fetchone()
        return row["source_yaml"] if row else ""

    # -- runs ---------------------------------------------------------------

    def create_run(self, run: PlaybookRun) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT INTO playbook_runs (id, playbook_id, version, trigger_detection_id, simulate, status, started_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (run.id, run.playbook_id, run.version, run.trigger_detection_id, int(run.simulate), run.status.value, run.started_at, run.completed_at),
            )

    def update_run_status(self, run_id: str, status: RunStatus, *, completed_at: float | None = None) -> None:
        with self._conn:
            self._conn.execute("UPDATE playbook_runs SET status = ?, completed_at = ? WHERE id = ?", (status.value, completed_at, run_id))

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM playbook_runs WHERE id = ?", (run_id,)).fetchone()
        return dict(row) if row else None

    def list_runs(self, *, playbook_id: str | None = None, status: RunStatus | None = None, limit: int = 100) -> list[dict[str, Any]]:
        query = "SELECT * FROM playbook_runs"
        clauses, params = [], []
        if playbook_id is not None:
            clauses.append("playbook_id = ?")
            params.append(playbook_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY started_at DESC LIMIT ?"
        params.append(limit)
        return [dict(r) for r in self._conn.execute(query, params).fetchall()]

    # -- step executions ------------------------------------------------------

    def create_step_execution(self, step: StepExecution) -> None:
        with self._conn:
            self._conn.execute(
                """INSERT INTO step_executions
                   (id, run_id, step_index, step_id, action, params, requires_approval, simulate, status, result, error, approved_by, approved_at, executed_at, rolled_back_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (step.id, step.run_id, step.step_index, step.step_id, step.action.value, json.dumps(step.params),
                 int(step.requires_approval), int(step.simulate), step.status.value,
                 json.dumps(step.result) if step.result is not None else None, step.error,
                 step.approved_by, step.approved_at, step.executed_at, step.rolled_back_at),
            )

    def update_step_execution(self, step: StepExecution) -> None:
        with self._conn:
            self._conn.execute(
                """UPDATE step_executions SET status = ?, result = ?, error = ?, approved_by = ?, approved_at = ?, executed_at = ?, rolled_back_at = ?
                   WHERE id = ?""",
                (step.status.value, json.dumps(step.result) if step.result is not None else None, step.error,
                 step.approved_by, step.approved_at, step.executed_at, step.rolled_back_at, step.id),
            )

    def get_step_execution(self, step_execution_id: str) -> StepExecution | None:
        row = self._conn.execute("SELECT * FROM step_executions WHERE id = ?", (step_execution_id,)).fetchone()
        return _step_from_row(row) if row else None

    def list_step_executions(self, run_id: str) -> list[StepExecution]:
        rows = self._conn.execute("SELECT * FROM step_executions WHERE run_id = ? ORDER BY step_index", (run_id,)).fetchall()
        return [_step_from_row(r) for r in rows]

    # -- approvals -----------------------------------------------------------

    def create_approval_request(self, request: ApprovalRequest) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT INTO approval_requests (id, run_id, step_execution_id, status, requested_at, expires_at, decided_by, decided_at, reason, requested_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (request.id, request.run_id, request.step_execution_id, request.status.value, request.requested_at,
                 request.expires_at, request.decided_by, request.decided_at, request.reason, request.requested_by),
            )

    def update_approval_request(self, request: ApprovalRequest) -> None:
        with self._conn:
            self._conn.execute(
                "UPDATE approval_requests SET status = ?, decided_by = ?, decided_at = ?, reason = ? WHERE id = ?",
                (request.status.value, request.decided_by, request.decided_at, request.reason, request.id),
            )

    def get_approval_request(self, approval_id: str) -> ApprovalRequest | None:
        row = self._conn.execute("SELECT * FROM approval_requests WHERE id = ?", (approval_id,)).fetchone()
        return _approval_from_row(row) if row else None

    def get_approval_request_for_step(self, step_execution_id: str) -> ApprovalRequest | None:
        """A step only ever pauses (and gets an approval_requests row)
        once in this engine's design -- but be defensive and take the
        most recent if that ever changes, rather than an arbitrary row."""
        row = self._conn.execute(
            "SELECT * FROM approval_requests WHERE step_execution_id = ? ORDER BY requested_at DESC LIMIT 1", (step_execution_id,),
        ).fetchone()
        return _approval_from_row(row) if row else None

    def decide_pending_step(self, step_execution_id: str, *, approve: bool, decided_by: str, reason: str | None, now: float) -> bool:
        """Atomically transitions a step (and its approval request) out
        of AWAITING_APPROVAL/PENDING -- returns False, doing nothing, if
        the step was not in that state at the instant this ran. This is
        what makes two concurrent decisions on the same step race-safe:
        SQLite serializes writers to one at a time, and only the
        transaction whose `WHERE status = ?` actually matches performs
        the write; a loser's WHERE clause matches zero rows and its
        UPDATE is a no-op, not a second real transition. Replaces the
        previous read-in-Python-then-unconditionally-write pattern,
        which let both callers in a race each observe AWAITING_APPROVAL
        and each successfully overwrite it."""
        new_step_status = StepStatus.APPROVED if approve else StepStatus.REJECTED
        new_approval_status = ApprovalStatus.APPROVED if approve else ApprovalStatus.REJECTED
        with self._decision_lock, self._conn:
            cur = self._conn.execute(
                "UPDATE step_executions SET status = ?, approved_by = ?, approved_at = ? WHERE id = ? AND status = ?",
                (new_step_status.value, decided_by, now, step_execution_id, StepStatus.AWAITING_APPROVAL.value),
            )
            if cur.rowcount != 1:
                return False
            self._conn.execute(
                "UPDATE approval_requests SET status = ?, decided_by = ?, decided_at = ?, reason = ? WHERE step_execution_id = ? AND status = ?",
                (new_approval_status.value, decided_by, now, reason, step_execution_id, ApprovalStatus.PENDING.value),
            )
            return True

    def list_pending_approvals(self, *, limit: int = 100) -> list[ApprovalRequest]:
        rows = self._conn.execute(
            "SELECT * FROM approval_requests WHERE status = ? ORDER BY requested_at ASC LIMIT ?", (ApprovalStatus.PENDING.value, limit),
        ).fetchall()
        return [_approval_from_row(r) for r in rows]

    # -- audit ----------------------------------------------------------------

    def append_audit(self, entry: AuditEntry) -> None:
        with self._conn:
            self._insert_audit_row(entry)

    def _insert_audit(
        self, event_type: str, actor: str, detail: dict[str, Any], *,
        run_id: str | None = None, step_execution_id: str | None = None, playbook_id: str | None = None,
    ) -> None:
        """Internal helper for call sites (`save_playbook`, `set_playbook_
        status`, `rollback_playbook`) that don't already have a fully-formed
        `AuditEntry` -- builds one with fresh id/timestamp defaults. `append_
        audit` above is for callers (the engine) that already built their
        own entry and must not have its id/timestamp silently replaced."""
        self._insert_audit_row(AuditEntry(event_type=event_type, actor=actor, detail=detail, run_id=run_id, step_execution_id=step_execution_id, playbook_id=playbook_id))

    def _insert_audit_row(self, entry: AuditEntry) -> None:
        self._conn.execute(
            "INSERT INTO audit_log (id, event_type, actor, detail, run_id, step_execution_id, playbook_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (entry.id, entry.event_type, entry.actor, json.dumps(entry.detail), entry.run_id, entry.step_execution_id, entry.playbook_id, entry.created_at),
        )

    def list_audit(self, *, run_id: str | None = None, playbook_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        query = "SELECT * FROM audit_log"
        clauses, params = [], []
        if run_id is not None:
            clauses.append("run_id = ?")
            params.append(run_id)
        if playbook_id is not None:
            clauses.append("playbook_id = ?")
            params.append(playbook_id)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        rows = self._conn.execute(query, params).fetchall()
        return [{**dict(r), "detail": json.loads(r["detail"])} for r in rows]


def _now() -> float:
    import time
    return time.time()


def _step_from_row(row: sqlite3.Row) -> StepExecution:
    return StepExecution(
        id=row["id"], run_id=row["run_id"], step_index=row["step_index"], step_id=row["step_id"],
        action=ActionName(row["action"]), params=json.loads(row["params"]), requires_approval=bool(row["requires_approval"]),
        simulate=bool(row["simulate"]), status=StepStatus(row["status"]),
        result=json.loads(row["result"]) if row["result"] else None, error=row["error"],
        approved_by=row["approved_by"], approved_at=row["approved_at"], executed_at=row["executed_at"], rolled_back_at=row["rolled_back_at"],
    )


def _approval_from_row(row: sqlite3.Row) -> ApprovalRequest:
    return ApprovalRequest(
        id=row["id"], run_id=row["run_id"], step_execution_id=row["step_execution_id"], status=ApprovalStatus(row["status"]),
        requested_at=row["requested_at"], expires_at=row["expires_at"], decided_by=row["decided_by"], decided_at=row["decided_at"], reason=row["reason"],
        requested_by=row["requested_by"],
    )
