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
import logging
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
from .redaction import redact

logger = logging.getLogger("soar_engine.store")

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
        # raise "bad parameter or other API misuse" (or a misreported
        # DatabaseError/SystemError -- confirmed by File 13's own
        # concurrency test before this fix), independent of whatever the
        # SQL itself says. File 4 introduced this lock scoped to just
        # decide_pending_step's approve/reject race; File 13 extends it
        # to every write method below -- multiple concurrent ingestion
        # consumers (Kafka consumer-group replicas, or several threads
        # racing on the same detection) is now a real, expected access
        # pattern this store must survive, not a single narrow race.
        # RLock, not Lock: several write methods call each other while
        # already holding it (save_playbook() calls _insert_audit()
        # internally; rollback_playbook() calls save_playbook()) -- a
        # plain Lock would deadlock the same thread against itself.
        # Reentrant acquisition by the same thread is free; it still
        # fully serializes different threads exactly as a plain Lock
        # would. Read-only methods are deliberately NOT wrapped -- WAL
        # mode already allows concurrent readers safely; the fragility
        # this lock guards against is specific to concurrent writers'
        # transaction bookkeeping.
        self._decision_lock = threading.RLock()
        with self._conn:
            self._conn.executescript(_SCHEMA)
            self._migrate()
            self._migrate_redact_legacy_rollback_credentials()
            self._migrate_add_run_dedup_index()

    # Action name -> (credential keys to strip from a stored
    # rollback_token, the config_ref marker to leave in their place).
    # Phase 3 File 8: open_jira_ticket.py/generate_servicenow_incident.py
    # used to persist real Jira/ServiceNow credentials in this column
    # (see those modules' own docstrings for the fix); this is the data-
    # level half of that fix, for rows created before it existed.
    _LEGACY_ACTION_CREDENTIAL_MIGRATION: dict[str, dict[str, Any]] = {
        "open_jira_ticket": {"strip": ("email", "api_token"), "config_ref": "jira:default"},
        "generate_servicenow_incident": {"strip": ("username", "password"), "config_ref": "servicenow:default"},
    }

    def _migrate_redact_legacy_rollback_credentials(self) -> None:
        """Idempotent, same PRAGMA-style-migration convention as
        _migrate() above, but at the data level rather than the schema
        level: strips real credentials that used to be stored in
        step_executions.result.rollback_token for exactly these two
        action types, replacing them with the same config_ref
        marker the fixed action code now writes for new rows.

        Safe to do -- unlike stripping data blindly -- because
        open_jira_ticket.rollback()/generate_servicenow_incident.
        rollback() no longer read any credential field from the stored
        token at all (they re-fetch live config instead, see those
        modules); this migration cannot break rollback for any row, old
        or new. No-ops on rows already migrated (or that never held
        these keys), so it costs nothing on every startup after the
        first. Never touches any other action type, any other table, or
        deletes a row."""
        action_names = tuple(self._LEGACY_ACTION_CREDENTIAL_MIGRATION.keys())
        placeholders = ",".join("?" for _ in action_names)
        rows = self._conn.execute(
            f"SELECT id, action, result FROM step_executions WHERE action IN ({placeholders}) AND result IS NOT NULL",
            action_names,
        ).fetchall()
        migrated = 0
        for row in rows:
            try:
                result = json.loads(row["result"])
            except (json.JSONDecodeError, TypeError):
                continue
            token = result.get("rollback_token")
            if not isinstance(token, dict):
                continue
            spec = self._LEGACY_ACTION_CREDENTIAL_MIGRATION[row["action"]]
            if not any(key in token for key in spec["strip"]):
                continue  # already migrated, or this row's action never got that far
            for key in spec["strip"]:
                token.pop(key, None)
            token.setdefault("config_ref", spec["config_ref"])
            result["rollback_token"] = token
            self._conn.execute("UPDATE step_executions SET result = ? WHERE id = ?", (json.dumps(result), row["id"]))
            migrated += 1
        if migrated:
            logger.info("redacted legacy Jira/ServiceNow credentials from %d historical step_executions row(s)", migrated)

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

    def _migrate_add_run_dedup_index(self) -> None:
        """File 13: makes a duplicate (playbook_id, trigger_detection_id)
        run impossible at the database engine level -- the atomic
        backstop `create_run()` relies on (catching the resulting
        `sqlite3.IntegrityError` rather than a separate check-then-insert,
        which can't be made race-free across threads/processes on its
        own). NULL `trigger_detection_id` values (HTTP-triggered manual
        runs have no originating detection) are excluded by the WHERE
        clause -- SQL uniqueness never treats two NULLs as a collision
        anyway, but being explicit here keeps the intent obvious.

        Guarded rather than placed directly in `_SCHEMA`: `CREATE UNIQUE
        INDEX` fails outright if any duplicate pair already exists in the
        table, and this project's convention (see
        _migrate_redact_legacy_rollback_credentials) is to never let a
        migration crash store startup or destroy existing run history
        just to force a new constraint. In practice no such duplicates
        can exist yet -- until this file, nothing ever redelivered a
        detection to `create_run()`, so every existing row is already
        unique -- but this stays defensive rather than assuming that
        forever. If it ever does find duplicates, new detections are
        still deduplicated at the application layer, just without this
        database-level backstop until the pre-existing rows are resolved
        manually."""
        duplicates = self._conn.execute(
            "SELECT playbook_id, trigger_detection_id, COUNT(*) c FROM playbook_runs "
            "WHERE trigger_detection_id IS NOT NULL GROUP BY playbook_id, trigger_detection_id HAVING c > 1"
        ).fetchall()
        if duplicates:
            logger.warning(
                "skipping run-dedup unique index: %d existing (playbook_id, trigger_detection_id) pair(s) already "
                "have more than one run -- resolve manually to enable the database-level dedup backstop",
                len(duplicates),
            )
            return
        with self._conn:
            self._conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_runs_dedup ON playbook_runs (playbook_id, trigger_detection_id) "
                "WHERE trigger_detection_id IS NOT NULL"
            )

    def close(self) -> None:
        self._conn.close()

    # -- playbooks + versioning -------------------------------------------

    def save_playbook(self, playbook: Playbook, *, source_yaml: str, author: str, change_note: str) -> Playbook:
        """Inserts a new immutable version and advances `playbooks.
        latest_version` -- never an in-place update to an existing
        version row."""
        now = _now()
        with self._decision_lock, self._conn:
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
        # File 17: demonstrated unsafe -- a dedicated mixed-workload
        # concurrency test (tests/test_store_concurrency.py) reproduced
        # real sqlite3.InterfaceError ("bad parameter or other API
        # misuse") and false-negative None returns here in 47/50 runs,
        # exactly the same shared-Connection hazard already fixed for
        # get_run/get_run_by_trigger_detection (File 13) and
        # list_step_executions (File 16). This method also performs two
        # sequential SELECTs whose second query depends on the first
        # (the version resolved from the `playbooks` row), so the whole
        # body -- not just one statement -- is the critical section: a
        # write racing in between the two queries could otherwise hand
        # back a version that no longer matches what `playbooks` now
        # reports as latest.
        with self._decision_lock:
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
        # File 17: demonstrated unsafe -- a dedicated high-intensity
        # stress script (6 concurrent readers racing 6 writer threads'
        # save_playbook()/set_playbook_status() calls) reproduced
        # sqlite3.InterfaceError on 100% of 120 isolated attempts before
        # this lock was added. Exercised by GET /playbooks while other
        # requests edit/enable/disable playbooks concurrently. Same
        # hazard class as get_playbook above.
        query = "SELECT playbook_id, name, latest_version, status, created_at, updated_at FROM playbooks"
        params: list[Any] = []
        if status is not None:
            query += " WHERE status = ?"
            params.append(status.value)
        query += " ORDER BY updated_at DESC"
        with self._decision_lock:
            return [dict(r) for r in self._conn.execute(query, params).fetchall()]

    def list_playbook_versions(self, playbook_id: str) -> list[dict[str, Any]]:
        # File 17: demonstrated unsafe -- a dedicated high-intensity
        # stress script reproduced sqlite3.InterfaceError and
        # scrambled-row IndexErrors on 100% of 100 isolated attempts
        # racing save_playbook()'s locked writes. Same hazard class as
        # get_playbook above.
        with self._decision_lock:
            rows = self._conn.execute(
                "SELECT version, author, change_note, created_at FROM playbook_versions WHERE playbook_id = ? ORDER BY version DESC",
                (playbook_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def set_playbook_status(self, playbook_id: str, status: PlaybookStatus, *, actor: str) -> None:
        with self._decision_lock, self._conn:
            self._conn.execute("UPDATE playbooks SET status = ?, updated_at = ? WHERE playbook_id = ?", (status.value, _now(), playbook_id))
            self._insert_audit(status.value, actor, {}, playbook_id=playbook_id)

    def rollback_playbook(self, playbook_id: str, *, to_version: int, author: str) -> Playbook | None:
        old = self.get_playbook(playbook_id, version=to_version)
        if old is None:
            return None
        new = self.save_playbook(old, source_yaml=self._source_yaml_for(playbook_id, to_version), author=author, change_note=f"rollback to version {to_version}")
        with self._decision_lock, self._conn:
            self._insert_audit("rolled_back", author, {"to_version": to_version, "new_version": new.version}, playbook_id=playbook_id)
        return new

    def _source_yaml_for(self, playbook_id: str, version: int) -> str:
        # File 17: demonstrated unsafe (rarer than most, but reproduced
        # a real sqlite3.InterfaceError under stress) -- called from
        # rollback_playbook() before that method's own lock, racing
        # save_playbook()'s locked writes. Same hazard class as
        # get_playbook above.
        with self._decision_lock:
            row = self._conn.execute("SELECT source_yaml FROM playbook_versions WHERE playbook_id = ? AND version = ?", (playbook_id, version)).fetchone()
            return row["source_yaml"] if row else ""

    # -- runs ---------------------------------------------------------------

    def create_run(self, run: PlaybookRun) -> bool:
        """Returns True if the run was actually created, False if this
        was a duplicate (playbook_id, trigger_detection_id) pair already
        processed -- File 13: a Kafka redelivery (or a concurrent
        double-dispatch of the same detection) must produce at most one
        run per matching playbook, not a second one. Caught via
        idx_runs_dedup's unique-index violation (see
        _migrate_add_run_dedup_index) rather than a separate check-then-
        insert: that index enforcement is atomic at the SQLite engine
        level regardless of how many threads or processes race to insert
        the same pair, which an application-level "does it exist yet"
        query followed by an insert cannot guarantee on its own.

        The lock additionally serializes Python-level access to this
        connection's transaction state for concurrent callers -- the
        same "bad parameter or other API misuse" concern
        decide_pending_step's own lock already documents, now relevant
        here too since duplicate-run rejection is a genuine concurrency
        path for the first time."""
        with self._decision_lock:
            try:
                with self._conn:
                    self._conn.execute(
                        "INSERT INTO playbook_runs (id, playbook_id, version, trigger_detection_id, simulate, status, started_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (run.id, run.playbook_id, run.version, run.trigger_detection_id, int(run.simulate), run.status.value, run.started_at, run.completed_at),
                    )
                return True
            except sqlite3.IntegrityError:
                return False

    def update_run_status(self, run_id: str, status: RunStatus, *, completed_at: float | None = None) -> None:
        with self._decision_lock, self._conn:
            self._conn.execute("UPDATE playbook_runs SET status = ?, completed_at = ? WHERE id = ?", (status.value, completed_at, run_id))

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        # File 13: lock-protected, unlike most other plain reads in this
        # file -- this one is now genuinely exercised concurrently (the
        # duplicate-detection path in engine.py's start_run() calls this
        # right after a losing create_run(), potentially from several
        # threads/consumers at once, immediately after ANOTHER thread's
        # locked write). File 13's own concurrency test caught real
        # "no such run" false negatives here without the lock: Python's
        # sqlite3 binding's thread-safety guarantee under
        # check_same_thread=False does not extend to a read racing an
        # unrelated thread's write on the same Connection object, even
        # though the SQL itself would be perfectly correct in isolation.
        with self._decision_lock:
            row = self._conn.execute("SELECT * FROM playbook_runs WHERE id = ?", (run_id,)).fetchone()
            return dict(row) if row else None

    def get_run_by_trigger_detection(self, playbook_id: str, trigger_detection_id: str) -> dict[str, Any] | None:
        """The duplicate-lookup counterpart to create_run()'s dedup
        rejection -- File 13: when create_run() reports False (a
        duplicate), the caller needs the ALREADY-existing run for this
        exact (playbook_id, trigger_detection_id) pair, e.g. to return it
        or reference it in an audit event. Lock-protected for the same
        reason get_run() above is."""
        with self._decision_lock:
            row = self._conn.execute(
                "SELECT * FROM playbook_runs WHERE playbook_id = ? AND trigger_detection_id = ?",
                (playbook_id, trigger_detection_id),
            ).fetchone()
            return dict(row) if row else None

    def list_runs(self, *, playbook_id: str | None = None, status: RunStatus | None = None, limit: int = 100) -> list[dict[str, Any]]:
        # File 17: demonstrated unsafe -- a dedicated high-intensity
        # stress script (6 concurrent readers, no backoff, racing 6
        # writer threads' create_run()/update_run_status() calls)
        # reproduced sqlite3.InterfaceError on 100% of 120 isolated
        # attempts before this lock was added. This is GET /runs' own
        # read path (API polling while TriggerWorker writes concurrently
        # -- the exact topology File 16's report flagged as the highest-
        # priority remaining risk). Same hazard class as get_run above.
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
        with self._decision_lock:
            return [dict(r) for r in self._conn.execute(query, params).fetchall()]

    # -- step executions ------------------------------------------------------

    def create_step_execution(self, step: StepExecution) -> None:
        with self._decision_lock, self._conn:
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
        with self._decision_lock, self._conn:
            self._conn.execute(
                """UPDATE step_executions SET status = ?, result = ?, error = ?, approved_by = ?, approved_at = ?, executed_at = ?, rolled_back_at = ?
                   WHERE id = ?""",
                (step.status.value, json.dumps(step.result) if step.result is not None else None, step.error,
                 step.approved_by, step.approved_at, step.executed_at, step.rolled_back_at, step.id),
            )

    def get_step_execution(self, step_execution_id: str) -> StepExecution | None:
        # File 17: demonstrated unsafe -- a dedicated high-intensity
        # stress script (6 concurrent readers racing 8 writer threads'
        # update_step_execution() calls) reproduced sqlite3.
        # InterfaceError plus scrambled-row ValueErrors ("None is not a
        # valid ActionName/StepStatus") on 100% of 120 isolated attempts
        # before this lock was added. Exercised by approve_step/
        # reject_step and expire_stale_approvals while execution is
        # concurrently modifying the same step. Same hazard class as
        # get_run/list_step_executions above.
        with self._decision_lock:
            row = self._conn.execute("SELECT * FROM step_executions WHERE id = ?", (step_execution_id,)).fetchone()
            return _step_from_row(row) if row else None

    def list_step_executions(self, run_id: str) -> list[StepExecution]:
        # File 16: same hazard as get_run/get_run_by_trigger_detection
        # above (File 13) -- this is called from advance_run()'s main
        # loop, i.e. read-racing other threads' locked create_run()/
        # create_step_execution() writes on the same shared connection
        # was previously possible here. Confirmed via a dedicated
        # instrumented reproduction: the owning thread's own advance_run()
        # occasionally raised "no such run" moments after its own
        # create_run() had genuinely committed, because this unlocked
        # read interleaved with another thread's in-flight locked write
        # on the same sqlite3.Connection object and corrupted that
        # thread's view of connection state -- not a dedup/index bug (the
        # database invariant of at most one run per (playbook_id,
        # trigger_detection_id) held in every reproduction).
        with self._decision_lock:
            rows = self._conn.execute("SELECT * FROM step_executions WHERE run_id = ? ORDER BY step_index", (run_id,)).fetchall()
            return [_step_from_row(r) for r in rows]

    # -- approvals -----------------------------------------------------------

    def create_approval_request(self, request: ApprovalRequest) -> None:
        with self._decision_lock, self._conn:
            self._conn.execute(
                "INSERT INTO approval_requests (id, run_id, step_execution_id, status, requested_at, expires_at, decided_by, decided_at, reason, requested_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (request.id, request.run_id, request.step_execution_id, request.status.value, request.requested_at,
                 request.expires_at, request.decided_by, request.decided_at, request.reason, request.requested_by),
            )

    def update_approval_request(self, request: ApprovalRequest) -> None:
        with self._decision_lock, self._conn:
            self._conn.execute(
                "UPDATE approval_requests SET status = ?, decided_by = ?, decided_at = ?, reason = ? WHERE id = ?",
                (request.status.value, request.decided_by, request.decided_at, request.reason, request.id),
            )

    def get_approval_request(self, approval_id: str) -> ApprovalRequest | None:
        # File 18: has zero call sites anywhere in this codebase today
        # (confirmed by File 17's audit), but the locking invariant
        # deliberately does not exempt a method merely for currently
        # having no callers -- an unlocked accessor left "safe by dead
        # code" becomes a silent landmine the moment something starts
        # calling it. Locked now so it can never become reachable in an
        # unsafe state.
        with self._decision_lock:
            row = self._conn.execute("SELECT * FROM approval_requests WHERE id = ?", (approval_id,)).fetchone()
            return _approval_from_row(row) if row else None

    def get_approval_request_for_step(self, step_execution_id: str) -> ApprovalRequest | None:
        """A step only ever pauses (and gets an approval_requests row)
        once in this engine's design -- but be defensive and take the
        most recent if that ever changes, rather than an arbitrary row.

        File 17: demonstrated unsafe -- see list_pending_approvals below
        for the shared stress evidence (both were exercised together
        against decide_pending_step()/update_approval_request()'s locked
        writes; both showed sqlite3.InterfaceError and scrambled-row
        ValueErrors at a 100% failure rate before this lock). This is
        the self-approval-denial check's own read (service.py's
        _deny_if_self_approval), on the hot POST /steps/{id}/approve
        path."""
        with self._decision_lock:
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
        # File 17: demonstrated unsafe -- a dedicated high-intensity
        # stress script (6 concurrent readers, alongside
        # get_approval_request_for_step above, racing decide_pending_
        # step()/update_approval_request() writes) reproduced sqlite3.
        # InterfaceError and scrambled-row ValueErrors ("None"/"''" is
        # not a valid ApprovalStatus -- a value read out of the wrong
        # column) on 100% of 120 isolated attempts before this lock was
        # added. Exercised by both GET /approvals/pending and
        # expire_stale_approvals() (the background expiry thread) racing
        # HTTP-triggered approval decisions on the same connection.
        with self._decision_lock:
            rows = self._conn.execute(
                "SELECT * FROM approval_requests WHERE status = ? ORDER BY requested_at ASC LIMIT ?", (ApprovalStatus.PENDING.value, limit),
            ).fetchall()
            return [_approval_from_row(r) for r in rows]

    # -- audit ----------------------------------------------------------------

    def append_audit(self, entry: AuditEntry) -> None:
        with self._decision_lock, self._conn:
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
        # File 9 (Phase 3): redact() here, at the *write* boundary, not
        # only at GET /audit's response boundary (File 8) -- unlike
        # step_executions.result, an audit record has no legitimate
        # internal reason to ever hold a raw secret (nothing reads it
        # back for rollback or any functional purpose, only for
        # forensic review), so there's no reason to let one reach the
        # database at all. Every call site, present and future, gets
        # this for free without having to remember to redact its own
        # `detail` -- one centralized sanitizer, not one per caller.
        self._conn.execute(
            "INSERT INTO audit_log (id, event_type, actor, detail, run_id, step_execution_id, playbook_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (entry.id, entry.event_type, entry.actor, json.dumps(redact(entry.detail)), entry.run_id, entry.step_execution_id, entry.playbook_id, entry.created_at),
        )

    def list_audit(self, *, run_id: str | None = None, playbook_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        # File 17: demonstrated unsafe -- a dedicated concurrency test
        # (tests/test_store_concurrency.py) reproduced real
        # sqlite3.InterfaceError, IndexError, and a scrambled-row
        # OperationalError ("Could not decode to UTF-8 column 'detail'
        # with text 'step_started'" -- an event_type value read back out
        # of the detail column) when this read raced append_audit()'s
        # locked writes on the same shared connection. Same hazard class
        # as get_run/list_step_executions/get_playbook above.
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
        with self._decision_lock:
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
