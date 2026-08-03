"""SQLite-backed rule store: versioning, enable/disable, and an audit
trail — the "Rule versioning" and "Rule enable/disable" capabilities.

Design decision — every edit creates a new immutable `rule_versions` row,
never an in-place update: `rules.latest_version` just points at the
newest one. A rollback is implemented the same way (a new version whose
`source_yaml` matches an old one) rather than deleting anything, so
`list_versions()` always shows the true, complete history of what a rule
looked like at every point — the same "append-only log, not
mutate-in-place" posture every audit-relevant store in this project uses.

Design decision — enable/disable is a status flip recorded in the audit
log, not a new content version: nothing about *what the rule matches*
changed, only whether it's live, so bumping `rule_versions` for it would
clutter a rule's real change history with no corresponding diff. The
live status lives on `rules.status`; `rule_versions.status` instead
records what the status was *at the time that version was authored* --
two different questions, two different columns.
"""

from __future__ import annotations

import difflib
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from .models import Rule, RuleStatus, RuleType, RuleVersion
from .validator import ValidationResult, validate_rule_source

_SCHEMA = """
CREATE TABLE IF NOT EXISTS rules (
    rule_id TEXT PRIMARY KEY,
    latest_version INTEGER NOT NULL,
    status TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    title TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rule_versions (
    rule_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    source_yaml TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at REAL NOT NULL,
    author TEXT NOT NULL DEFAULT '',
    change_note TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (rule_id, version)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    action TEXT NOT NULL,
    version INTEGER,
    author TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
"""


class RuleStoreError(Exception):
    pass


class DuplicateRuleError(RuleStoreError):
    pass


class RuleNotFoundError(RuleStoreError):
    pass


class RuleValidationError(RuleStoreError):
    def __init__(self, issues: tuple) -> None:
        self.issues = issues
        super().__init__("; ".join(f"[{i.severity}] {i.message}" for i in issues))


@dataclass(frozen=True)
class AuditEntry:
    rule_id: str
    action: str
    version: int | None
    author: str
    detail: str
    created_at: float


class RuleStore:
    def __init__(self, sqlite_path: str | Path) -> None:
        self._path = Path(sqlite_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # -- create / update -----------------------------------------------

    def create_rule(self, source_yaml: str, *, author: str = "", change_note: str = "") -> Rule:
        result = validate_rule_source(source_yaml, version=1)
        if not result.is_valid or result.rule is None:
            raise RuleValidationError(result.issues)
        rule = result.rule

        existing = self._conn.execute("SELECT 1 FROM rules WHERE rule_id = ?", (rule.rule_id,)).fetchone()
        if existing is not None:
            raise DuplicateRuleError(f"rule {rule.rule_id!r} already exists -- use update_rule() instead")

        now = time.time()
        self._conn.execute(
            "INSERT INTO rules (rule_id, latest_version, status, rule_type, title) VALUES (?, ?, ?, ?, ?)",
            (rule.rule_id, 1, rule.status.value, rule.rule_type.value, rule.title),
        )
        self._insert_version(rule, source_yaml, author=author, change_note=change_note, created_at=now)
        self._audit(rule.rule_id, "created", version=1, author=author, detail=change_note)
        self._conn.commit()
        return rule

    def update_rule(self, rule_id: str, source_yaml: str, *, author: str = "", change_note: str = "") -> Rule:
        row = self._conn.execute("SELECT latest_version, status FROM rules WHERE rule_id = ?", (rule_id,)).fetchone()
        if row is None:
            raise RuleNotFoundError(f"no such rule: {rule_id!r}")
        next_version = row["latest_version"] + 1

        result = validate_rule_source(source_yaml, version=next_version)
        if not result.is_valid or result.rule is None:
            raise RuleValidationError(result.issues)
        rule = result.rule
        if rule.rule_id != rule_id:
            raise RuleStoreError(f"source YAML's id {rule.rule_id!r} doesn't match the rule being updated {rule_id!r}")

        # A content update preserves the rule's current live enabled/
        # disabled state -- editing detection logic isn't itself a
        # decision to (re)enable or disable it.
        rule.status = RuleStatus(row["status"])

        now = time.time()
        self._conn.execute(
            "UPDATE rules SET latest_version = ?, rule_type = ?, title = ? WHERE rule_id = ?",
            (next_version, rule.rule_type.value, rule.title, rule_id),
        )
        self._insert_version(rule, source_yaml, author=author, change_note=change_note, created_at=now)
        self._audit(rule_id, "updated", version=next_version, author=author, detail=change_note)
        self._conn.commit()
        return rule

    def rollback(self, rule_id: str, to_version: int, *, author: str = "", change_note: str = "") -> Rule:
        old = self.get_version(rule_id, to_version)
        if old is None:
            raise RuleNotFoundError(f"rule {rule_id!r} has no version {to_version}")
        note = change_note or f"rollback to v{to_version}"
        rule = self.update_rule(rule_id, old.source_yaml, author=author, change_note=note)
        self._audit(rule_id, "rolled_back", version=rule.version, author=author, detail=f"rolled back to v{to_version}")
        self._conn.commit()
        return rule

    # -- enable / disable -------------------------------------------------

    def enable(self, rule_id: str, *, author: str = "") -> Rule:
        return self._set_status(rule_id, RuleStatus.ENABLED, author=author)

    def disable(self, rule_id: str, *, author: str = "") -> Rule:
        return self._set_status(rule_id, RuleStatus.DISABLED, author=author)

    def _set_status(self, rule_id: str, status: RuleStatus, *, author: str) -> Rule:
        row = self._conn.execute("SELECT 1 FROM rules WHERE rule_id = ?", (rule_id,)).fetchone()
        if row is None:
            raise RuleNotFoundError(f"no such rule: {rule_id!r}")
        self._conn.execute("UPDATE rules SET status = ? WHERE rule_id = ?", (status.value, rule_id))
        self._audit(rule_id, status.value, version=None, author=author, detail="")
        self._conn.commit()
        rule = self.get_rule(rule_id)
        assert rule is not None
        return rule

    # -- reads ------------------------------------------------------------

    def get_rule(self, rule_id: str) -> Rule | None:
        row = self._conn.execute("SELECT latest_version, status FROM rules WHERE rule_id = ?", (rule_id,)).fetchone()
        if row is None:
            return None
        rule = self.get_version(rule_id, row["latest_version"])
        if rule is not None:
            rule.status = RuleStatus(row["status"])
        return rule

    def get_version(self, rule_id: str, version: int) -> Rule | None:
        row = self._conn.execute(
            "SELECT source_yaml FROM rule_versions WHERE rule_id = ? AND version = ?", (rule_id, version)
        ).fetchone()
        if row is None:
            return None
        result = validate_rule_source(row["source_yaml"], version=version)
        return result.rule

    def list_versions(self, rule_id: str) -> list[RuleVersion]:
        rows = self._conn.execute(
            "SELECT * FROM rule_versions WHERE rule_id = ? ORDER BY version", (rule_id,)
        ).fetchall()
        return [
            RuleVersion(
                rule_id=r["rule_id"], version=r["version"], source_yaml=r["source_yaml"],
                rule_type=RuleType(r["rule_type"]), status=RuleStatus(r["status"]),
                created_at=r["created_at"], author=r["author"], change_note=r["change_note"],
            )
            for r in rows
        ]

    def list_rules(self, *, status: RuleStatus | None = None, rule_type: RuleType | None = None) -> list[Rule]:
        query = "SELECT rule_id FROM rules WHERE 1=1"
        params: list[str] = []
        if status is not None:
            query += " AND status = ?"
            params.append(status.value)
        if rule_type is not None:
            query += " AND rule_type = ?"
            params.append(rule_type.value)
        query += " ORDER BY rule_id"
        rows = self._conn.execute(query, params).fetchall()
        rules = [self.get_rule(r["rule_id"]) for r in rows]
        return [r for r in rules if r is not None]

    def diff(self, rule_id: str, version_a: int, version_b: int) -> str:
        a = self.get_version(rule_id, version_a)
        b = self.get_version(rule_id, version_b)
        if a is None or b is None:
            raise RuleNotFoundError(f"rule {rule_id!r}: version {version_a} or {version_b} not found")
        return "\n".join(
            difflib.unified_diff(
                a.source_yaml.splitlines(), b.source_yaml.splitlines(),
                fromfile=f"{rule_id}@v{version_a}", tofile=f"{rule_id}@v{version_b}", lineterm="",
            )
        )

    def audit_log(self, rule_id: str | None = None, limit: int = 100) -> list[AuditEntry]:
        if rule_id is not None:
            rows = self._conn.execute(
                "SELECT * FROM audit_log WHERE rule_id = ? ORDER BY id DESC LIMIT ?", (rule_id, limit)
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [
            AuditEntry(
                rule_id=r["rule_id"], action=r["action"], version=r["version"],
                author=r["author"], detail=r["detail"], created_at=r["created_at"],
            )
            for r in rows
        ]

    # -- internals ----------------------------------------------------------

    def _insert_version(self, rule: Rule, source_yaml: str, *, author: str, change_note: str, created_at: float) -> None:
        self._conn.execute(
            "INSERT INTO rule_versions (rule_id, version, source_yaml, rule_type, status, created_at, author, change_note) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (rule.rule_id, rule.version, source_yaml, rule.rule_type.value, rule.status.value, created_at, author, change_note),
        )

    def _audit(self, rule_id: str, action: str, *, version: int | None, author: str, detail: str) -> None:
        self._conn.execute(
            "INSERT INTO audit_log (rule_id, action, version, author, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (rule_id, action, version, author, detail, time.time()),
        )
