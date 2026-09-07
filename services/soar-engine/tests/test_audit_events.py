"""Audit-event completeness (Phase 3 File 9): closes the remaining Phase 0
audit gaps -- authentication attempts, authorization denials, and
security-relevant rate-limit events were not consistently audited, and
authentication/authorization outcomes weren't distinguishable from
ordinary SOAR execution events.

All existing event_type strings (run_started, step_failed,
authorization_denied, approval_denied, enabled/disabled/created/updated/
rolled_back, ...) are kept exactly as they already were -- this file
only adds new event types (authentication_success/failure/rate_limited,
authorization_rate_limited, step_started, step_rollback_started) and
strengthens two existing ones (authorization_denied gets run/step/
playbook IDs + an explicit reason; approval_denied gets the requester's
own principal, not just the attempted approver's).
"""

from __future__ import annotations

import importlib

import pytest

_ROLE_TOKENS = {
    "admin": ("AISOC_SOAR_ENGINE_TOKEN", "audit-test-admin-token"),
    "read_only": ("AISOC_SOAR_ENGINE_TOKEN_READONLY", "audit-test-readonly-token"),
    "operator": ("AISOC_SOAR_ENGINE_TOKEN_OPERATOR", "audit-test-operator-token"),
    "approver": ("AISOC_SOAR_ENGINE_TOKEN_APPROVER", "audit-test-approver-token"),
}

VALID_YAML = """
playbook_id: audit-test-pb
name: Audit event test playbook
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: reverse_shell
steps:
  - step_id: notify
    action: notify_slack
    params:
      message: "test"
    requires_approval: false
"""

APPROVAL_YAML = """
playbook_id: audit-approval-test-pb
name: Audit approval test playbook
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: reverse_shell
steps:
  - step_id: block
    action: block_ip
    params:
      ip: "1.2.3.4"
    requires_approval: true
"""


@pytest.fixture
def audit_client(isolated_env, monkeypatch):
    """Same module-reload pattern test_cors.py/test_rate_limit.py already
    established -- RateLimiter is constructed once in lifespan, so env
    vars set after import need a fresh import to take effect. All four
    role tokens configured (RBAC actively enforced) with tight-but-not-
    trivial rate limits so a small, deterministic number of requests
    can reliably cross a threshold within a test."""

    def _make(*, auth_limit="3/60", read_limit="50/60", write_limit="50/60", approve_limit="50/60"):
        for env_var, value in _ROLE_TOKENS.values():
            monkeypatch.setenv(env_var, value)
        monkeypatch.setenv("AISOC_SOAR_AUTH_RATE_LIMIT", auth_limit)
        monkeypatch.setenv("AISOC_SOAR_READ_RATE_LIMIT", read_limit)
        monkeypatch.setenv("AISOC_SOAR_WRITE_RATE_LIMIT", write_limit)
        monkeypatch.setenv("AISOC_SOAR_APPROVAL_RATE_LIMIT", approve_limit)

        import soar_engine.service as service_module

        importlib.reload(service_module)
        from fastapi.testclient import TestClient

        client = TestClient(service_module.app)
        client.__enter__()

        def _as(role: str | None):
            if role is None:
                client.headers.pop("Authorization", None)
            else:
                _, token = _ROLE_TOKENS[role]
                client.headers["Authorization"] = f"Bearer {token}"
            return client

        return _as, client

    created = []

    def _factory(**kwargs):
        client_as, raw_client = _make(**kwargs)
        created.append(raw_client)
        return client_as

    yield _factory
    for c in created:
        c.__exit__(None, None, None)


def _audit(client, **params) -> list[dict]:
    return client.get("/audit", params=params).json()


class TestAuthenticationAuditing:
    def test_successful_authentication_is_audited(self, audit_client):
        client = audit_client()
        client("admin").get("/playbooks")

        events = _audit(client("admin"))
        success = [e for e in events if e["event_type"] == "authentication_success"]
        assert len(success) >= 1
        assert success[-1]["actor"] == "role:ADMIN"

    def test_failed_authentication_is_audited_with_anonymous_actor(self, audit_client):
        client = audit_client()
        c = client("admin")
        c.headers["Authorization"] = "Bearer totally-wrong-token"
        c.get("/playbooks")

        events = _audit(client("admin"))
        failures = [e for e in events if e["event_type"] == "authentication_failure"]
        assert len(failures) == 1
        assert failures[0]["actor"] == "anonymous"

    def test_failed_authentication_audit_never_contains_the_presented_token(self, audit_client):
        client = audit_client()
        c = client("admin")
        c.headers["Authorization"] = "Bearer JIRA_TEST_SECRET_should_never_appear"
        c.get("/playbooks")

        response = client("admin").get("/audit")
        assert "JIRA_TEST_SECRET_should_never_appear" not in response.text

    def test_authentication_rate_limited_is_audited_exactly_once_per_crossing(self, audit_client):
        client = audit_client(auth_limit="2/60")
        c = client("admin")
        c.headers["Authorization"] = "Bearer wrong-token"
        for _ in range(5):  # well past the limit of 2
            c.get("/playbooks")

        # Once this peer's AUTH budget is exhausted, peek_auth_blocked()
        # correctly blocks it for ANY subsequent request -- including
        # one presenting a valid token afterward, since the peer-level
        # block runs before the token is even compared (that's the
        # brute-force guard working as designed). So checking the audit
        # log through the now-also-blocked HTTP /audit route would
        # itself 429; read the store directly instead.
        events = c.app.state.store.list_audit()
        rate_limited = [e for e in events if e["event_type"] == "authentication_rate_limited"]
        # Exactly one -- not one per rejected request. This is the
        # audit-amplification guard: an attacker who never even needs a
        # valid credential must not be able to flood the audit log for free.
        assert len(rate_limited) == 1
        assert rate_limited[0]["actor"] == "anonymous"

    def test_valid_authentication_never_touches_the_auth_rate_limit_budget(self, audit_client):
        # A legitimate caller authenticating repeatedly and correctly
        # must never itself generate authentication_rate_limited events
        # -- that budget is a brute-force guard on FAILURES only.
        client = audit_client(auth_limit="2/60")
        for _ in range(10):
            client("admin").get("/playbooks")

        events = _audit(client("admin"))
        assert not [e for e in events if e["event_type"] == "authentication_rate_limited"]


class TestAuthorizationDenialAuditing:
    def test_denial_includes_run_id_from_the_route_path(self, audit_client):
        client = audit_client()
        client("admin").post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
        run = client("admin").post("/runs", json={"playbook_id": "audit-test-pb", "detection": {}, "simulate": True}).json()

        # read_only lacks SOAR_EXECUTE -- denied on a route that names a run_id.
        response = client("read_only").post(f"/runs/{run['id']}/rollback", json={"actor": "x"})
        assert response.status_code == 403

        events = _audit(client("admin"))
        denial = next(e for e in events if e["event_type"] == "authorization_denied" and e["run_id"] == run["id"])
        assert denial["actor"] == "role:READ_ONLY"
        assert denial["detail"]["required_permission"] == "SOAR_EXECUTE"
        assert "reason" in denial["detail"]

    def test_denial_includes_playbook_id_from_the_route_path(self, audit_client):
        client = audit_client()
        client("admin").post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})

        response = client("read_only").post("/playbooks/audit-test-pb/enable", json={"actor": "x"})
        assert response.status_code == 403

        events = _audit(client("admin"))
        denial = next(e for e in events if e["event_type"] == "authorization_denied" and e["playbook_id"] == "audit-test-pb")
        assert denial["actor"] == "role:READ_ONLY"

    def test_denial_on_a_route_with_no_resource_id_leaves_ids_null(self, audit_client):
        client = audit_client()
        response = client("read_only").post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
        assert response.status_code == 403

        events = _audit(client("admin"))
        denial = next(e for e in events if e["event_type"] == "authorization_denied" and e["detail"]["path"] == "/playbooks")
        assert denial["run_id"] is None
        assert denial["playbook_id"] is None


class TestAuthorizationRateLimitAuditing:
    def test_rate_limited_after_authorization_is_audited_exactly_once(self, audit_client):
        client = audit_client(read_limit="3/60")
        c = client("admin")
        for _ in range(6):
            c.get("/playbooks")

        # GET /audit is itself SOAR_AUDIT -> the "read" category -- the
        # same bucket ADMIN just exhausted -- so it would 429 too; read
        # the store directly, same reasoning as the AUTH test above.
        events = c.app.state.store.list_audit()
        rate_limited = [e for e in events if e["event_type"] == "authorization_rate_limited"]
        assert len(rate_limited) == 1
        assert rate_limited[0]["actor"] == "role:ADMIN"
        assert rate_limited[0]["detail"]["category"] == "read"


class TestSelfApprovalDenialAuditing:
    def test_approval_denied_records_both_principals(self, audit_client):
        client = audit_client()
        client("admin").post("/playbooks", json={"yaml": APPROVAL_YAML, "author": "alice", "change_note": "init"})
        run = client("admin").post("/runs", json={"playbook_id": "audit-approval-test-pb", "detection": {}, "simulate": False}).json()
        step_id = client("admin").get(f"/runs/{run['id']}").json()["steps"][0]["id"]

        response = client("admin").post(f"/steps/{step_id}/approve", json={"actor": "admin-user"})
        assert response.status_code == 403

        events = _audit(client("admin"), run_id=run["id"])
        denial = next(e for e in events if e["event_type"] == "approval_denied")
        assert denial["detail"]["requested_by"] == "role:ADMIN"
        assert denial["detail"]["attempted_approver"] == "role:ADMIN"
        assert denial["detail"]["reason"] == "self_approval"

    def test_self_approval_denial_is_never_silently_swallowed(self, audit_client):
        # The 403 itself must always happen regardless of whether the
        # audit write succeeds -- verified indirectly: the response is
        # still a 403 even though the audit write is best-effort.
        client = audit_client()
        client("admin").post("/playbooks", json={"yaml": APPROVAL_YAML, "author": "alice", "change_note": "init"})
        run = client("admin").post("/runs", json={"playbook_id": "audit-approval-test-pb", "detection": {}, "simulate": False}).json()
        step_id = client("admin").get(f"/runs/{run['id']}").json()["steps"][0]["id"]

        response = client("admin").post(f"/steps/{step_id}/reject", json={"actor": "admin-user"})
        assert response.status_code == 403  # never silently allowed through


class TestExecutionLifecycleAuditing:
    def test_step_started_precedes_step_completed(self, audit_client):
        client = audit_client()
        client("admin").post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
        run = client("admin").post("/runs", json={"playbook_id": "audit-test-pb", "detection": {}, "simulate": True}).json()

        events = _audit(client("admin"), run_id=run["id"])
        event_types = [e["event_type"] for e in reversed(events)]  # GET /audit returns newest-first
        assert "step_started" in event_types
        assert event_types.index("step_started") < event_types.index("step_simulated")

    def test_full_lifecycle_run_started_through_run_completed(self, audit_client):
        client = audit_client()
        client("admin").post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
        run = client("admin").post("/runs", json={"playbook_id": "audit-test-pb", "detection": {}, "simulate": True}).json()

        events = _audit(client("admin"), run_id=run["id"])
        event_types = {e["event_type"] for e in events}
        assert {"run_started", "step_started", "step_simulated", "run_completed"} <= event_types

    def test_step_rollback_started_precedes_step_rolled_back(self, audit_client, isolated_env):
        # rollback_run() only processes EXECUTED steps (engine.py) -- a
        # real file must actually be quarantined successfully first,
        # same setup test_engine.py's own rollback test uses, or the
        # step never reaches a state rollback_run will even look at.
        test_file = isolated_env / "audit-rollback-test.txt"
        test_file.write_text("not actually malicious")

        client = audit_client()
        block_yaml = f"""
playbook_id: audit-rollback-test-pb
name: rollback test
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: malware_behavior
steps:
  - step_id: q
    action: quarantine_file
    params:
      path: "{test_file}"
      quarantine_dir: "{isolated_env / 'quarantine'}"
    requires_approval: false
"""
        client("admin").post("/playbooks", json={"yaml": block_yaml, "author": "alice", "change_note": "init"})
        run = client("admin").post(
            "/runs", json={"playbook_id": "audit-rollback-test-pb", "detection": {"category": "malware_behavior"}, "simulate": False},
        ).json()
        rollback_response = client("admin").post(f"/runs/{run['id']}/rollback", json={"actor": "admin-user"})
        assert rollback_response.status_code == 200

        events = _audit(client("admin"), run_id=run["id"])
        event_types = [e["event_type"] for e in reversed(events)]  # GET /audit returns newest-first
        assert "step_rollback_started" in event_types
        assert "step_rolled_back" in event_types
        assert event_types.index("step_rollback_started") < event_types.index("step_rolled_back")


class TestAuditDetailRedactionAtWriteTime:
    def test_a_credential_shaped_audit_detail_never_reaches_the_database(self, audit_client):
        from soar_engine.models import AuditEntry
        from soar_engine.redaction import REDACTED

        client = audit_client()
        raw_client = client("admin")
        raw_client.app.state.store.append_audit(AuditEntry(
            event_type="test_event", actor="tester", detail={"api_token": "SHOULD_NEVER_PERSIST_abc123"},
        ))

        events = _audit(raw_client)
        entry = next(e for e in events if e["event_type"] == "test_event")
        assert entry["detail"]["api_token"] == REDACTED
        assert "SHOULD_NEVER_PERSIST_abc123" not in str(events)

        # Confirm it's gone from the raw table, not just the read-path response.
        import json as jsonlib

        raw_rows = raw_client.app.state.store._conn.execute("SELECT detail FROM audit_log WHERE event_type = 'test_event'").fetchall()
        assert "SHOULD_NEVER_PERSIST_abc123" not in jsonlib.dumps([dict(r) for r in raw_rows])


class TestBackwardCompatibility:
    def test_existing_playbook_management_event_names_are_unchanged(self, audit_client):
        client = audit_client()
        client("admin").post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
        client("admin").post("/playbooks/audit-test-pb/enable", json={"actor": "alice"})
        client("admin").post("/playbooks/audit-test-pb/disable", json={"actor": "alice"})

        events = _audit(client("admin"), playbook_id="audit-test-pb")
        event_types = {e["event_type"] for e in events}
        assert {"created", "enabled", "disabled"} <= event_types
        # Confirm nothing got mechanically renamed to an UPPERCASE style.
        assert "PLAYBOOK_CREATED" not in event_types
        assert "PLAYBOOK_ENABLED" not in event_types

    def test_existing_run_lifecycle_event_names_are_unchanged(self, audit_client):
        client = audit_client()
        client("admin").post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
        run = client("admin").post("/runs", json={"playbook_id": "audit-test-pb", "detection": {}, "simulate": True}).json()

        events = _audit(client("admin"), run_id=run["id"])
        event_types = {e["event_type"] for e in events}
        assert "run_started" in event_types
        assert "run_completed" in event_types
        assert "RUN_STARTED" not in event_types
