"""RBAC (File 3): does an authenticated caller's *role* actually gate
what they can do, on top of File 1's plain "do you have a valid token"
check (test_auth.py)? These tests deliberately configure ALL FIVE role
tokens at once (see the `rbac_client` fixture) so authorization is
actively enforced for every case here, not exercising the "no token
configured -- fully open" default that test_auth.py's own backward-
compatibility test already covers.

The central property under test: role comes only from *which token was
presented*. A caller's own request body (`actor`, or a made-up `role`
field) has no bearing on what they're allowed to do -- see
TestForgedIdentityFieldsDoNotElevate.
"""

from __future__ import annotations

import pytest

VALID_YAML = """
playbook_id: rbac-test-pb
name: RBAC test playbook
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

# env var -> token value, one per role. Values are per-test-run constants,
# not real secrets -- only ever compared inside this process.
_ROLE_TOKENS = {
    "admin": ("AISOC_SOAR_ENGINE_TOKEN", "rbac-test-admin-token"),
    "read_only": ("AISOC_SOAR_ENGINE_TOKEN_READONLY", "rbac-test-readonly-token"),
    "analyst": ("AISOC_SOAR_ENGINE_TOKEN_ANALYST", "rbac-test-analyst-token"),
    "operator": ("AISOC_SOAR_ENGINE_TOKEN_OPERATOR", "rbac-test-operator-token"),
    "approver": ("AISOC_SOAR_ENGINE_TOKEN_APPROVER", "rbac-test-approver-token"),
}


@pytest.fixture
def rbac_client(isolated_env, monkeypatch):
    """All five role tokens configured at once. Returns a function that
    points the shared TestClient's Authorization header at a given
    role's token (or removes it entirely for `role=None`, simulating a
    caller with no credential)."""
    for env_var, value in _ROLE_TOKENS.values():
        monkeypatch.setenv(env_var, value)

    from fastapi.testclient import TestClient
    from soar_engine.service import app

    with TestClient(app) as c:

        def _as(role: str | None) -> TestClient:
            if role is None:
                c.headers.pop("Authorization", None)
            else:
                _, token = _ROLE_TOKENS[role]
                c.headers["Authorization"] = f"Bearer {token}"
            return c

        yield _as


def _make_playbook(rbac_client) -> None:
    response = rbac_client("admin").post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
    assert response.status_code == 200


class TestReadOnlyRole:
    def test_can_read_playbooks(self, rbac_client):
        _make_playbook(rbac_client)
        response = rbac_client("read_only").get("/playbooks")
        assert response.status_code == 200
        assert len(response.json()) == 1

    def test_cannot_create_a_playbook(self, rbac_client):
        response = rbac_client("read_only").post("/playbooks", json={"yaml": VALID_YAML, "author": "eve", "change_note": "x"})
        assert response.status_code == 403

    def test_cannot_modify_a_playbook(self, rbac_client):
        _make_playbook(rbac_client)
        response = rbac_client("read_only").post("/playbooks/rbac-test-pb/enable", json={"actor": "eve"})
        assert response.status_code == 403

    def test_cannot_execute_a_playbook(self, rbac_client):
        _make_playbook(rbac_client)
        response = rbac_client("read_only").post("/runs", json={"playbook_id": "rbac-test-pb", "detection": {}, "simulate": True})
        assert response.status_code == 403

    def test_cannot_read_audit_log(self, rbac_client):
        # AUDIT is its own permission, distinct from general READ.
        response = rbac_client("read_only").get("/audit")
        assert response.status_code == 403


class TestAnalystRole:
    def test_can_read_audit_log(self, rbac_client):
        response = rbac_client("analyst").get("/audit")
        assert response.status_code == 200

    def test_cannot_perform_administrator_operations(self, rbac_client):
        _make_playbook(rbac_client)
        # playbook enable/disable/rollback -- playbook management, not
        # something a forensics-only role should be able to do.
        response = rbac_client("analyst").post("/playbooks/rbac-test-pb/enable", json={"actor": "analyst-user"})
        assert response.status_code == 403

    def test_cannot_execute_a_playbook(self, rbac_client):
        _make_playbook(rbac_client)
        response = rbac_client("analyst").post("/runs", json={"playbook_id": "rbac-test-pb", "detection": {}, "simulate": True})
        assert response.status_code == 403


class TestOperatorRole:
    def test_can_execute_a_playbook(self, rbac_client):
        _make_playbook(rbac_client)
        response = rbac_client("operator").post("/runs", json={"playbook_id": "rbac-test-pb", "detection": {}, "simulate": True})
        assert response.status_code == 200

    def test_can_manage_playbooks(self, rbac_client):
        _make_playbook(rbac_client)
        response = rbac_client("operator").post("/playbooks/rbac-test-pb/enable", json={"actor": "op-user"})
        assert response.status_code == 200

    def test_cannot_approve_a_pending_step(self, rbac_client):
        _make_playbook(rbac_client)
        # simulate=False so the requires_approval step actually pauses
        # (simulate=True executes a no-op "simulated" result immediately
        # and never reaches AWAITING_APPROVAL -- see test_service.py's
        # own APPROVAL_YAML case for the same reasoning).
        run = rbac_client("operator").post("/runs", json={"playbook_id": "rbac-test-pb", "detection": {}, "simulate": False}).json()
        step_id = rbac_client("admin").get(f"/runs/{run['id']}").json()["steps"][0]["id"]

        response = rbac_client("operator").post(f"/steps/{step_id}/approve", json={"actor": "op-user"})
        assert response.status_code == 403

    def test_cannot_read_audit_log(self, rbac_client):
        response = rbac_client("operator").get("/audit")
        assert response.status_code == 403


class TestApproverRole:
    def test_can_list_pending_approvals(self, rbac_client):
        response = rbac_client("approver").get("/approvals/pending")
        assert response.status_code == 200

    def test_can_approve_a_pending_step(self, rbac_client):
        _make_playbook(rbac_client)
        run = rbac_client("admin").post("/runs", json={"playbook_id": "rbac-test-pb", "detection": {}, "simulate": False}).json()
        step_id = rbac_client("admin").get(f"/runs/{run['id']}").json()["steps"][0]["id"]

        response = rbac_client("approver").post(f"/steps/{step_id}/approve", json={"actor": "approver-user"})
        assert response.status_code == 200

    def test_cannot_execute_a_playbook(self, rbac_client):
        _make_playbook(rbac_client)
        response = rbac_client("approver").post("/runs", json={"playbook_id": "rbac-test-pb", "detection": {}, "simulate": True})
        assert response.status_code == 403


class TestUnauthorizedAndUnauthenticated:
    def test_role_lacking_permission_receives_403(self, rbac_client):
        response = rbac_client("read_only").post("/runs", json={"playbook_id": "does-not-matter", "detection": {}, "simulate": True})
        assert response.status_code == 403

    def test_missing_authentication_remains_401_not_403(self, rbac_client):
        # Role tokens ARE configured (this fixture sets all five), so a
        # caller with no header at all must still get 401 (no identity),
        # never 403 (an identity that lacks permission) -- those are
        # different failures and must not be conflated.
        response = rbac_client(None).get("/playbooks")
        assert response.status_code == 401

    def test_wrong_token_entirely_remains_401(self, rbac_client):
        client = rbac_client("read_only")
        client.headers["Authorization"] = "Bearer not-any-configured-token"
        response = client.get("/playbooks")
        assert response.status_code == 401


class TestForgedIdentityFieldsDoNotElevate:
    def test_forged_actor_admin_does_not_grant_admin_privilege(self, rbac_client):
        # The canonical attack from the brief: a low-privilege caller
        # claims `actor: admin` in the body. Role comes from the bearer
        # token, not this field -- must still be denied.
        _make_playbook(rbac_client)
        response = rbac_client("read_only").post("/playbooks/rbac-test-pb/enable", json={"actor": "admin"})
        assert response.status_code == 403

    def test_forged_role_field_in_body_does_not_elevate(self, rbac_client):
        _make_playbook(rbac_client)
        response = rbac_client("read_only").post(
            "/playbooks/rbac-test-pb/enable",
            json={"actor": "eve", "role": "ADMIN", "permission": "SOAR_PLAYBOOK_WRITE"},
        )
        assert response.status_code == 403

    def test_forged_role_header_does_not_elevate(self, rbac_client):
        client = rbac_client("read_only")
        client.headers["X-SOAR-Role"] = "ADMIN"
        try:
            response = client.post("/playbooks/rbac-test-pb/enable", json={"actor": "eve"})
            assert response.status_code == 403
        finally:
            client.headers.pop("X-SOAR-Role", None)


class TestDestructiveActionsRequirePermission:
    def test_triggering_a_run_with_a_destructive_step_requires_execute(self, rbac_client):
        # block_ip is one of the REVERSIBLE destructive actions
        # (soar_engine/models.py's REVERSIBILITY map) -- starting the run
        # that will eventually perform it is gated on SOAR_EXECUTE alone,
        # same as any other trigger_run call; the step itself still
        # can't run without a separate SOAR_APPROVE decision (see below),
        # so this is defense in depth, not the only gate.
        _make_playbook(rbac_client)
        response = rbac_client("analyst").post("/runs", json={"playbook_id": "rbac-test-pb", "detection": {}, "simulate": True})
        assert response.status_code == 403

    def test_approving_the_destructive_step_requires_approve_not_execute(self, rbac_client):
        _make_playbook(rbac_client)
        run = rbac_client("operator").post("/runs", json={"playbook_id": "rbac-test-pb", "detection": {}, "simulate": False}).json()
        step_id = rbac_client("admin").get(f"/runs/{run['id']}").json()["steps"][0]["id"]

        # OPERATOR has SOAR_EXECUTE (it started the run above) but not
        # SOAR_APPROVE -- must still be denied the approval itself.
        response = rbac_client("operator").post(f"/steps/{step_id}/approve", json={"actor": "op-user"})
        assert response.status_code == 403


class TestAuditEventsOnDenial:
    def test_denial_does_not_leak_any_configured_token(self, rbac_client):
        rbac_client("read_only").post("/playbooks", json={"yaml": VALID_YAML, "author": "eve", "change_note": "x"})

        audit = rbac_client("admin").get("/audit").json()
        audit_text = str(audit)
        for _, token in _ROLE_TOKENS.values():
            assert token not in audit_text

    def test_denial_is_recorded_with_role_operation_and_reason(self, rbac_client):
        rbac_client("read_only").post("/playbooks", json={"yaml": VALID_YAML, "author": "eve", "change_note": "x"})

        audit = rbac_client("admin").get("/audit").json()
        denials = [e for e in audit if e["event_type"] == "authorization_denied"]
        assert len(denials) == 1
        assert denials[0]["actor"] == "role:READ_ONLY"
        assert denials[0]["detail"]["required_permission"] == "SOAR_PLAYBOOK_WRITE"
        assert denials[0]["detail"]["path"] == "/playbooks"
