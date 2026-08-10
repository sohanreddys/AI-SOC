"""Self-approval prevention (File 4): the approver of a pending step must
not be the same authenticated principal that caused it to exist. Split
across two layers, matching where each concern actually lives:

- HTTP-level (`TestRequesterIdentity...` / `TestSelfApprovalBlocked...` /
  `TestForged...`) -- uses the same all-five-role-tokens `rbac_client`
  fixture as test_rbac.py, since self-approval prevention only has an
  authenticated principal to compare when RBAC is actually enforced.
- Store-level (`TestAtomicStepDecision`, `TestSystemPrincipal`,
  `TestNoRawTokensPersisted`) -- the atomic-CAS race-safety, the
  system-vs-human principal distinction, and the "never a raw token
  anywhere" requirement are all properties of SOARStore/PlaybookEngine
  themselves, independent of the HTTP layer, and are exercised directly
  against a real SQLite-backed `store` fixture the same way
  test_store.py and test_engine.py already do.
"""

from __future__ import annotations

import sqlite3
import threading
import time

import pytest

from soar_engine.auth import SYSTEM_TRIGGER_WORKER_PRINCIPAL
from soar_engine.models import ActionName, Playbook, PlaybookRun, PlaybookStep, StepExecution, StepStatus, TriggerCondition

VALID_YAML = """
playbook_id: self-approval-test-pb
name: Self-approval test playbook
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

_ROLE_TOKENS = {
    "admin": ("AISOC_SOAR_ENGINE_TOKEN", "self-approval-admin-token"),
    "read_only": ("AISOC_SOAR_ENGINE_TOKEN_READONLY", "self-approval-readonly-token"),
    "analyst": ("AISOC_SOAR_ENGINE_TOKEN_ANALYST", "self-approval-analyst-token"),
    "operator": ("AISOC_SOAR_ENGINE_TOKEN_OPERATOR", "self-approval-operator-token"),
    "approver": ("AISOC_SOAR_ENGINE_TOKEN_APPROVER", "self-approval-approver-token"),
}


@pytest.fixture
def rbac_client(isolated_env, monkeypatch):
    for env_var, value in _ROLE_TOKENS.values():
        monkeypatch.setenv(env_var, value)

    from fastapi.testclient import TestClient
    from soar_engine.service import app

    with TestClient(app) as c:

        def _as(role: str | None):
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


def _trigger_and_pause(rbac_client, role: str) -> tuple[str, str]:
    """Triggers a real run (simulate=False, so the requires_approval step
    actually pauses) as `role`, returns (run_id, step_execution_id)."""
    run = rbac_client(role).post("/runs", json={"playbook_id": "self-approval-test-pb", "detection": {}, "simulate": False}).json()
    step_id = rbac_client("admin").get(f"/runs/{run['id']}").json()["steps"][0]["id"]
    return run["id"], step_id


class TestRequesterIdentityIsTrusted:
    def test_approval_request_stores_the_authenticated_requester(self, rbac_client):
        _make_playbook(rbac_client)
        _trigger_and_pause(rbac_client, "admin")

        pending = rbac_client("admin").get("/approvals/pending").json()
        assert len(pending) == 1
        assert pending[0]["requested_by"] == "role:ADMIN"

    def test_extra_body_fields_on_trigger_cannot_forge_requester(self, rbac_client):
        # TriggerRunRequest has no `actor` field at all -- sending one
        # anyway (pydantic ignores unknown fields) must have zero effect
        # on who gets recorded as the requester.
        _make_playbook(rbac_client)
        run = rbac_client("operator").post(
            "/runs", json={"playbook_id": "self-approval-test-pb", "detection": {}, "simulate": False, "actor": "forged-admin", "requested_by": "forged-admin"},
        ).json()
        step_id = rbac_client("admin").get(f"/runs/{run['id']}").json()["steps"][0]["id"]

        pending = rbac_client("admin").get("/approvals/pending").json()
        matching = next(a for a in pending if a["step_execution_id"] == step_id)
        assert matching["requested_by"] == "role:OPERATOR"

    def test_body_actor_cannot_determine_approver_identity(self, rbac_client):
        _make_playbook(rbac_client)
        _run_id, step_id = _trigger_and_pause(rbac_client, "operator")

        response = rbac_client("approver").post(f"/steps/{step_id}/approve", json={"actor": "someone-else-entirely"})
        assert response.status_code == 200
        assert response.json()["approved_by"] == "role:APPROVER"


class TestSelfApprovalIsBlocked:
    def test_requester_attempting_to_approve_own_request_gets_403(self, rbac_client):
        # ADMIN is the one role with both SOAR_EXECUTE and SOAR_APPROVE
        # (see auth.py's _ROLE_PERMISSIONS), so it's the concrete case
        # where the same principal *could* trigger and decide -- and
        # must still be denied.
        _make_playbook(rbac_client)
        _run_id, step_id = _trigger_and_pause(rbac_client, "admin")

        response = rbac_client("admin").post(f"/steps/{step_id}/approve", json={"actor": "admin-user"})
        assert response.status_code == 403

    def test_requester_attempting_to_reject_own_request_also_gets_403(self, rbac_client):
        _make_playbook(rbac_client)
        _run_id, step_id = _trigger_and_pause(rbac_client, "admin")

        response = rbac_client("admin").post(f"/steps/{step_id}/reject", json={"actor": "admin-user"})
        assert response.status_code == 403

    def test_a_different_authorized_principal_can_still_approve(self, rbac_client):
        _make_playbook(rbac_client)
        run_id, step_id = _trigger_and_pause(rbac_client, "admin")

        response = rbac_client("approver").post(f"/steps/{step_id}/approve", json={"actor": "approver-user"})
        # 200, not 403/409 -- the decision itself was accepted (not
        # blocked as self-approval, not rejected as already-decided).
        # The step's own post-approval execution then honestly fails
        # here: real block_ip needs root privilege this test environment
        # doesn't have (identical to test_engine.py's own
        # test_approval_approve_path) -- that's a separate, pre-existing
        # concern, not what this test is verifying.
        assert response.status_code == 200
        audit = rbac_client("admin").get(f"/audit?run_id={run_id}").json()
        assert any(e["event_type"] == "step_approved" for e in audit)
        assert response.json()["approved_by"] == "role:APPROVER"

    def test_role_without_approve_permission_still_gets_403_for_permission_not_self_approval(self, rbac_client):
        # RBAC's own permission gate (File 3) runs as a route dependency
        # before the handler body -- a read-only caller is rejected for
        # lacking SOAR_APPROVE, never reaching the self-approval check.
        _make_playbook(rbac_client)
        _run_id, step_id = _trigger_and_pause(rbac_client, "operator")

        response = rbac_client("read_only").post(f"/steps/{step_id}/approve", json={"actor": "x"})
        assert response.status_code == 403


class TestForgedIdentityCannotBypassSelfApproval:
    def test_forged_actor_admin_does_not_bypass(self, rbac_client):
        _make_playbook(rbac_client)
        _run_id, step_id = _trigger_and_pause(rbac_client, "admin")

        response = rbac_client("admin").post(f"/steps/{step_id}/approve", json={"actor": "admin"})
        assert response.status_code == 403

    def test_forged_role_field_in_body_does_not_bypass(self, rbac_client):
        _make_playbook(rbac_client)
        _run_id, step_id = _trigger_and_pause(rbac_client, "admin")

        response = rbac_client("admin").post(
            f"/steps/{step_id}/approve", json={"actor": "admin-user", "role": "APPROVER", "requested_by": "someone-else"},
        )
        assert response.status_code == 403

    def test_forged_role_header_does_not_bypass(self, rbac_client):
        _make_playbook(rbac_client)
        _run_id, step_id = _trigger_and_pause(rbac_client, "admin")

        client = rbac_client("admin")
        client.headers["X-SOAR-Role"] = "APPROVER"
        try:
            response = client.post(f"/steps/{step_id}/approve", json={"actor": "admin-user"})
            assert response.status_code == 403
        finally:
            client.headers.pop("X-SOAR-Role", None)


class TestSelfApprovalDenialAudit:
    def test_denial_is_recorded_without_leaking_any_token(self, rbac_client):
        _make_playbook(rbac_client)
        _run_id, step_id = _trigger_and_pause(rbac_client, "admin")
        rbac_client("admin").post(f"/steps/{step_id}/approve", json={"actor": "admin-user"})

        audit = rbac_client("admin").get("/audit").json()
        denials = [e for e in audit if e["event_type"] == "approval_denied"]
        assert len(denials) == 1
        assert denials[0]["actor"] == "role:ADMIN"
        assert denials[0]["detail"]["reason"] == "self_approval"

        audit_text = str(audit)
        for _, token in _ROLE_TOKENS.values():
            assert token not in audit_text


class TestAtomicStepDecision:
    """Store-level: SOARStore.decide_pending_step's atomic CAS, exercised
    directly against a real SQLite-backed store (same fixtures/style as
    test_store.py) -- independent of HTTP/RBAC."""

    def _paused_step(self, store) -> StepExecution:
        run = PlaybookRun(playbook_id="pb-cas", version=1, trigger_detection_id=None, simulate=False)
        store.create_run(run)
        step = StepExecution(run_id=run.id, step_index=0, step_id="s1", action=ActionName.BLOCK_IP, params={}, requires_approval=True, simulate=False, status=StepStatus.AWAITING_APPROVAL)
        store.create_step_execution(step)
        return step

    def test_pending_step_can_be_decided_exactly_once(self, store):
        step = self._paused_step(store)
        assert store.decide_pending_step(step.id, approve=True, decided_by="role:APPROVER", reason=None, now=time.time()) is True
        fetched = store.get_step_execution(step.id)
        assert fetched.status == StepStatus.APPROVED

    def test_already_approved_step_cannot_be_decided_again(self, store):
        step = self._paused_step(store)
        store.decide_pending_step(step.id, approve=True, decided_by="role:APPROVER", reason=None, now=time.time())
        assert store.decide_pending_step(step.id, approve=True, decided_by="role:ADMIN", reason=None, now=time.time()) is False

    def test_rejected_step_cannot_later_be_approved(self, store):
        step = self._paused_step(store)
        store.decide_pending_step(step.id, approve=False, decided_by="role:APPROVER", reason="no", now=time.time())
        assert store.decide_pending_step(step.id, approve=True, decided_by="role:ADMIN", reason=None, now=time.time()) is False
        assert store.get_step_execution(step.id).status == StepStatus.REJECTED

    def test_expired_step_cannot_be_approved(self, store):
        step = self._paused_step(store)
        step.status = StepStatus.EXPIRED
        store.update_step_execution(step)
        assert store.decide_pending_step(step.id, approve=True, decided_by="role:ADMIN", reason=None, now=time.time()) is False

    def test_concurrent_decisions_produce_exactly_one_success(self, store):
        step = self._paused_step(store)
        results: list[bool] = []
        lock = threading.Lock()

        def _decide(approve: bool, decided_by: str) -> None:
            outcome = store.decide_pending_step(step.id, approve=approve, decided_by=decided_by, reason=None, now=time.time())
            with lock:
                results.append(outcome)

        threads = [threading.Thread(target=_decide, args=(i % 2 == 0, f"role:CALLER-{i}")) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert results.count(True) == 1
        assert results.count(False) == 7


class TestSystemPrincipal:
    def test_worker_module_uses_the_system_principal_not_a_free_text_label(self):
        import inspect

        from soar_engine import worker

        source = inspect.getsource(worker)
        assert "SYSTEM_TRIGGER_WORKER_PRINCIPAL" in source
        assert 'actor="trigger"' not in source

    def test_run_started_by_the_system_principal_is_recorded_as_requester(self, store, engine):
        step_block = PlaybookStep(step_id="b1", action=ActionName.BLOCK_IP, params={"ip": "203.0.113.9"}, requires_approval=True)
        pb = Playbook(playbook_id="pb-system", name="system-triggered", description="d", trigger_match="all", conditions=(TriggerCondition("category", "==", "reverse_shell"),), steps=(step_block,), version=0)
        saved = store.save_playbook(pb, source_yaml="x", author="alice", change_note="init")

        run = engine.start_run(saved, detection={"category": "reverse_shell"}, simulate=False, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        pending = store.list_pending_approvals()
        assert len(pending) == 1
        assert pending[0].requested_by == SYSTEM_TRIGGER_WORKER_PRINCIPAL
        assert pending[0].requested_by.startswith("system:")
        assert not pending[0].requested_by.startswith("role:")
        assert run.status.value == "waiting_approval"


class TestNoRawTokensPersisted:
    def test_token_values_never_appear_in_the_sqlite_database_file(self, rbac_client, isolated_env):
        _make_playbook(rbac_client)
        _run_id, step_id = _trigger_and_pause(rbac_client, "admin")
        rbac_client("admin").post(f"/steps/{step_id}/approve", json={"actor": "admin-user"})  # self-approval denial, writes an audit row
        rbac_client("approver").post(f"/steps/{step_id}/approve", json={"actor": "approver-user"})  # the real, successful approval

        db_path = isolated_env / "soar.db"
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            for table in ("approval_requests", "step_executions", "audit_log", "playbook_runs"):
                rows = conn.execute(f"SELECT * FROM {table}").fetchall()
                table_text = str([dict(r) for r in rows])
                for _, token in _ROLE_TOKENS.values():
                    assert token not in table_text, f"raw token leaked into {table}"
        finally:
            conn.close()
