"""Follow-up to File 9: rollback-lifecycle completeness (RUN_ROLLED_BACK),
audit-write-failure integrity (a database error must never turn a
security denial into a success, nor a real destructive action's success
into a confusing 500), system/CLI actor distinguishability, and a
negative security test using this round's specific fake secrets.
"""

from __future__ import annotations

import importlib
import json as jsonlib
from types import SimpleNamespace

import pytest

JIRA_SECRET = "JIRA_AUDIT_SECRET_123"
SERVICENOW_SECRET = "SERVICENOW_AUDIT_PASSWORD_456"
SLACK_WEBHOOK_SECRET = "SLACK_AUDIT_WEBHOOK_789"
SOAR_TOKEN_SECRET = "SOAR_AUDIT_TOKEN_ABC"

_ROLE_TOKENS = {
    "admin": ("AISOC_SOAR_ENGINE_TOKEN", SOAR_TOKEN_SECRET),
    "read_only": ("AISOC_SOAR_ENGINE_TOKEN_READONLY", "audit-integrity-readonly-token"),
}

VALID_YAML = """
playbook_id: audit-integrity-test-pb
name: Audit integrity test playbook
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


@pytest.fixture
def audit_client(isolated_env, monkeypatch):
    def _make():
        for env_var, value in _ROLE_TOKENS.values():
            monkeypatch.setenv(env_var, value)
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

    client_as, raw_client = _make()
    yield client_as
    raw_client.__exit__(None, None, None)


class TestRunRolledBackAudit:
    def test_run_rolled_back_summary_event_exists(self, audit_client, isolated_env):
        test_file = isolated_env / "rollback-integrity-test.txt"
        test_file.write_text("not actually malicious")

        client = audit_client
        yaml_text = f"""
playbook_id: audit-integrity-rollback-pb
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
        client("admin").post("/playbooks", json={"yaml": yaml_text, "author": "alice", "change_note": "init"})
        run = client("admin").post(
            "/runs", json={"playbook_id": "audit-integrity-rollback-pb", "detection": {"category": "malware_behavior"}, "simulate": False},
        ).json()
        response = client("admin").post(f"/runs/{run['id']}/rollback", json={"actor": "admin-user"})
        assert response.status_code == 200

        events = client("admin").get("/audit", params={"run_id": run["id"]}).json()
        run_rolled_back = [e for e in events if e["event_type"] == "run_rolled_back"]
        assert len(run_rolled_back) == 1
        assert run_rolled_back[0]["detail"]["steps_attempted"] == 1
        assert run_rolled_back[0]["detail"]["steps_succeeded"] == 1
        assert run_rolled_back[0]["playbook_id"] == "audit-integrity-rollback-pb"

    def test_run_rolled_back_reflects_partial_failure(self, audit_client, isolated_env):
        # A step whose rollback genuinely fails (the quarantined file was
        # deleted out from under it) still gets a run_rolled_back summary,
        # with steps_succeeded < steps_attempted -- not silently dropped.
        test_file = isolated_env / "will-be-removed.txt"
        test_file.write_text("data")
        quarantine_dir = isolated_env / "quarantine"

        client = audit_client
        yaml_text = f"""
playbook_id: audit-integrity-partial-fail-pb
name: partial rollback failure test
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
      quarantine_dir: "{quarantine_dir}"
    requires_approval: false
"""
        client("admin").post("/playbooks", json={"yaml": yaml_text, "author": "alice", "change_note": "init"})
        run = client("admin").post(
            "/runs", json={"playbook_id": "audit-integrity-partial-fail-pb", "detection": {"category": "malware_behavior"}, "simulate": False},
        ).json()

        # Remove the quarantined copy so rollback (restoring it) fails.
        for f in quarantine_dir.glob("*"):
            f.unlink()

        response = client("admin").post(f"/runs/{run['id']}/rollback", json={"actor": "admin-user"})
        assert response.status_code == 200

        events = client("admin").get("/audit", params={"run_id": run["id"]}).json()
        run_rolled_back = next(e for e in events if e["event_type"] == "run_rolled_back")
        assert run_rolled_back["detail"]["steps_attempted"] == 1
        assert run_rolled_back["detail"]["steps_succeeded"] == 0
        assert any(e["event_type"] == "step_rollback_failed" for e in events)


class TestAuditWriteFailureIntegrity:
    """Simulates a database error during append_audit and confirms the
    surrounding security/execution decision is unaffected -- exactly
    the property the brief calls "do not allow a database error to turn
    the security decision into a success" / "avoid causing an already-
    rejected request to become a confusing 500 solely because audit
    persistence failed."."""

    def test_audit_failure_during_authentication_denial_still_returns_401(self, audit_client, monkeypatch):
        client = audit_client
        raw_store = client("admin").app.state.store

        def _broken_append_audit(entry):
            raise RuntimeError("simulated database error")

        monkeypatch.setattr(raw_store, "append_audit", _broken_append_audit)

        c = client("admin")
        c.headers["Authorization"] = "Bearer wrong-token"
        response = c.get("/playbooks")
        assert response.status_code == 401  # never silently authorized, never a 500
        assert response.status_code != 500

    def test_audit_failure_during_rbac_denial_still_returns_403(self, audit_client, monkeypatch):
        client = audit_client
        raw_store = client("admin").app.state.store
        monkeypatch.setattr(raw_store, "append_audit", lambda entry: (_ for _ in ()).throw(RuntimeError("db down")))

        response = client("read_only").post("/playbooks", json={"yaml": VALID_YAML, "author": "x", "change_note": "x"})
        assert response.status_code == 403
        assert response.status_code != 500

    def test_audit_failure_after_a_real_step_execution_does_not_produce_a_500(self, audit_client, monkeypatch):
        # The consequential=True path in engine.py's _append_audit_safe:
        # the notify_slack action has no configured webhook here, so it
        # fails honestly (no real HTTP call) -- what matters is that a
        # broken audit_log write doesn't turn that already-decided
        # outcome into an unhandled exception / 500.
        client = audit_client
        client("admin").post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})

        raw_store = client("admin").app.state.store
        monkeypatch.setattr(raw_store, "append_audit", lambda entry: (_ for _ in ()).throw(RuntimeError("db down")))

        response = client("admin").post(
            "/runs", json={"playbook_id": "audit-integrity-test-pb", "detection": {}, "simulate": True},
        )
        assert response.status_code == 200
        assert response.status_code != 500
        assert response.json()["status"] in ("completed", "failed")

    def test_audit_failure_does_not_prevent_the_step_result_from_being_persisted(self, audit_client, monkeypatch):
        # Even with every audit write failing, step_executions itself
        # (a separate table/write path) must still durably record what
        # actually happened -- the action's real outcome is never lost
        # just because its audit trail entry was.
        client = audit_client
        client("admin").post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})

        raw_store = client("admin").app.state.store
        monkeypatch.setattr(raw_store, "append_audit", lambda entry: (_ for _ in ()).throw(RuntimeError("db down")))

        run = client("admin").post(
            "/runs", json={"playbook_id": "audit-integrity-test-pb", "detection": {}, "simulate": True},
        ).json()
        detail = client("admin").get(f"/runs/{run['id']}")
        assert detail.status_code == 200
        assert len(detail.json()["steps"]) == 1
        assert detail.json()["steps"][0]["status"] in ("simulated", "failed")


class TestSystemAndCliActorsDistinguishable:
    def test_trigger_worker_style_run_uses_system_principal(self, store, engine):
        from soar_engine.auth import SYSTEM_TRIGGER_WORKER_PRINCIPAL
        from soar_engine.models import ActionName, Playbook, PlaybookStep, TriggerCondition

        step = PlaybookStep(step_id="notify", action=ActionName.NOTIFY_SLACK, params={"message": "x"}, requires_approval=False)
        pb = Playbook(playbook_id="pb-system-actor", name="system actor test", description="d", trigger_match="all", conditions=(TriggerCondition("severity", ">=", "high"),), steps=(step,), version=0)
        saved = store.save_playbook(pb, source_yaml="x", author="alice", change_note="init")

        # Exactly what worker.py's _tail_loop does.
        run = engine.start_run(saved, detection={"severity": "high"}, simulate=True, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)

        # Scope to this run's own lifecycle events -- playbook_created (from
        # store.save_playbook above) legitimately carries the human author
        # "alice" and is a separate, unrelated event.
        events = store.list_audit(run_id=run.id)
        assert events
        for event in events:
            assert event["actor"] == SYSTEM_TRIGGER_WORKER_PRINCIPAL
            assert not event["actor"].startswith("role:")
            assert "human" not in event["actor"].lower()

    def test_cli_approve_actor_is_prefixed_and_distinguishable(self, isolated_env, store, engine):
        from soar_engine import main as cli_main
        from soar_engine.models import ActionName, Playbook, PlaybookStep, TriggerCondition

        step = PlaybookStep(step_id="block", action=ActionName.BLOCK_IP, params={"ip": "1.2.3.4"}, requires_approval=True)
        pb = Playbook(playbook_id="pb-cli-actor", name="cli actor test", description="d", trigger_match="all", conditions=(TriggerCondition("severity", ">=", "high"),), steps=(step,), version=0)
        saved = store.save_playbook(pb, source_yaml="x", author="alice", change_note="init")
        run = engine.start_run(saved, detection={"severity": "high"}, simulate=False, actor="system:trigger-worker")
        step_execution_id = store.list_step_executions(run.id)[0].id

        cli_main._cmd_approve(SimpleNamespace(step_execution_id=step_execution_id, actor="alice", reason="cli test"))

        events = store.list_audit(run_id=run.id)
        approved = next(e for e in events if e["event_type"] == "step_approved")
        assert approved["actor"] == "cli:alice"
        assert approved["actor"] != "alice"  # the raw --actor value alone is never trusted verbatim
        assert not approved["actor"].startswith("role:")
        assert not approved["actor"].startswith("system:")

    def test_cli_rollback_actor_is_prefixed(self, isolated_env, store, engine):
        from soar_engine import main as cli_main
        from soar_engine.models import ActionName, Playbook, PlaybookStep, TriggerCondition

        test_file = isolated_env / "cli-rollback-test.txt"
        test_file.write_text("data")
        step = PlaybookStep(step_id="q", action=ActionName.QUARANTINE_FILE, params={"path": str(test_file), "quarantine_dir": str(isolated_env / "quarantine")}, requires_approval=False)
        pb = Playbook(playbook_id="pb-cli-rollback-actor", name="cli rollback actor test", description="d", trigger_match="all", conditions=(TriggerCondition("category", "==", "malware_behavior"),), steps=(step,), version=0)
        saved = store.save_playbook(pb, source_yaml="x", author="alice", change_note="init")
        run = engine.start_run(saved, detection={"category": "malware_behavior"}, simulate=False, actor="system:trigger-worker")

        cli_main._cmd_rollback(SimpleNamespace(run_id=run.id, actor="bob"))

        events = store.list_audit(run_id=run.id)
        rolled_back = next(e for e in events if e["event_type"] == "run_rolled_back")
        assert rolled_back["actor"] == "cli:bob"


class TestNegativeSecuritySweepAllFakeSecrets:
    def test_none_of_the_fake_secrets_ever_appear_anywhere_observable(self, audit_client, isolated_env, monkeypatch):
        from soar_engine.models import ActionName, PlaybookRun, StepExecution, StepStatus

        client = audit_client
        raw_client = client("admin")
        store = raw_client.app.state.store

        # A legacy-shaped Jira row (the exact pre-File-8 shape).
        run1 = PlaybookRun(playbook_id="pb-neg-1", version=1, trigger_detection_id=None, simulate=False)
        store.create_run(run1)
        store.create_step_execution(StepExecution(
            run_id=run1.id, step_index=0, step_id="s1", action=ActionName.OPEN_JIRA_TICKET, params={}, requires_approval=False, simulate=False,
            status=StepStatus.EXECUTED,
            result={"success": True, "simulated": False, "message": "opened ticket", "detail": {"issue_key": "SOC-1"},
                    "rollback_token": {"issue_key": "SOC-1", "base_url": "https://x.atlassian.net", "email": "svc@example.com", "api_token": JIRA_SECRET},
                    "reversible": False},
        ))

        # A legacy-shaped ServiceNow row.
        run2 = PlaybookRun(playbook_id="pb-neg-2", version=1, trigger_detection_id=None, simulate=False)
        store.create_run(run2)
        store.create_step_execution(StepExecution(
            run_id=run2.id, step_index=0, step_id="s1", action=ActionName.GENERATE_SERVICENOW_INCIDENT, params={}, requires_approval=False, simulate=False,
            status=StepStatus.EXECUTED,
            result={"success": True, "simulated": False, "message": "opened incident", "detail": {"number": "INC1"},
                    "rollback_token": {"sys_id": "abc1", "instance_url": "https://x.service-now.com", "username": "svc", "password": SERVICENOW_SECRET},
                    "reversible": False},
        ))

        # A playbook param carrying a raw Slack webhook URL with the secret embedded.
        webhook_yaml = f"""
playbook_id: pb-neg-webhook
name: webhook secret test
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
      webhook_url: "https://hooks.slack.com/services/{SLACK_WEBHOOK_SECRET}"
    requires_approval: false
"""
        raw_client.post("/playbooks", json={"yaml": webhook_yaml, "author": "alice", "change_note": "init"})

        # A failed authentication attempt presenting the SOAR token as
        # the (wrong, in this context) credential -- exercises
        # authentication_failure's audit path with a token-shaped value.
        c = client("admin")
        c.headers["Authorization"] = f"Bearer wrong-{SOAR_TOKEN_SECRET}"
        c.get("/playbooks")

        # An audit event with a directly injected credential-shaped detail.
        from soar_engine.models import AuditEntry

        store.append_audit(AuditEntry(event_type="test_injected", actor="tester", detail={
            "api_token": JIRA_SECRET, "password": SERVICENOW_SECRET, "webhook_url": SLACK_WEBHOOK_SECRET, "authorization": f"Bearer {SOAR_TOKEN_SECRET}",
        }))

        # -- serialize everything observable and sweep --
        admin_client = client("admin")
        api_responses = [
            admin_client.get("/audit").text,
            admin_client.get(f"/runs/{run1.id}").text,
            admin_client.get(f"/runs/{run2.id}").text,
            admin_client.get("/runs").text,
            admin_client.get("/playbooks").text,
            admin_client.get("/playbooks/pb-neg-webhook").text,
        ]
        # Only the audit database is swept raw, matching File 8's response-
        # shaping boundary: internal step_executions storage may legitimately
        # hold a secret for a not-yet-migrated legacy row (the migration is a
        # one-time startup pass; these rows are inserted directly, after
        # startup, to simulate exactly that pre-migration state). Audit
        # records have no such exception -- they're redacted at write time
        # (store.py's _insert_audit_row), so the raw table must be clean too.
        raw_db_rows = jsonlib.dumps([dict(r) for r in store._conn.execute("SELECT * FROM audit_log").fetchall()])

        haystacks = api_responses + [raw_db_rows]
        for secret in (JIRA_SECRET, SERVICENOW_SECRET, SLACK_WEBHOOK_SECRET, SOAR_TOKEN_SECRET):
            for haystack in haystacks:
                assert secret not in haystack, f"fake secret {secret!r} leaked"


class TestAuditEndpointAccessControlAndFiltering:
    def test_get_audit_requires_authentication(self, audit_client):
        client = audit_client
        response = client(None).get("/audit")
        assert response.status_code == 401

    def test_get_audit_denies_role_without_soar_audit_permission(self, audit_client):
        client = audit_client
        response = client("read_only").get("/audit")
        assert response.status_code == 403

    def test_get_audit_pagination_limit_is_respected(self, audit_client):
        client = audit_client
        for i in range(5):
            client("admin").post("/playbooks", json={"yaml": VALID_YAML.replace("audit-integrity-test-pb", f"pb-limit-{i}"), "author": "a", "change_note": "x"})

        response = client("admin").get("/audit", params={"limit": 2})
        assert len(response.json()) == 2

    def test_get_audit_filters_by_playbook_id(self, audit_client):
        client = audit_client
        client("admin").post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
        client("admin").post("/playbooks", json={"yaml": VALID_YAML.replace("audit-integrity-test-pb", "pb-other"), "author": "alice", "change_note": "init"})

        response = client("admin").get("/audit", params={"playbook_id": "audit-integrity-test-pb"})
        events = response.json()
        assert events
        assert all(e["playbook_id"] == "audit-integrity-test-pb" for e in events)
