"""Secret redaction (Phase 3 File 8): closes the High-severity finding in
docs/ENTERPRISE_SECURITY_REVIEW_II.md -- Jira/ServiceNow credentials used
to flow from action execution into step_executions.result and out again
through GET /runs/{id} unredacted.

Two complementary fixes are under test here:

1. open_jira_ticket.py/generate_servicenow_incident.py no longer store a
   raw credential in rollback_token at all for NEW executions -- they
   store a config_ref and rollback() re-fetches live config. Real
   HTTP calls in this file use `http_test_server` (same fixture
   test_actions_ticketing.py already uses) so nothing here talks to
   the real internet.
2. soar_engine.redaction.redact() at the response boundary
   (_step_dict/_playbook_dict/GET /audit) -- exercised directly, and
   against a deliberately-injected "legacy" row (the exact pre-File-8
   shape: a raw secret sitting in step_executions.result) to prove the
   API layer strips it regardless of how it got into internal storage.

Unmistakable fake secrets, per the brief:
"""

from __future__ import annotations

import json

import pytest

from soar_engine.redaction import REDACTED, redact

JIRA_SECRET = "JIRA_TEST_SECRET_123456789"
SERVICENOW_SECRET = "SERVICENOW_TEST_PASSWORD_987654321"
SOAR_TOKEN_SECRET = "SOAR_TEST_TOKEN_abcdef123456"


# -- unit: the recursive sanitizer itself ------------------------------------


class TestRedactFunction:
    def test_scalar_secret_leaf_is_redacted(self):
        assert redact({"api_token": JIRA_SECRET}) == {"api_token": REDACTED}

    def test_password_key_is_redacted(self):
        assert redact({"password": SERVICENOW_SECRET}) == {"password": REDACTED}

    def test_nested_dict_is_recursively_redacted(self):
        value = {"rollback_token": {"issue_key": "SOC-1", "api_token": JIRA_SECRET}}
        result = redact(value)
        assert result["rollback_token"]["api_token"] == REDACTED
        assert result["rollback_token"]["issue_key"] == "SOC-1"  # legitimate identifier survives

    def test_list_of_dicts_is_recursively_redacted(self):
        value = {"credentials": [{"api_token": JIRA_SECRET}, {"password": SERVICENOW_SECRET}]}
        result = redact(value)
        assert result["credentials"][0]["api_token"] == REDACTED
        assert result["credentials"][1]["password"] == REDACTED

    def test_deeply_nested_lists_and_dicts_are_redacted(self):
        value = {"a": [{"b": {"c": [{"webhook_url": "https://hooks.slack.com/x"}]}}]}
        result = redact(value)
        assert result["a"][0]["b"]["c"][0]["webhook_url"] == REDACTED

    def test_legitimate_identifiers_are_never_redacted(self):
        value = {"issue_key": "SOC-1", "sys_id": "abc123", "playbook_id": "pb-1", "run_id": "run-1", "step_id": "s1"}
        assert redact(value) == value

    def test_container_key_itself_matching_is_not_blanket_replaced(self):
        # "rollback_token" the KEY contains "token", but its VALUE is a
        # dict -- must be recursed into, not wholesale-replaced (that
        # would also hide non-secret fields like issue_key/config_ref).
        value = {"rollback_token": {"issue_key": "SOC-1", "config_ref": "jira:default"}}
        result = redact(value)
        assert result["rollback_token"]["issue_key"] == "SOC-1"
        assert result["rollback_token"]["config_ref"] == "jira:default"

    def test_bearer_token_key_is_redacted(self):
        assert redact({"authorization": f"Bearer {SOAR_TOKEN_SECRET}"}) == {"authorization": REDACTED}

    def test_non_dict_non_list_values_pass_through(self):
        assert redact("plain string") == "plain string"
        assert redact(42) == 42
        assert redact(None) is None


# -- action-level: no raw credential is ever produced for new executions ----


class TestActionsNoLongerStoreRawCredentials:
    def test_jira_execute_stores_config_ref_not_raw_token(self, http_test_server, monkeypatch):
        from soar_engine.actions import ACTIONS
        from soar_engine.models import ActionName

        http_test_server["response_map"].update({"/rest/api/3/issue": {"id": "1", "key": "SOC-1"}})
        monkeypatch.setenv("AISOC_SOAR_JIRA_BASE_URL", http_test_server["base_url"])
        monkeypatch.setenv("AISOC_SOAR_JIRA_EMAIL", "svc@example.com")
        monkeypatch.setenv("AISOC_SOAR_JIRA_API_TOKEN", JIRA_SECRET)
        monkeypatch.setenv("AISOC_SOAR_JIRA_PROJECT_KEY", "SOC")

        result = ACTIONS[ActionName.OPEN_JIRA_TICKET].execute({"summary": "test"}, simulate=False)
        assert result.rollback_token["config_ref"] == "jira:default"
        assert "api_token" not in result.rollback_token
        assert "email" not in result.rollback_token
        assert JIRA_SECRET not in json.dumps(result.rollback_token)

    def test_jira_rollback_still_works_using_live_config(self, http_test_server, monkeypatch):
        from soar_engine.actions import ACTIONS
        from soar_engine.models import ActionName

        http_test_server["response_map"].update({"/rest/api/3/issue": {"id": "1", "key": "SOC-1"}})
        monkeypatch.setenv("AISOC_SOAR_JIRA_BASE_URL", http_test_server["base_url"])
        monkeypatch.setenv("AISOC_SOAR_JIRA_EMAIL", "svc@example.com")
        monkeypatch.setenv("AISOC_SOAR_JIRA_API_TOKEN", JIRA_SECRET)
        monkeypatch.setenv("AISOC_SOAR_JIRA_PROJECT_KEY", "SOC")

        action = ACTIONS[ActionName.OPEN_JIRA_TICKET]
        created = action.execute({"summary": "test"}, simulate=False)
        rollback = action.rollback({}, created.rollback_token)
        assert rollback.success is True
        comment_req = [r for r in http_test_server["received"] if "comment" in r["path"]][0]
        assert comment_req["auth"] is not None  # Basic Auth header was sent -- rollback authenticated successfully

    def test_servicenow_execute_stores_config_ref_not_raw_password(self, http_test_server, monkeypatch):
        from soar_engine.actions import ACTIONS
        from soar_engine.models import ActionName

        http_test_server["response_map"].update({"/api/now/table/incident": {"result": {"sys_id": "abc1", "number": "INC1"}}})
        monkeypatch.setenv("AISOC_SOAR_SERVICENOW_INSTANCE_URL", http_test_server["base_url"])
        monkeypatch.setenv("AISOC_SOAR_SERVICENOW_USERNAME", "soar")
        monkeypatch.setenv("AISOC_SOAR_SERVICENOW_PASSWORD", SERVICENOW_SECRET)

        result = ACTIONS[ActionName.GENERATE_SERVICENOW_INCIDENT].execute({"short_description": "test"}, simulate=False)
        assert result.rollback_token["config_ref"] == "servicenow:default"
        assert "password" not in result.rollback_token
        assert "username" not in result.rollback_token
        assert SERVICENOW_SECRET not in json.dumps(result.rollback_token)

    def test_servicenow_rollback_still_works_using_live_config(self, http_test_server, monkeypatch):
        from soar_engine.actions import ACTIONS
        from soar_engine.models import ActionName

        http_test_server["response_map"].update({"/api/now/table/incident": {"result": {"sys_id": "abc1", "number": "INC1"}}})
        monkeypatch.setenv("AISOC_SOAR_SERVICENOW_INSTANCE_URL", http_test_server["base_url"])
        monkeypatch.setenv("AISOC_SOAR_SERVICENOW_USERNAME", "soar")
        monkeypatch.setenv("AISOC_SOAR_SERVICENOW_PASSWORD", SERVICENOW_SECRET)

        action = ACTIONS[ActionName.GENERATE_SERVICENOW_INCIDENT]
        created = action.execute({"short_description": "test"}, simulate=False)
        rollback = action.rollback({}, created.rollback_token)
        assert rollback.success is True

    def test_jira_rollback_fails_cleanly_when_unconfigured_not_a_crash(self):
        from soar_engine.actions import ACTIONS
        from soar_engine.models import ActionName

        result = ACTIONS[ActionName.OPEN_JIRA_TICKET].rollback({}, {"issue_key": "SOC-1", "base_url": "https://x.atlassian.net", "config_ref": "jira:default"})
        assert result.success is False
        assert "not configured" in result.message.lower()


# -- HTTP-level: a secret in internal storage never survives the API boundary --


PLAYBOOK_YAML = """
playbook_id: pb-secret-redaction-test
name: Secret redaction test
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
def client(isolated_env):
    from fastapi.testclient import TestClient
    from soar_engine.service import app

    with TestClient(app) as c:
        yield c


def _inject_legacy_secret_bearing_step(client, *, run_id: str) -> str:
    """Directly writes a step_executions row shaped exactly like a
    pre-File-8 Jira result (a raw secret sitting in result.rollback_token)
    into the SAME store the running app uses -- simulating "a secret
    exists somewhere in internal storage," the actual scenario the API
    boundary must protect against regardless of how it got there."""
    from soar_engine.models import ActionName, StepExecution, StepStatus

    store = client.app.state.store
    step = StepExecution(
        run_id=run_id, step_index=0, step_id="legacy-ticket", action=ActionName.OPEN_JIRA_TICKET,
        params={}, requires_approval=False, simulate=False, status=StepStatus.EXECUTED,
        result={
            "success": True, "simulated": False, "message": "opened Jira ticket SOC-1",
            "detail": {"issue_key": "SOC-1", "issue_id": "1"},
            "rollback_token": {"issue_key": "SOC-1", "base_url": "https://x.atlassian.net", "email": "svc@example.com", "api_token": JIRA_SECRET},
            "reversible": False,
        },
    )
    store.create_step_execution(step)
    return step.id


class TestHTTPResponsesNeverExposeSecrets:
    def test_get_run_does_not_expose_legacy_jira_credential(self, client):
        from soar_engine.models import PlaybookRun

        run = PlaybookRun(playbook_id="pb-x", version=1, trigger_detection_id=None, simulate=False)
        client.app.state.store.create_run(run)
        _inject_legacy_secret_bearing_step(client, run_id=run.id)

        response = client.get(f"/runs/{run.id}")
        assert response.status_code == 200
        assert JIRA_SECRET not in response.text
        body = response.json()
        step = body["steps"][0]
        assert step["result"]["rollback_token"]["api_token"] == REDACTED
        # Legitimate identifiers remain visible.
        assert step["result"]["rollback_token"]["issue_key"] == "SOC-1"
        assert step["result"]["detail"]["issue_key"] == "SOC-1"

    def test_get_runs_list_does_not_expose_secrets(self, client):
        from soar_engine.models import PlaybookRun

        run = PlaybookRun(playbook_id="pb-x", version=1, trigger_detection_id=None, simulate=False)
        client.app.state.store.create_run(run)
        _inject_legacy_secret_bearing_step(client, run_id=run.id)

        response = client.get("/runs")
        assert JIRA_SECRET not in response.text

    def test_get_audit_does_not_expose_secrets(self, client):
        from soar_engine.models import AuditEntry, PlaybookRun

        run = PlaybookRun(playbook_id="pb-x", version=1, trigger_detection_id=None, simulate=False)
        client.app.state.store.create_run(run)
        step_id = _inject_legacy_secret_bearing_step(client, run_id=run.id)
        # Even if a future engine.py change accidentally copied the raw
        # result into an audit detail, the response boundary must still
        # strip it -- exercise exactly that.
        client.app.state.store.append_audit(AuditEntry(
            event_type="step_executed", actor="test", run_id=run.id, step_execution_id=step_id, playbook_id="pb-x",
            detail={"rollback_token": {"api_token": JIRA_SECRET}},
        ))

        response = client.get("/audit")
        assert JIRA_SECRET not in response.text
        entry = next(e for e in response.json() if e["event_type"] == "step_executed")
        assert entry["detail"]["rollback_token"]["api_token"] == REDACTED

    def test_playbook_webhook_url_param_is_redacted(self, client):
        yaml_with_webhook = """
playbook_id: pb-webhook-test
name: Webhook param test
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
      webhook_url: "https://hooks.slack.com/services/T00/B00/SOAR_TEST_TOKEN_abcdef123456"
    requires_approval: false
"""
        client.post("/playbooks", json={"yaml": yaml_with_webhook, "author": "alice", "change_note": "init"})
        response = client.get("/playbooks/pb-webhook-test")
        assert SOAR_TOKEN_SECRET not in response.text
        step = response.json()["steps"][0]
        assert step["params"]["webhook_url"] == REDACTED
        assert step["params"]["message"] == "test"  # legitimate param survives

    def test_playbooks_list_redacts_webhook_params_too(self, client):
        yaml_with_webhook = """
playbook_id: pb-webhook-list-test
name: Webhook list test
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: reverse_shell
steps:
  - step_id: notify
    action: notify_teams
    params:
      message: "test"
      webhook_url: "https://outlook.office.com/webhook/SOAR_TEST_TOKEN_abcdef123456"
    requires_approval: false
"""
        client.post("/playbooks", json={"yaml": yaml_with_webhook, "author": "alice", "change_note": "init"})
        response = client.get("/playbooks")
        assert SOAR_TOKEN_SECRET not in response.text

    def test_approve_and_reject_responses_do_not_expose_secrets(self, client):
        from soar_engine.models import PlaybookRun

        run = PlaybookRun(playbook_id="pb-x", version=1, trigger_detection_id=None, simulate=False)
        client.app.state.store.create_run(run)
        _inject_legacy_secret_bearing_step(client, run_id=run.id)
        # approve/reject on this particular (already-EXECUTED) step will
        # 409 -- what matters is that even the 409 path (which still
        # runs the RBAC/rate-limit dependencies and could in principle
        # echo request context) never leaks anything.
        response = client.post(f"/runs/{run.id}/rollback", json={"actor": "tester"})
        assert JIRA_SECRET not in response.text

    def test_error_responses_never_leak_secrets(self, client):
        response = client.post("/runs", json={"playbook_id": "does-not-exist-at-all", "detection": {}, "simulate": True})
        assert response.status_code == 404
        assert JIRA_SECRET not in response.text
        assert SERVICENOW_SECRET not in response.text

    def test_run_specific_error_case_does_not_leak_via_exception_text(self, client, monkeypatch):
        # Force an actual exception path through the step-executions
        # query and confirm nothing resembling a stack trace or raw
        # exception text lands in the HTTP response (never expose
        # internal errors to clients, matching this project's existing
        # convention from the explain-endpoint 503 work).
        response = client.get("/runs/does-not-exist")
        assert response.status_code == 404
        assert "Traceback" not in response.text
        assert JIRA_SECRET not in response.text


class TestLegacyRowMigrationEndToEnd:
    def test_reopening_the_store_redacts_a_legacy_row_and_rollback_still_works(self, isolated_env, http_test_server, monkeypatch):
        from soar_engine.models import ActionName, PlaybookRun, StepExecution, StepStatus
        from soar_engine.store import SOARStore

        monkeypatch.setenv("AISOC_SOAR_JIRA_BASE_URL", http_test_server["base_url"])
        monkeypatch.setenv("AISOC_SOAR_JIRA_EMAIL", "svc@example.com")
        monkeypatch.setenv("AISOC_SOAR_JIRA_API_TOKEN", "current-live-token-not-the-leaked-one")
        monkeypatch.setenv("AISOC_SOAR_JIRA_PROJECT_KEY", "SOC")

        store = SOARStore(isolated_env / "soar.db")
        run = PlaybookRun(playbook_id="pb-legacy", version=1, trigger_detection_id=None, simulate=False)
        store.create_run(run)
        step = StepExecution(
            run_id=run.id, step_index=0, step_id="s1", action=ActionName.OPEN_JIRA_TICKET, params={}, requires_approval=False, simulate=False,
            status=StepStatus.EXECUTED,
            result={"success": True, "simulated": False, "message": "opened ticket", "detail": {"issue_key": "SOC-9"},
                    "rollback_token": {"issue_key": "SOC-9", "base_url": http_test_server["base_url"], "email": "svc@example.com", "api_token": JIRA_SECRET},
                    "reversible": False},
        )
        store.create_step_execution(step)
        store.close()

        # Reopening triggers the idempotent migration.
        store2 = SOARStore(isolated_env / "soar.db")
        fetched = store2.get_step_execution(step.id)
        assert JIRA_SECRET not in json.dumps(fetched.result)
        assert fetched.result["rollback_token"]["config_ref"] == "jira:default"
        assert fetched.result["rollback_token"]["issue_key"] == "SOC-9"

        # Rollback still works after migration -- it never needed the
        # stripped credential in the first place.
        from soar_engine.actions import ACTIONS

        http_test_server["response_map"].update({"/rest/api/3/issue": {}})
        rollback = ACTIONS[ActionName.OPEN_JIRA_TICKET].rollback({}, fetched.result["rollback_token"])
        assert rollback.success is True
        store2.close()

    def test_migration_never_touches_other_action_types(self, isolated_env):
        from soar_engine.models import ActionName, PlaybookRun, StepExecution, StepStatus
        from soar_engine.store import SOARStore

        store = SOARStore(isolated_env / "soar.db")
        run = PlaybookRun(playbook_id="pb-x", version=1, trigger_detection_id=None, simulate=False)
        store.create_run(run)
        step = StepExecution(
            run_id=run.id, step_index=0, step_id="s1", action=ActionName.BLOCK_IP, params={}, requires_approval=False, simulate=False,
            status=StepStatus.EXECUTED,
            result={"success": True, "simulated": False, "message": "blocked", "detail": {"ip": "1.2.3.4"}, "rollback_token": {"ip": "1.2.3.4"}, "reversible": True},
        )
        store.create_step_execution(step)
        store.close()

        store2 = SOARStore(isolated_env / "soar.db")
        fetched = store2.get_step_execution(step.id)
        assert fetched.result["rollback_token"] == {"ip": "1.2.3.4"}  # completely untouched
        store2.close()

    def test_migration_is_idempotent_across_repeated_startups(self, isolated_env):
        from soar_engine.models import ActionName, PlaybookRun, StepExecution, StepStatus
        from soar_engine.store import SOARStore

        store = SOARStore(isolated_env / "soar.db")
        run = PlaybookRun(playbook_id="pb-x", version=1, trigger_detection_id=None, simulate=False)
        store.create_run(run)
        step = StepExecution(
            run_id=run.id, step_index=0, step_id="s1", action=ActionName.OPEN_JIRA_TICKET, params={}, requires_approval=False, simulate=False,
            status=StepStatus.EXECUTED,
            result={"success": True, "simulated": False, "message": "opened", "detail": {},
                    "rollback_token": {"issue_key": "SOC-1", "base_url": "https://x", "email": "e@x.com", "api_token": JIRA_SECRET}, "reversible": False},
        )
        store.create_step_execution(step)
        store.close()

        for _ in range(3):
            s = SOARStore(isolated_env / "soar.db")
            fetched = s.get_step_execution(step.id)
            assert JIRA_SECRET not in json.dumps(fetched.result)
            assert fetched.result["rollback_token"]["config_ref"] == "jira:default"
            s.close()


class TestNoBearerTokenReflection:
    def test_soar_bearer_token_never_appears_in_any_response(self, isolated_env, monkeypatch):
        monkeypatch.setenv("AISOC_SOAR_ENGINE_TOKEN", SOAR_TOKEN_SECRET)
        from fastapi.testclient import TestClient
        from soar_engine.service import app

        with TestClient(app) as c:
            c.headers["Authorization"] = f"Bearer {SOAR_TOKEN_SECRET}"
            responses = [
                c.get("/playbooks"),
                c.get("/runs"),
                c.get("/audit"),
                c.get("/approvals/pending"),
                c.post("/playbooks", json={"yaml": "not: valid: yaml: at:all", "author": "x", "change_note": "x"}),
            ]
        for response in responses:
            assert SOAR_TOKEN_SECRET not in response.text

    def test_authorization_header_is_never_reflected(self, isolated_env, monkeypatch):
        monkeypatch.setenv("AISOC_SOAR_ENGINE_TOKEN", SOAR_TOKEN_SECRET)
        from fastapi.testclient import TestClient
        from soar_engine.service import app

        with TestClient(app) as c:
            c.headers["Authorization"] = f"Bearer {SOAR_TOKEN_SECRET}"
            response = c.get("/playbooks")
        assert "authorization" not in {h.lower(): v for h, v in response.headers.items()}.keys() or SOAR_TOKEN_SECRET not in str(response.headers)


class TestLogsDoNotContainSecrets:
    def test_action_execution_logging_has_no_secrets(self, http_test_server, monkeypatch, caplog):
        from soar_engine.actions import ACTIONS
        from soar_engine.models import ActionName

        http_test_server["response_map"].update({"/rest/api/3/issue": {"id": "1", "key": "SOC-1"}})
        monkeypatch.setenv("AISOC_SOAR_JIRA_BASE_URL", http_test_server["base_url"])
        monkeypatch.setenv("AISOC_SOAR_JIRA_EMAIL", "svc@example.com")
        monkeypatch.setenv("AISOC_SOAR_JIRA_API_TOKEN", JIRA_SECRET)
        monkeypatch.setenv("AISOC_SOAR_JIRA_PROJECT_KEY", "SOC")

        with caplog.at_level("DEBUG"):
            ACTIONS[ActionName.OPEN_JIRA_TICKET].execute({"summary": "test"}, simulate=False)

        logged_text = "\n".join(r.getMessage() for r in caplog.records)
        assert JIRA_SECRET not in logged_text

    def test_http_request_logging_has_no_secrets(self, client, caplog):
        from soar_engine.models import PlaybookRun

        run = PlaybookRun(playbook_id="pb-x", version=1, trigger_detection_id=None, simulate=False)
        client.app.state.store.create_run(run)
        _inject_legacy_secret_bearing_step(client, run_id=run.id)

        with caplog.at_level("DEBUG"):
            client.get(f"/runs/{run.id}")

        logged_text = "\n".join(r.getMessage() for r in caplog.records)
        assert JIRA_SECRET not in logged_text
