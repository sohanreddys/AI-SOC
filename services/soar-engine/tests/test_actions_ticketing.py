from soar_engine.actions import ACTIONS
from soar_engine.models import ActionName

JIRA = ACTIONS[ActionName.OPEN_JIRA_TICKET]
SNOW = ACTIONS[ActionName.GENERATE_SERVICENOW_INCIDENT]


def test_jira_simulate_and_unconfigured():
    sim = JIRA.execute({"summary": "test"}, simulate=True)
    assert sim.success and sim.simulated and sim.detail["configured"] is False

    real = JIRA.execute({"summary": "test"}, simulate=False)
    assert real.success is False
    assert "not configured" in real.message


def test_jira_real_create_and_comment_rollback(http_test_server, monkeypatch):
    http_test_server["response_map"].update({"/rest/api/3/issue": {"id": "10001", "key": "SOC-42", "self": "x"}})
    monkeypatch.setenv("AISOC_SOAR_JIRA_BASE_URL", http_test_server["base_url"])
    monkeypatch.setenv("AISOC_SOAR_JIRA_EMAIL", "soar@example.com")
    monkeypatch.setenv("AISOC_SOAR_JIRA_API_TOKEN", "token123")
    monkeypatch.setenv("AISOC_SOAR_JIRA_PROJECT_KEY", "SOC")

    result = JIRA.execute({"summary": "Reverse shell on wksta-1", "description": "detected via behavior engine"}, simulate=False)
    assert result.success is True
    assert result.detail["issue_key"] == "SOC-42"
    create_req = http_test_server["received"][0]
    assert create_req["body"]["fields"]["project"]["key"] == "SOC"
    assert create_req["body"]["fields"]["description"]["type"] == "doc"  # real ADF shape

    rollback = JIRA.rollback({}, result.rollback_token)
    assert rollback.success is True
    comment_req = http_test_server["received"][1]
    assert "/issue/SOC-42/comment" in comment_req["path"]


def test_servicenow_simulate_and_unconfigured():
    sim = SNOW.execute({"short_description": "test"}, simulate=True)
    assert sim.success and sim.simulated and sim.detail["configured"] is False

    real = SNOW.execute({"short_description": "test"}, simulate=False)
    assert real.success is False
    assert "not configured" in real.message


def test_servicenow_real_create_and_resolve_rollback(http_test_server, monkeypatch):
    http_test_server["response_map"].update({"/api/now/table/incident": {"result": {"sys_id": "abc123", "number": "INC0010042"}}})
    monkeypatch.setenv("AISOC_SOAR_SERVICENOW_INSTANCE_URL", http_test_server["base_url"])
    monkeypatch.setenv("AISOC_SOAR_SERVICENOW_USERNAME", "soar")
    monkeypatch.setenv("AISOC_SOAR_SERVICENOW_PASSWORD", "pw")

    result = SNOW.execute({"short_description": "Reverse shell on wksta-1", "urgency": 1}, simulate=False)
    assert result.success is True
    assert result.detail["number"] == "INC0010042"

    rollback = SNOW.rollback({}, result.rollback_token)
    assert rollback.success is True
    patch_req = [r for r in http_test_server["received"] if r["method"] == "PATCH"][0]
    assert patch_req["body"]["state"] == "6"
