from soar_engine.actions import ACTIONS
from soar_engine.models import ActionName

SLACK = ACTIONS[ActionName.NOTIFY_SLACK]
TEAMS = ACTIONS[ActionName.NOTIFY_TEAMS]


def test_slack_simulate_mode():
    result = SLACK.execute({"message": "test"}, simulate=True)
    assert result.success and result.simulated
    assert result.detail["configured"] is False


def test_slack_unconfigured_real_mode_honestly_fails():
    result = SLACK.execute({"message": "test"}, simulate=False)
    assert result.success is False
    assert "no Slack webhook URL configured" in result.message


def test_slack_real_http_delivery(http_test_server):
    result = SLACK.execute({"message": "critical: reverse shell detected on wksta-1", "webhook_url": http_test_server["base_url"]}, simulate=False)
    assert result.success is True
    assert len(http_test_server["received"]) == 1
    assert "reverse shell detected" in http_test_server["received"][0]["body"]["text"]


def test_slack_mrkdwn_injection_escaping(http_test_server):
    SLACK.execute({"message": "<!channel> click <https://evil.example/|here>", "webhook_url": http_test_server["base_url"]}, simulate=False)
    text = http_test_server["received"][0]["body"]["text"]
    assert "<!channel>" not in text
    assert "&lt;!channel&gt;" in text


def test_slack_rollback_posts_correction(http_test_server):
    result = SLACK.rollback({"message": "original alert", "webhook_url": http_test_server["base_url"]}, None)
    assert result.success is True
    assert "Correction" in http_test_server["received"][0]["body"]["text"]


def test_teams_real_message_card_delivery(http_test_server):
    result = TEAMS.execute({"message": "incident escalated", "webhook_url": http_test_server["base_url"]}, simulate=False)
    assert result.success is True
    body = http_test_server["received"][0]["body"]
    assert body["@type"] == "MessageCard"
    assert body["text"] == "incident escalated"


def test_teams_unconfigured_honestly_fails():
    result = TEAMS.execute({"message": "x"}, simulate=False)
    assert result.success is False
    assert "no Teams webhook URL configured" in result.message
