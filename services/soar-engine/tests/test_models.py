from soar_engine.models import (
    ActionName,
    Playbook,
    PlaybookStatus,
    PlaybookStep,
    REVERSIBILITY,
    Reversibility,
    TriggerCondition,
)


def test_nine_actions_defined():
    assert len(ActionName) == 9


def test_reversibility_covers_every_action():
    assert set(REVERSIBILITY.keys()) == set(ActionName)


def test_kill_process_is_irreversible():
    assert REVERSIBILITY[ActionName.KILL_PROCESS] == Reversibility.IRREVERSIBLE


def test_notify_and_ticket_actions_are_best_effort():
    for action in (ActionName.NOTIFY_SLACK, ActionName.NOTIFY_TEAMS, ActionName.OPEN_JIRA_TICKET, ActionName.GENERATE_SERVICENOW_INCIDENT):
        assert REVERSIBILITY[action] == Reversibility.BEST_EFFORT


def test_destructive_actions_are_reversible():
    for action in (ActionName.ISOLATE_ENDPOINT, ActionName.BLOCK_IP, ActionName.DISABLE_ACCOUNT, ActionName.QUARANTINE_FILE):
        assert REVERSIBILITY[action] == Reversibility.REVERSIBLE


def test_playbook_construction():
    step = PlaybookStep(step_id="s1", action=ActionName.BLOCK_IP, params={"ip": "1.2.3.4"}, requires_approval=True)
    cond = TriggerCondition(field="severity", operator=">=", value="high")
    pb = Playbook(playbook_id="pb1", name="test", description="d", trigger_match="all", conditions=(cond,), steps=(step,), version=1)
    assert pb.status == PlaybookStatus.ENABLED
    assert pb.steps[0].requires_approval is True
