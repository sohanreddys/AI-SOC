import time

from soar_engine.models import (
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


def _playbook(playbook_id="pb-block-ip"):
    step = PlaybookStep(step_id="s1", action=ActionName.BLOCK_IP, params={"ip": "{{detection.host}}"}, requires_approval=False)
    step2 = PlaybookStep(step_id="s2", action=ActionName.NOTIFY_SLACK, params={"message": "blocked"}, requires_approval=True)
    cond = TriggerCondition(field="category", operator="==", value="reverse_shell")
    return Playbook(playbook_id=playbook_id, name="Block malicious IP", description="d", trigger_match="all", conditions=(cond,), steps=(step, step2), version=0)


def test_playbook_versioning_create_update_rollback(store):
    saved = store.save_playbook(_playbook(), source_yaml="v1", author="alice", change_note="initial")
    assert saved.version == 1

    fetched = store.get_playbook("pb-block-ip")
    assert fetched.version == 1 and fetched.name == "Block malicious IP"

    pb_v2 = Playbook(playbook_id="pb-block-ip", name="Block malicious IP v2", description="d2", trigger_match="all", conditions=saved.conditions, steps=saved.steps[:1], version=0)
    saved2 = store.save_playbook(pb_v2, source_yaml="v2", author="bob", change_note="simplify")
    assert saved2.version == 2

    versions = store.list_playbook_versions("pb-block-ip")
    assert [v["version"] for v in versions] == [2, 1]

    rolled = store.rollback_playbook("pb-block-ip", to_version=1, author="carol")
    assert rolled.version == 3
    assert rolled.name == "Block malicious IP"  # v1's content, not v2's
    assert len(rolled.steps) == 2


def test_playbook_enable_disable(store):
    store.save_playbook(_playbook(), source_yaml="v1", author="alice", change_note="initial")
    store.set_playbook_status("pb-block-ip", PlaybookStatus.DISABLED, actor="alice")
    disabled = store.list_playbooks(status=PlaybookStatus.DISABLED)
    assert disabled[0]["playbook_id"] == "pb-block-ip"
    assert store.list_playbooks(status=PlaybookStatus.ENABLED) == []


def test_run_lifecycle(store):
    run = PlaybookRun(playbook_id="pb-block-ip", version=1, trigger_detection_id="det-abc", simulate=True)
    store.create_run(run)
    fetched = store.get_run(run.id)
    assert fetched["status"] == "running" and fetched["simulate"] == 1

    store.update_run_status(run.id, RunStatus.COMPLETED, completed_at=time.time())
    fetched2 = store.get_run(run.id)
    assert fetched2["status"] == "completed" and fetched2["completed_at"] is not None

    runs = store.list_runs(playbook_id="pb-block-ip")
    assert len(runs) == 1 and runs[0]["id"] == run.id


def test_step_execution_lifecycle(store):
    run = PlaybookRun(playbook_id="pb-block-ip", version=1, trigger_detection_id=None, simulate=False)
    store.create_run(run)
    step = StepExecution(run_id=run.id, step_index=0, step_id="s1", action=ActionName.BLOCK_IP, params={"ip": "1.2.3.4"}, requires_approval=True, simulate=False, status=StepStatus.AWAITING_APPROVAL)
    store.create_step_execution(step)

    fetched = store.get_step_execution(step.id)
    assert fetched.status == StepStatus.AWAITING_APPROVAL and fetched.action == ActionName.BLOCK_IP

    step.status = StepStatus.EXECUTED
    step.result = {"success": True, "message": "blocked"}
    store.update_step_execution(step)
    fetched2 = store.get_step_execution(step.id)
    assert fetched2.status == StepStatus.EXECUTED and fetched2.result == {"success": True, "message": "blocked"}
    assert len(store.list_step_executions(run.id)) == 1


def test_approval_workflow(store):
    run = PlaybookRun(playbook_id="pb-block-ip", version=1, trigger_detection_id=None, simulate=False)
    store.create_run(run)
    step = StepExecution(run_id=run.id, step_index=0, step_id="s1", action=ActionName.BLOCK_IP, params={}, requires_approval=True, simulate=False)
    store.create_step_execution(step)

    approval = ApprovalRequest(run_id=run.id, step_execution_id=step.id, expires_at=time.time() + 3600)
    store.create_approval_request(approval)
    assert len(store.list_pending_approvals()) == 1

    approval.status = ApprovalStatus.APPROVED
    approval.decided_by = "alice"
    approval.decided_at = time.time()
    store.update_approval_request(approval)
    assert store.list_pending_approvals() == []
    fetched = store.get_approval_request(approval.id)
    assert fetched.status == ApprovalStatus.APPROVED and fetched.decided_by == "alice"


def test_audit_log_append_and_frozen_dataclass_safety(store):
    """Regression test for a real bug live testing caught: `append_audit`
    used to try to mutate a fresh internally-constructed `AuditEntry`'s
    frozen `id`/`created_at` fields, raising `FrozenInstanceError`."""
    run = PlaybookRun(playbook_id="pb-block-ip", version=1, trigger_detection_id=None, simulate=False)
    store.create_run(run)
    store.append_audit(AuditEntry(event_type="run_started", actor="system", detail={"trigger": "det-abc"}, run_id=run.id, playbook_id="pb-block-ip"))
    store.append_audit(AuditEntry(event_type="step_approved", actor="alice", detail={"step_id": "s1"}, run_id=run.id, playbook_id="pb-block-ip"))

    audit = store.list_audit(run_id=run.id)
    assert len(audit) == 2
    assert len(store.list_audit(playbook_id="pb-block-ip")) == 2
