import time

from soar_engine.models import ActionName, Playbook, PlaybookStep, RunStatus, StepStatus, TriggerCondition

DETECTION = {"detection_id": "det-1", "category": "reverse_shell", "severity": "critical", "host": "wksta-7", "user": "bob", "risk_score": 90}


def test_simulate_run_with_templating_auto_completes(store, engine):
    step = PlaybookStep(step_id="notify", action=ActionName.NOTIFY_SLACK, params={"message": "Detected {{detection.category}} on {{detection.host}}"}, requires_approval=False)
    pb = Playbook(playbook_id="pb-notify", name="Notify only", description="d", trigger_match="all", conditions=(TriggerCondition("severity", ">=", "high"),), steps=(step,), version=0)
    saved = store.save_playbook(pb, source_yaml="x", author="alice", change_note="init")

    run = engine.start_run(saved, detection=DETECTION, simulate=True, actor="test")
    assert run.status == RunStatus.COMPLETED

    steps = store.list_step_executions(run.id)
    assert steps[0].status == StepStatus.SIMULATED
    assert "Detected reverse_shell on wksta-7" in steps[0].result["message"]


def test_find_matching_playbooks(store, engine):
    step = PlaybookStep(step_id="notify", action=ActionName.NOTIFY_SLACK, params={"message": "x"}, requires_approval=False)
    pb = Playbook(playbook_id="pb-notify", name="Notify only", description="d", trigger_match="all", conditions=(TriggerCondition("severity", ">=", "high"),), steps=(step,), version=0)
    store.save_playbook(pb, source_yaml="x", author="alice", change_note="init")

    matches = engine.find_matching_playbooks(DETECTION)
    assert any(p.playbook_id == "pb-notify" for p in matches)

    no_match = engine.find_matching_playbooks(dict(DETECTION, severity="low"))
    assert not any(p.playbook_id == "pb-notify" for p in no_match)


def _approval_playbook(store):
    step_q = PlaybookStep(step_id="q1", action=ActionName.QUARANTINE_FILE, params={"path": ""}, requires_approval=False)
    step_block = PlaybookStep(step_id="b1", action=ActionName.BLOCK_IP, params={"ip": "203.0.113.9"}, requires_approval=True)
    pb = Playbook(playbook_id="pb-approval", name="approval test", description="d", trigger_match="all", conditions=(TriggerCondition("category", "==", "reverse_shell"),), steps=(step_q, step_block), version=0)
    return store.save_playbook(pb, source_yaml="x", author="alice", change_note="init")


def test_approval_reject_path(store, engine):
    saved = _approval_playbook(store)
    run = engine.start_run(saved, detection=DETECTION, simulate=False, actor="test")
    assert run.status == RunStatus.WAITING_APPROVAL

    steps = store.list_step_executions(run.id)
    q_step, b_step = steps[0], steps[1]
    assert q_step.status == StepStatus.FAILED  # missing 'path' -- real, honest failure, doesn't block the approval step from pausing
    assert b_step.status == StepStatus.AWAITING_APPROVAL
    assert len(store.list_pending_approvals()) == 1

    rejected = engine.reject_step(b_step.id, actor="alice", reason="too risky")
    assert rejected.status == StepStatus.REJECTED
    assert store.get_run(run.id)["status"] == "rejected"

    events = [a["event_type"] for a in store.list_audit(run_id=run.id)]
    assert "step_rejected" in events and "run_rejected" in events


def test_approval_approve_path(store, engine):
    saved = _approval_playbook(store)
    run = engine.start_run(saved, detection=DETECTION, simulate=False, actor="test")
    b_step = store.list_step_executions(run.id)[1]

    approved = engine.approve_step(b_step.id, actor="bob", reason="confirmed malicious")
    # real block_ip execution honestly fails without root privilege in this test environment
    assert approved.status == StepStatus.FAILED
    assert store.get_run(run.id)["status"] == "failed"


def test_approval_expiry_fails_safe(store):
    from soar_engine.engine import PlaybookEngine
    fast_engine = PlaybookEngine(store, approval_timeout_seconds=0.2)
    saved = _approval_playbook(store)
    run = fast_engine.start_run(saved, detection=DETECTION, simulate=False, actor="test")

    time.sleep(0.3)
    expired_count = fast_engine.expire_stale_approvals(actor="engine")
    assert expired_count >= 1
    assert store.get_run(run.id)["status"] == "expired"

    b_step = [s for s in store.list_step_executions(run.id) if s.step_id == "b1"][0]
    assert b_step.status == StepStatus.EXPIRED


def test_decide_on_step_not_awaiting_approval_raises(store, engine):
    saved = _approval_playbook(store)
    run = engine.start_run(saved, detection=DETECTION, simulate=False, actor="test")
    q_step = store.list_step_executions(run.id)[0]  # already FAILED, not awaiting approval
    import pytest
    with pytest.raises(ValueError):
        engine.approve_step(q_step.id, actor="x")


def test_rollback_run_real_quarantine_and_restore(store, engine, isolated_env):
    test_file = isolated_env / "bad.exe"
    test_file.write_text("malicious payload (not really)")
    step = PlaybookStep(step_id="q1", action=ActionName.QUARANTINE_FILE, params={"path": str(test_file), "quarantine_dir": str(isolated_env / "quarantine")}, requires_approval=False)
    pb = Playbook(playbook_id="pb-quarantine", name="quarantine test", description="d", trigger_match="all", conditions=(TriggerCondition("category", "==", "malware_behavior"),), steps=(step,), version=0)
    saved = store.save_playbook(pb, source_yaml="x", author="alice", change_note="init")

    detection = {"detection_id": "det-3", "category": "malware_behavior", "severity": "high"}
    run = engine.start_run(saved, detection=detection, simulate=False, actor="test")
    assert run.status == RunStatus.COMPLETED
    assert not test_file.exists()

    results = engine.rollback_run(run.id, actor="alice")
    assert len(results) == 1 and results[0]["success"] is True
    assert test_file.exists()
    assert test_file.read_text() == "malicious payload (not really)"

    final_step = store.list_step_executions(run.id)[0]
    assert final_step.status == StepStatus.ROLLED_BACK
