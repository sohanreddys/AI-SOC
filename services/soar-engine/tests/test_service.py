import json
import time

import pytest

VALID_YAML = """
playbook_id: block-and-notify
name: Block malicious IP and notify SOC
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: reverse_shell
steps:
  - step_id: block
    action: block_ip
    params:
      ip: "{{detection.host}}"
    requires_approval: false
  - step_id: notify
    action: notify_slack
    params:
      message: "Blocked {{detection.host}}"
    requires_approval: false
"""

APPROVAL_YAML = """
playbook_id: pb-approve-test
name: Approval test
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: persistence
steps:
  - step_id: block
    action: block_ip
    params:
      ip: "1.2.3.4"
    requires_approval: true
"""


@pytest.fixture
def client(isolated_env):
    from fastapi.testclient import TestClient
    from soar_engine.service import app

    with TestClient(app) as c:
        yield c


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200


def test_playbook_crud_and_versioning(client):
    response = client.post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
    assert response.status_code == 200
    assert response.json()["version"] == 1

    assert len(client.get("/playbooks").json()) == 1

    playbook = client.get("/playbooks/block-and-notify").json()
    assert len(playbook["steps"]) == 2

    response = client.post("/playbooks", json={"yaml": "name: no id", "author": "alice", "change_note": "x"})
    assert response.status_code == 422


def test_trigger_run_via_api(client):
    client.post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
    detection = {"detection_id": "det-api-1", "category": "reverse_shell", "severity": "critical", "host": "wksta-9"}

    response = client.post("/runs", json={"playbook_id": "block-and-notify", "detection": detection, "simulate": True})
    assert response.status_code == 200
    run = response.json()
    assert run["status"] == "completed"

    run_detail = client.get(f"/runs/{run['id']}").json()
    assert [s["status"] for s in run_detail["steps"]] == ["simulated", "simulated"]
    assert len(client.get("/audit", params={"run_id": run["id"]}).json()) > 0


def test_enable_disable_via_api(client):
    client.post("/playbooks", json={"yaml": VALID_YAML, "author": "alice", "change_note": "init"})
    response = client.post("/playbooks/block-and-notify/disable", json={"actor": "alice"})
    assert response.status_code == 200
    assert len(client.get("/playbooks", params={"status": "disabled"}).json()) == 1


def test_approval_pending_reject_via_api(client):
    client.post("/playbooks", json={"yaml": APPROVAL_YAML, "author": "alice", "change_note": "init"})
    detection = {"detection_id": "det-approve-1", "category": "persistence", "severity": "high"}
    run = client.post("/runs", json={"playbook_id": "pb-approve-test", "detection": detection, "simulate": False}).json()
    assert run["status"] == "waiting_approval"

    pending = client.get("/approvals/pending").json()
    assert len(pending) == 1
    step_execution_id = pending[0]["step_execution_id"]

    response = client.post(f"/steps/{step_execution_id}/reject", json={"actor": "bob", "reason": "not now"})
    assert response.json()["status"] == "rejected"
    assert client.get(f"/runs/{run['id']}").json()["status"] == "rejected"

    # deciding on an already-decided step is a 409, not a 500
    response = client.post(f"/steps/{step_execution_id}/approve", json={"actor": "x"})
    assert response.status_code == 409


def test_real_file_tail_auto_triggers_playbook(isolated_env, client):
    detections_file = isolated_env / "detections.jsonl"
    detections_file.touch()  # must exist (even empty) before the background tailer's first open

    yaml_text = """
playbook_id: pb-auto-trigger
name: Auto trigger test
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: malware_behavior
steps:
  - step_id: notify
    action: notify_slack
    params:
      message: "auto-triggered for {{detection.host}}"
    requires_approval: false
"""
    client.post("/playbooks", json={"yaml": yaml_text, "author": "alice", "change_note": "init"})
    time.sleep(0.7)  # let the background tail thread open the (empty) file and seek to EOF first

    with open(detections_file, "a") as f:
        f.write(json.dumps({"detection_id": "det-auto-1", "category": "malware_behavior", "severity": "high", "host": "wksta-3"}) + "\n")

    # File 16: poll until the run reaches a TERMINAL status, not just
    # until the row exists. create_run() commits the row (status
    # "running") before advance_run() has executed a single step --
    # a poll that breaks on "any row" rather than "a finished row" races
    # the engine's own step-execution/audit-write work and intermittently
    # observed "running" here even though the run always genuinely
    # completes moments later (confirmed via 20+ isolated + full-suite
    # reproductions: len(runs)==1 and trigger_detection_id always matched,
    # only ever the status assertion failed, with status=="running" every
    # time) -- a test timing assumption, not a production defect.
    _TERMINAL_STATUSES = {"completed", "failed", "rejected"}
    deadline = time.time() + 5
    runs = []
    while time.time() < deadline:
        runs = client.get("/runs", params={"playbook_id": "pb-auto-trigger"}).json()
        if runs and runs[0]["status"] in _TERMINAL_STATUSES:
            break
        time.sleep(0.1)

    assert len(runs) == 1
    assert runs[0]["trigger_detection_id"] == "det-auto-1"
    assert runs[0]["status"] == "completed"
