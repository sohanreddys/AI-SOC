import pytest

from soar_engine.models import ActionName
from soar_engine.playbook_yaml import PlaybookYAMLError, parse_playbook_yaml

VALID_YAML = """
playbook_id: block-and-notify
name: Block malicious IP and notify SOC
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: reverse_shell
  - field: severity
    operator: ">="
    value: high
steps:
  - step_id: block
    action: block_ip
    params:
      ip: "{{detection.host}}"
    requires_approval: true
  - step_id: notify
    action: notify_slack
    params:
      message: "Blocked {{detection.host}}"
    requires_approval: false
"""


def test_parses_valid_playbook():
    pb = parse_playbook_yaml(VALID_YAML)
    assert pb.playbook_id == "block-and-notify"
    assert len(pb.steps) == 2
    assert pb.steps[0].action == ActionName.BLOCK_IP
    assert pb.steps[0].requires_approval is True
    assert pb.conditions[1].operator == ">="


def test_rejects_missing_playbook_id():
    with pytest.raises(PlaybookYAMLError):
        parse_playbook_yaml("name: missing id")


def test_rejects_unknown_action():
    with pytest.raises(PlaybookYAMLError):
        parse_playbook_yaml("playbook_id: x\nname: y\nsteps:\n  - step_id: s1\n    action: nuke_everything")


def test_rejects_empty_steps():
    with pytest.raises(PlaybookYAMLError):
        parse_playbook_yaml("playbook_id: x\nname: y\nsteps: []")


def test_rejects_bad_operator():
    with pytest.raises(PlaybookYAMLError):
        parse_playbook_yaml("playbook_id: x\nname: y\nconditions:\n  - field: severity\n    operator: BOGUS\n    value: high\nsteps:\n  - step_id: s1\n    action: kill_process")


def test_rejects_duplicate_step_ids():
    yaml_text = "playbook_id: x\nname: y\nsteps:\n  - step_id: s1\n    action: kill_process\n  - step_id: s1\n    action: block_ip"
    with pytest.raises(PlaybookYAMLError):
        parse_playbook_yaml(yaml_text)


def test_rejects_invalid_yaml_syntax():
    with pytest.raises(PlaybookYAMLError):
        parse_playbook_yaml("playbook_id: [unterminated")
