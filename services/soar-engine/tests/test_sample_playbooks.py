from pathlib import Path

from soar_engine.models import ActionName
from soar_engine.playbook_yaml import parse_playbook_yaml

PLAYBOOKS_DIR = Path(__file__).resolve().parents[1] / "playbooks"


def _all_sample_playbooks():
    return sorted(PLAYBOOKS_DIR.glob("*.yaml"))


def test_at_least_five_sample_playbooks_exist():
    assert len(_all_sample_playbooks()) >= 5


def test_every_sample_playbook_parses():
    for path in _all_sample_playbooks():
        pb = parse_playbook_yaml(path.read_text())
        assert pb.playbook_id
        assert len(pb.steps) >= 1
        assert len(pb.conditions) >= 1


def test_sample_playbooks_cover_all_nine_actions():
    seen = set()
    for path in _all_sample_playbooks():
        pb = parse_playbook_yaml(path.read_text())
        seen.update(s.action for s in pb.steps)
    assert seen == set(ActionName)


def test_kill_process_step_always_requires_approval():
    """kill_process is this platform's one irreversible action -- every
    sample playbook using it must gate it behind approval."""
    for path in _all_sample_playbooks():
        pb = parse_playbook_yaml(path.read_text())
        for step in pb.steps:
            if step.action == ActionName.KILL_PROCESS:
                assert step.requires_approval is True, f"{path.name}: kill_process step {step.step_id!r} must require approval"
