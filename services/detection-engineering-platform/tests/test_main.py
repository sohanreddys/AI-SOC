from __future__ import annotations

import json

import pytest

from detection_engineering_platform import main as main_module

_SIGMA_YAML = """
title: nc reverse shell
id: SIGMA-CLI-001
level: high
detection:
  selection: {process.name: nc, process.cmdline|contains: '-e'}
  condition: selection
"""


@pytest.fixture(autouse=True)
def _isolated_store(tmp_path, monkeypatch):
    monkeypatch.setenv("AISOC_DETECTION_PLATFORM_DB", str(tmp_path / "rules.db"))
    yield


def _run(capsys, argv):
    exit_code = main_module.main(argv)
    captured = capsys.readouterr()
    return exit_code, captured.out


def test_validate_command(tmp_path, capsys):
    rule_file = tmp_path / "rule.yml"
    rule_file.write_text(_SIGMA_YAML)
    code, out = _run(capsys, ["validate", str(rule_file)])
    assert code == 0
    assert "VALID" in out


def test_validate_command_reports_invalid(tmp_path, capsys):
    rule_file = tmp_path / "bad.yml"
    rule_file.write_text("detection: {selection: {a: 1}, condition: selection and undefined}\nid: X\ntitle: x\n")
    code, out = _run(capsys, ["validate", str(rule_file)])
    assert code == 1
    assert "INVALID" in out


def test_create_list_show_lifecycle(tmp_path, capsys):
    rule_file = tmp_path / "rule.yml"
    rule_file.write_text(_SIGMA_YAML)

    code, _ = _run(capsys, ["create", str(rule_file), "--author", "alice"])
    assert code == 0

    code, out = _run(capsys, ["list"])
    assert code == 0
    assert "SIGMA-CLI-001" in out

    code, out = _run(capsys, ["show", "SIGMA-CLI-001"])
    assert code == 0
    assert "nc reverse shell" in out


def test_create_duplicate_fails(tmp_path, capsys):
    rule_file = tmp_path / "rule.yml"
    rule_file.write_text(_SIGMA_YAML)
    _run(capsys, ["create", str(rule_file)])
    code, _ = _run(capsys, ["create", str(rule_file)])
    assert code == 1


def test_enable_disable_and_audit(tmp_path, capsys):
    rule_file = tmp_path / "rule.yml"
    rule_file.write_text(_SIGMA_YAML)
    _run(capsys, ["create", str(rule_file)])

    code, out = _run(capsys, ["disable", "SIGMA-CLI-001"])
    assert code == 0 and "disabled" in out

    code, out = _run(capsys, ["enable", "SIGMA-CLI-001"])
    assert code == 0 and "enabled" in out

    code, out = _run(capsys, ["audit"])
    assert code == 0
    assert "SIGMA-CLI-001" in out


def test_update_and_diff_and_rollback(tmp_path, capsys):
    rule_file = tmp_path / "rule.yml"
    rule_file.write_text(_SIGMA_YAML)
    _run(capsys, ["create", str(rule_file)])

    updated_file = tmp_path / "rule_v2.yml"
    updated_file.write_text(_SIGMA_YAML.replace("level: high", "level: critical"))
    code, out = _run(capsys, ["update", "SIGMA-CLI-001", str(updated_file)])
    assert code == 0 and "v2" in out

    code, out = _run(capsys, ["diff", "SIGMA-CLI-001", "1", "2"])
    assert code == 0
    assert "level: critical" in out

    code, out = _run(capsys, ["rollback", "SIGMA-CLI-001", "1"])
    assert code == 0 and "v3" in out


def test_test_command_against_fixture(tmp_path, capsys):
    rule_file = tmp_path / "rule.yml"
    rule_file.write_text(_SIGMA_YAML)
    fixture_file = tmp_path / "fixture.yml"
    fixture_file.write_text(
        "rule_id: SIGMA-CLI-001\ncases:\n  - name: fires\n"
        "    events:\n      - {event_type: process_start, host: h1, process: {name: nc, cmdline: [nc, -e, x]}}\n"
        "    expect: match\n"
    )
    code, out = _run(capsys, ["test", "--file", str(rule_file), str(fixture_file)])
    assert code == 0
    assert "1/1 passed" in out


def test_simulate_command_against_events_file(tmp_path, capsys):
    rule_file = tmp_path / "rule.yml"
    rule_file.write_text(_SIGMA_YAML)
    events_file = tmp_path / "events.jsonl"
    with open(events_file, "w") as fh:
        fh.write(json.dumps({"event_id": "e1", "host": "h1", "event_type": "process_start", "process": {"name": "nc", "cmdline": ["nc", "-e", "x"]}}) + "\n")
    code, out = _run(capsys, ["simulate", "--file", str(rule_file), str(events_file)])
    assert code == 0
    assert "detections: 1" in out


def test_run_command_against_enabled_rules(tmp_path, capsys):
    rule_file = tmp_path / "rule.yml"
    rule_file.write_text(_SIGMA_YAML)
    _run(capsys, ["create", str(rule_file)])

    events_file = tmp_path / "events.jsonl"
    with open(events_file, "w") as fh:
        fh.write(json.dumps({"event_id": "e1", "host": "h1", "event_type": "process_start", "process": {"name": "nc", "cmdline": ["nc", "-e", "x"]}}) + "\n")
    code, out = _run(capsys, ["run", str(events_file)])
    assert code == 0
    assert "1 detection(s)" in out
    assert "aggregated risk" in out
