"""File 11: SOAR bootstrap / initial sample-playbook seeding.

Covers discovery, parsing/validation reuse, persistence semantics,
idempotency, the "existing playbooks always win" hard requirement,
security (no secrets seeded, no runs/actions), failure handling
(per-file vs. store-level), audit, and real startup wiring.
"""

from __future__ import annotations

import json as jsonlib

import pytest

from soar_engine.auth import SYSTEM_SOAR_BOOTSTRAP_PRINCIPAL
from soar_engine.bootstrap import bootstrap
from soar_engine.models import PlaybookStatus


def _write(dir_, name: str, content: str):
    path = dir_ / name
    path.write_text(content)
    return path


VALID_A = """
playbook_id: pb-a
name: Playbook A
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
    requires_approval: true
"""

VALID_B = """
playbook_id: pb-b
name: Playbook B
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: malware_behavior
steps:
  - step_id: notify
    action: notify_slack
    params:
      message: "hi"
    requires_approval: false
"""

VALID_C = """
playbook_id: pb-c
name: Playbook C
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: persistence
steps:
  - step_id: kill
    action: kill_process
    params:
      pid: "{{detection.process}}"
    requires_approval: true
"""

MALFORMED_UNKNOWN_ACTION = """
playbook_id: pb-bad
name: Bad playbook
steps:
  - step_id: s1
    action: nuke_everything
"""

MALFORMED_MISSING_ID = """
name: missing id
steps:
  - step_id: s1
    action: block_ip
"""

MALFORMED_BAD_YAML_SYNTAX = "playbook_id: [unterminated"

SENSITIVE_API_TOKEN = """
playbook_id: pb-secret
name: Playbook with a secret
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: credential_attack
steps:
  - step_id: ticket
    action: open_jira_ticket
    params:
      summary: "x"
      api_token: "JIRA_BOOTSTRAP_SECRET_TEST_123"
    requires_approval: false
"""

SENSITIVE_NESTED_WEBHOOK = """
playbook_id: pb-secret-nested
name: Playbook with a nested secret
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: reverse_shell
steps:
  - step_id: notify
    action: notify_slack
    params:
      message: "x"
      extra:
        webhook_url: "https://hooks.slack.com/services/BOOTSTRAP_SECRET_TEST_456"
    requires_approval: false
"""

EXPLICIT_ENABLED_STATUS = """
playbook_id: pb-explicit-enabled
name: Explicitly enabled sample
status: enabled
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: port_scanning
steps:
  - step_id: notify
    action: notify_slack
    params:
      message: "x"
    requires_approval: false
"""


class TestDiscovery:
    def test_discovers_all_real_sample_playbooks(self, store):
        from pathlib import Path

        real_dir = Path(__file__).resolve().parents[1] / "playbooks"
        summary = bootstrap(store, playbooks_dir=real_dir)
        seeded_ids = {row["playbook_id"] for row in summary["seeded"]}
        assert seeded_ids == {
            "block-scanner-ip", "credential-attack-response", "isolate-compromised-host",
            "privilege-escalation-response", "quarantine-malware-file",
        }
        assert summary["failed"] == []
        assert summary["rejected_sensitive"] == []

    def test_deterministic_ordering(self, store, tmp_path):
        _write(tmp_path, "zzz.yaml", VALID_C.replace("pb-c", "pb-z"))
        _write(tmp_path, "aaa.yaml", VALID_A)
        _write(tmp_path, "mmm.yaml", VALID_B.replace("pb-b", "pb-m"))
        summary = bootstrap(store, playbooks_dir=tmp_path)
        files = [row["file"] for row in summary["seeded"]]
        assert files == sorted(files)
        assert files == ["aaa.yaml", "mmm.yaml", "zzz.yaml"]

    def test_missing_playbooks_directory_is_a_harmless_noop(self, store, tmp_path):
        summary = bootstrap(store, playbooks_dir=tmp_path / "does-not-exist")
        assert summary == {"seeded": [], "skipped_existing": [], "rejected_sensitive": [], "failed": []}


class TestParsing:
    def test_valid_yaml_loads(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        summary = bootstrap(store, playbooks_dir=tmp_path)
        assert len(summary["seeded"]) == 1
        assert summary["seeded"][0]["playbook_id"] == "pb-a"

    def test_malformed_yaml_is_reported(self, store, tmp_path):
        _write(tmp_path, "bad.yaml", MALFORMED_BAD_YAML_SYNTAX)
        summary = bootstrap(store, playbooks_dir=tmp_path)
        assert len(summary["failed"]) == 1
        assert summary["failed"][0]["file"] == "bad.yaml"
        assert "error" in summary["failed"][0]

    def test_malformed_yaml_does_not_prevent_other_playbooks(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        _write(tmp_path, "b_bad.yaml", MALFORMED_BAD_YAML_SYNTAX)
        _write(tmp_path, "c.yaml", VALID_B)
        summary = bootstrap(store, playbooks_dir=tmp_path)
        seeded_ids = {row["playbook_id"] for row in summary["seeded"]}
        assert seeded_ids == {"pb-a", "pb-b"}
        assert len(summary["failed"]) == 1
        assert summary["failed"][0]["file"] == "b_bad.yaml"


class TestValidation:
    def test_uses_existing_parser_validator_for_unknown_action(self, store, tmp_path):
        _write(tmp_path, "bad.yaml", MALFORMED_UNKNOWN_ACTION)
        summary = bootstrap(store, playbooks_dir=tmp_path)
        assert summary["seeded"] == []
        assert len(summary["failed"]) == 1
        assert "PlaybookYAMLError" in summary["failed"][0]["error"]

    def test_invalid_schema_missing_playbook_id_is_rejected(self, store, tmp_path):
        _write(tmp_path, "bad.yaml", MALFORMED_MISSING_ID)
        summary = bootstrap(store, playbooks_dir=tmp_path)
        assert summary["seeded"] == []
        assert len(summary["failed"]) == 1


class TestPersistence:
    def test_new_playbook_is_inserted(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        bootstrap(store, playbooks_dir=tmp_path)
        assert store.get_playbook("pb-a") is not None

    def test_seeded_playbook_starts_disabled(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        bootstrap(store, playbooks_dir=tmp_path)
        pb = store.get_playbook("pb-a")
        assert pb.status == PlaybookStatus.DISABLED

    def test_disabled_even_when_sample_yaml_explicitly_says_enabled(self, store, tmp_path):
        # Bootstrap must not trust the sample's own `status:` field --
        # parse_playbook_yaml defaults to ENABLED when absent, and here
        # it's explicitly "enabled" -- both must still land DISABLED.
        _write(tmp_path, "a.yaml", EXPLICIT_ENABLED_STATUS)
        bootstrap(store, playbooks_dir=tmp_path)
        pb = store.get_playbook("pb-explicit-enabled")
        assert pb.status == PlaybookStatus.DISABLED

    def test_correct_version_is_created(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        bootstrap(store, playbooks_dir=tmp_path)
        pb = store.get_playbook("pb-a")
        assert pb.version == 1
        assert len(store.list_playbook_versions("pb-a")) == 1

    def test_audit_event_identifies_bootstrap_system_actor(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        bootstrap(store, playbooks_dir=tmp_path)
        events = store.list_audit(playbook_id="pb-a")
        assert events
        assert any(e["actor"] == SYSTEM_SOAR_BOOTSTRAP_PRINCIPAL for e in events)


class TestIdempotency:
    def test_second_bootstrap_creates_no_duplicates(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        bootstrap(store, playbooks_dir=tmp_path)
        before = len(store.list_playbooks())
        summary2 = bootstrap(store, playbooks_dir=tmp_path)
        after = len(store.list_playbooks())
        assert before == after == 1
        assert summary2["seeded"] == []
        assert len(summary2["skipped_existing"]) == 1

    def test_second_bootstrap_creates_no_extra_versions(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        bootstrap(store, playbooks_dir=tmp_path)
        bootstrap(store, playbooks_dir=tmp_path)
        bootstrap(store, playbooks_dir=tmp_path)
        assert len(store.list_playbook_versions("pb-a")) == 1

    def test_second_bootstrap_does_not_modify_an_enabled_playbook(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        bootstrap(store, playbooks_dir=tmp_path)
        store.set_playbook_status("pb-a", PlaybookStatus.ENABLED, actor="role:ADMIN")
        bootstrap(store, playbooks_dir=tmp_path)
        pb = store.get_playbook("pb-a")
        assert pb.status == PlaybookStatus.ENABLED  # bootstrap must not have reset it

    def test_second_bootstrap_does_not_overwrite_operator_modified_params(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        bootstrap(store, playbooks_dir=tmp_path)

        modified = store.get_playbook("pb-a")
        import dataclasses

        from soar_engine.models import PlaybookStep, ActionName

        changed = dataclasses.replace(
            modified,
            steps=(PlaybookStep(step_id="block", action=ActionName.BLOCK_IP, params={"ip": "OPERATOR_CHANGED_THIS"}, requires_approval=True),),
        )
        store.save_playbook(changed, source_yaml="operator-edited", author="role:ADMIN", change_note="operator edit")
        assert store.get_playbook("pb-a").version == 2

        bootstrap(store, playbooks_dir=tmp_path)

        final = store.get_playbook("pb-a")
        assert final.version == 2  # bootstrap did not create a new version
        assert final.steps[0].params["ip"] == "OPERATOR_CHANGED_THIS"


class TestSecurity:
    def test_secret_in_yaml_is_rejected_and_not_persisted(self, store, tmp_path):
        _write(tmp_path, "secret.yaml", SENSITIVE_API_TOKEN)
        summary = bootstrap(store, playbooks_dir=tmp_path)
        assert summary["seeded"] == []
        assert len(summary["rejected_sensitive"]) == 1
        assert summary["rejected_sensitive"][0]["playbook_id"] == "pb-secret"
        assert store.get_playbook("pb-secret") is None

    def test_nested_secret_in_yaml_is_also_rejected(self, store, tmp_path):
        _write(tmp_path, "secret.yaml", SENSITIVE_NESTED_WEBHOOK)
        summary = bootstrap(store, playbooks_dir=tmp_path)
        assert summary["seeded"] == []
        assert len(summary["rejected_sensitive"]) == 1
        assert store.get_playbook("pb-secret-nested") is None

    def test_no_raw_secret_survives_anywhere_if_present(self, store, tmp_path):
        _write(tmp_path, "secret.yaml", SENSITIVE_API_TOKEN)
        _write(tmp_path, "secret2.yaml", SENSITIVE_NESTED_WEBHOOK)
        bootstrap(store, playbooks_dir=tmp_path)
        raw_rows = jsonlib.dumps([dict(r) for r in store._conn.execute("SELECT * FROM audit_log").fetchall()])
        raw_versions = jsonlib.dumps([dict(r) for r in store._conn.execute("SELECT * FROM playbook_versions").fetchall()])
        assert "JIRA_BOOTSTRAP_SECRET_TEST_123" not in raw_rows
        assert "JIRA_BOOTSTRAP_SECRET_TEST_123" not in raw_versions
        assert "BOOTSTRAP_SECRET_TEST_456" not in raw_rows
        assert "BOOTSTRAP_SECRET_TEST_456" not in raw_versions

    def test_bootstrap_does_not_create_runs(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        _write(tmp_path, "b.yaml", VALID_B)
        bootstrap(store, playbooks_dir=tmp_path)
        assert store.list_runs() == []

    def test_bootstrap_does_not_execute_actions_or_touch_quarantine(self, store, tmp_path, isolated_env):
        # quarantine_file is the one action that runs without an
        # approval gate -- if bootstrap ever accidentally executed
        # actions, this is the one most likely to leave a visible,
        # real side effect (a file actually moved).
        quarantine_yaml = """
playbook_id: pb-quarantine
name: quarantine test
trigger_match: all
conditions:
  - field: category
    operator: "=="
    value: malware_behavior
steps:
  - step_id: q
    action: quarantine_file
    params:
      path: "/tmp/should-never-be-touched-by-bootstrap"
    requires_approval: false
"""
        _write(tmp_path, "q.yaml", quarantine_yaml)
        bootstrap(store, playbooks_dir=tmp_path)
        quarantine_dir = isolated_env / "quarantine"
        assert not quarantine_dir.exists() or list(quarantine_dir.iterdir()) == []

    def test_destructive_actions_are_only_stored_as_definitions(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)  # block_ip, requires_approval
        bootstrap(store, playbooks_dir=tmp_path)
        pb = store.get_playbook("pb-a")
        assert pb.status == PlaybookStatus.DISABLED
        assert pb.steps[0].action.value == "block_ip"
        assert store.list_runs() == []


class TestFailureHandling:
    def test_one_malformed_playbook_does_not_abort_valid_ones(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        _write(tmp_path, "bad.yaml", MALFORMED_UNKNOWN_ACTION)
        _write(tmp_path, "c.yaml", VALID_B)
        summary = bootstrap(store, playbooks_dir=tmp_path)
        assert len(summary["seeded"]) == 2
        assert len(summary["failed"]) == 1

    def test_store_failure_propagates_rather_than_being_swallowed(self, store, tmp_path, monkeypatch):
        _write(tmp_path, "a.yaml", VALID_A)

        def _broken_save(*args, **kwargs):
            raise RuntimeError("simulated catastrophic store failure")

        monkeypatch.setattr(store, "save_playbook", _broken_save)
        with pytest.raises(RuntimeError, match="simulated catastrophic store failure"):
            bootstrap(store, playbooks_dir=tmp_path)


class TestAuditContent:
    def test_bootstrap_actor_is_system_prefixed(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        bootstrap(store, playbooks_dir=tmp_path)
        events = store.list_audit(playbook_id="pb-a")
        bootstrap_events = [e for e in events if e["actor"] == SYSTEM_SOAR_BOOTSTRAP_PRINCIPAL]
        assert bootstrap_events
        for e in bootstrap_events:
            assert e["actor"].startswith("system:")

    def test_bootstrap_actor_never_looks_like_a_human_role(self, store, tmp_path):
        _write(tmp_path, "a.yaml", VALID_A)
        bootstrap(store, playbooks_dir=tmp_path)
        events = store.list_audit(playbook_id="pb-a")
        for e in events:
            assert not e["actor"].startswith("role:")
            assert e["actor"] != "admin"
            assert e["actor"] != "alice"

    def test_bootstrap_audit_detail_carries_no_yaml_content(self, store, tmp_path):
        # save_playbook()'s own audit detail is {"version":..,
        # "change_note":..} only -- never params/source_yaml -- so even
        # a seeded (non-rejected) playbook's audit trail has no
        # structural way to carry a secret through this event.
        _write(tmp_path, "a.yaml", VALID_A)
        bootstrap(store, playbooks_dir=tmp_path)
        events = [e for e in store.list_audit(playbook_id="pb-a") if e["actor"] == SYSTEM_SOAR_BOOTSTRAP_PRINCIPAL]
        assert events
        for e in events:
            assert set(e["detail"].keys()) <= {"version", "change_note"}


class TestStartupIntegration:
    @pytest.fixture
    def client(self, isolated_env, monkeypatch):
        from pathlib import Path

        from fastapi.testclient import TestClient
        from soar_engine.service import app

        # These tests specifically want real bootstrap behavior against
        # the real shipped samples -- override isolated_env's own
        # (deliberately empty) AISOC_SOAR_SAMPLE_PLAYBOOKS_DIR back to
        # the real playbooks/ directory.
        real_dir = Path(__file__).resolve().parents[1] / "playbooks"
        monkeypatch.setenv("AISOC_SOAR_SAMPLE_PLAYBOOKS_DIR", str(real_dir))
        with TestClient(app) as c:
            yield c

    def test_bootstrap_executes_during_real_soar_startup(self, client):
        store = client.app.state.store
        playbooks = store.list_playbooks()
        assert len(playbooks) == 5
        assert all(p["status"] == "disabled" for p in playbooks)

    def test_startup_remains_healthy_after_bootstrap(self, client):
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"

    def test_no_runs_exist_merely_because_bootstrap_happened(self, client):
        store = client.app.state.store
        assert store.list_runs() == []

    def test_repeated_startup_remains_idempotent(self, isolated_env, monkeypatch):
        from pathlib import Path

        from fastapi.testclient import TestClient
        from soar_engine.service import app

        real_dir = Path(__file__).resolve().parents[1] / "playbooks"
        monkeypatch.setenv("AISOC_SOAR_SAMPLE_PLAYBOOKS_DIR", str(real_dir))
        with TestClient(app) as c1:
            count_1 = len(c1.app.state.store.list_playbooks())
        with TestClient(app) as c2:
            count_2 = len(c2.app.state.store.list_playbooks())
        assert count_1 == count_2 == 5


class TestNestedTemplateFinding:
    """File 11 found and documented a genuine defect here (see git
    history of this class) -- `privilege_escalation_response.yaml`/
    `quarantine_malware_file.yaml` referenced the un-navigable
    `{{detection.process}}` against a NESTED Detection.process dict
    (threat-detection-engine/detection/models.py), which the old
    flat-only template resolver could only stringify.

    File 12 fixed this: engine.py's `_TEMPLATE_RE`/`_resolve_template_
    path` now support dotted-path traversal
    (`{{detection.process.pid}}` etc. -- see tests/
    test_nested_templates.py for the full new-capability coverage), and
    both sample YAML files were corrected to use the actual field each
    action needs (`process.pid`/`process.name` for kill_process,
    `process.exe` for quarantine_file).

    What remains here is narrower and still true by design, not a bug:
    a single-segment `{{detection.process}}` (no further path) still
    resolves to the *whole* nested dict and gets stringified -- File 12
    only added the ability to go deeper via dotted paths, it did not
    change what a bare, non-dotted reference to an already-nested field
    does. This class now documents that specific, intentional boundary
    rather than the original (now-fixed) defect.
    """

    def test_bare_nested_field_reference_still_stringifies_the_whole_dict(self):
        from soar_engine.engine import _resolve_params

        detection = {"process": {"pid": 4321, "name": "evil.exe", "exe": "/tmp/evil.exe"}}
        resolved = _resolve_params({"path": "{{detection.process}}"}, detection)
        # A bare, single-segment reference to a field that happens to
        # hold a nested dict still stringifies it -- the fix is opt-in
        # dotted-path access (`{{detection.process.exe}}`), not a
        # change to what an un-dotted reference means.
        assert resolved["path"] != "/tmp/evil.exe"
        assert resolved["path"] == str(detection["process"])

    def test_dotted_path_now_resolves_the_correct_nested_field(self):
        from soar_engine.engine import _resolve_params

        detection = {"process": {"pid": 4321, "name": "evil.exe", "exe": "/tmp/evil.exe"}}
        resolved = _resolve_params({"path": "{{detection.process.exe}}", "pid": "{{detection.process.pid}}"}, detection)
        assert resolved["path"] == "/tmp/evil.exe"
        assert resolved["pid"] == "4321"

    def test_both_affected_sample_playbooks_still_parse_and_seed_with_corrected_templates(self, store):
        from pathlib import Path

        real_dir = Path(__file__).resolve().parents[1] / "playbooks"
        summary = bootstrap(store, playbooks_dir=real_dir)
        seeded_ids = {row["playbook_id"] for row in summary["seeded"]}
        assert "privilege-escalation-response" in seeded_ids
        assert "quarantine-malware-file" in seeded_ids

        privesc = store.get_playbook("privilege-escalation-response")
        kill_step = next(s for s in privesc.steps if s.action.value == "kill_process")
        assert kill_step.params["pid"] == "{{detection.process.pid}}"
        assert kill_step.params["process_name"] == "{{detection.process.name}}"

        quarantine = store.get_playbook("quarantine-malware-file")
        quarantine_step = next(s for s in quarantine.steps if s.action.value == "quarantine_file")
        assert quarantine_step.params["path"] == "{{detection.process.exe}}"
