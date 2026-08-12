"""File 12: nested detection-template resolution.

Covers engine.py's `_resolve_template_path`/`_resolve_params` directly
(deterministic path-traversal behavior: flat, nested, multi-level,
missing/None/non-dict intermediates, malformed/unsupported syntax,
multiple templates, nested param structures), the two corrected sample
playbooks, and end-to-end proof (via the real PlaybookEngine, always
simulate=True or left paused at approval -- never a real destructive
action) that kill_process/quarantine_file receive the correct resolved
value, with no regression in approval gating or audit behavior.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from soar_engine.bootstrap import bootstrap
from soar_engine.engine import _resolve_params, _resolve_template_path
from soar_engine.models import ActionName, Playbook, PlaybookStatus, PlaybookStep, TriggerCondition

REAL_PLAYBOOKS_DIR = Path(__file__).resolve().parents[1] / "playbooks"

NESTED_DETECTION = {
    "detection_id": "det-1",
    "host": "wksta-7",
    "title": "privilege escalation",
    "process": {"pid": 4321, "name": "evil.exe", "ppid": 100, "exe": "/tmp/evil.exe", "cmdline": "evil.exe --run"},
}


class TestResolveTemplatePathUnit:
    """Deterministic behavior of the traversal primitive itself."""

    def test_flat_field(self):
        assert _resolve_template_path(NESTED_DETECTION, "host") == "wksta-7"

    def test_one_level_nested_field(self):
        assert _resolve_template_path(NESTED_DETECTION, "process.pid") == 4321

    def test_multi_level_traversal(self):
        detection = {"a": {"b": {"c": "deep-value"}}}
        assert _resolve_template_path(detection, "a.b.c") == "deep-value"

    def test_missing_leaf_field(self):
        assert _resolve_template_path(NESTED_DETECTION, "process.nonexistent") is None

    def test_missing_intermediate_field(self):
        assert _resolve_template_path(NESTED_DETECTION, "nonexistent.pid") is None

    def test_none_value_at_leaf(self):
        detection = {"process": {"pid": None}}
        assert _resolve_template_path(detection, "process.pid") is None

    def test_none_intermediate(self):
        detection = {"process": None}
        assert _resolve_template_path(detection, "process.pid") is None

    def test_non_dictionary_intermediate_value(self):
        # "process" is a plain string here, not a dict -- traversal must
        # fail safely (return None), never raise, never attempt
        # attribute access on the string.
        detection = {"process": "not-a-dict"}
        assert _resolve_template_path(detection, "process.pid") is None

    def test_non_dictionary_intermediate_mid_path(self):
        detection = {"a": {"b": 42}}  # "b" is an int, path goes one level deeper anyway
        assert _resolve_template_path(detection, "a.b.c") is None

    def test_list_intermediate_is_not_traversable(self):
        # Lists are deliberately unsupported (no index syntax) -- a list
        # value encountered mid-path must fail safe, not raise.
        detection = {"items": [1, 2, 3]}
        assert _resolve_template_path(detection, "items.0") is None

    def test_top_level_value_not_a_dict_at_all(self):
        assert _resolve_template_path({"x": 1}, "x.y") is None


class TestTemplateRegexSyntax:
    """What the regex itself matches/rejects -- unsupported syntax must
    never match at all, leaving the literal text untouched by
    construction (fail safe without needing special-case handling)."""

    def test_flat_template_matches(self):
        resolved = _resolve_params({"m": "{{detection.host}}"}, NESTED_DETECTION)
        assert resolved["m"] == "wksta-7"

    def test_nested_template_matches(self):
        resolved = _resolve_params({"m": "{{detection.process.pid}}"}, NESTED_DETECTION)
        assert resolved["m"] == "4321"

    def test_malformed_template_trailing_dot_is_left_literal(self):
        raw = "{{detection.process.}}"
        resolved = _resolve_params({"m": raw}, NESTED_DETECTION)
        assert resolved["m"] == raw  # never matched, never substituted, never raised

    def test_malformed_template_double_dot_is_left_literal(self):
        raw = "{{detection.process..pid}}"
        resolved = _resolve_params({"m": raw}, NESTED_DETECTION)
        assert resolved["m"] == raw

    def test_unsupported_bracket_index_syntax_is_left_literal(self):
        raw = "{{detection.process[0]}}"
        resolved = _resolve_params({"m": raw}, NESTED_DETECTION)
        assert resolved["m"] == raw

    def test_unresolvable_but_syntactically_valid_path_is_left_literal(self):
        raw = "{{detection.process.does_not_exist}}"
        resolved = _resolve_params({"m": raw}, NESTED_DETECTION)
        assert resolved["m"] == raw

    def test_bare_nested_object_reference_stringifies_the_dict(self):
        # Not a bug: a single-segment reference to a field that holds a
        # nested dict still resolves to that dict, stringified -- the
        # fix is opt-in deeper traversal via dots, not a change to what
        # a bare reference means.
        resolved = _resolve_params({"m": "{{detection.process}}"}, NESTED_DETECTION)
        assert resolved["m"] == str(NESTED_DETECTION["process"])


class TestMultipleTemplatesAndNestedParams:
    def test_multiple_templates_in_one_string(self):
        resolved = _resolve_params(
            {"message": "pid={{detection.process.pid}} name={{detection.process.name}} host={{detection.host}}"},
            NESTED_DETECTION,
        )
        assert resolved["message"] == "pid=4321 name=evil.exe host=wksta-7"

    def test_nested_dict_param_value_is_resolved(self):
        resolved = _resolve_params({"extra": {"pid": "{{detection.process.pid}}", "static": "unchanged"}}, NESTED_DETECTION)
        assert resolved["extra"] == {"pid": "4321", "static": "unchanged"}

    def test_nested_list_param_value_is_resolved(self):
        resolved = _resolve_params({"tags": ["{{detection.process.name}}", "static-tag"]}, NESTED_DETECTION)
        assert resolved["tags"] == ["evil.exe", "static-tag"]

    def test_deeply_nested_param_structure_is_resolved(self):
        resolved = _resolve_params({"a": {"b": [{"c": "{{detection.process.exe}}"}]}}, NESTED_DETECTION)
        assert resolved["a"]["b"][0]["c"] == "/tmp/evil.exe"

    def test_non_string_non_container_params_pass_through_unchanged(self):
        resolved = _resolve_params({"n": 42, "flag": True, "nothing": None}, NESTED_DETECTION)
        assert resolved == {"n": 42, "flag": True, "nothing": None}


class TestExistingFlatTemplateRegression:
    """Every field _resolve_params already supported before File 12
    must resolve identically."""

    def test_detection_id(self):
        assert _resolve_params({"m": "{{detection.detection_id}}"}, NESTED_DETECTION)["m"] == "det-1"

    def test_host(self):
        assert _resolve_params({"m": "{{detection.host}}"}, NESTED_DETECTION)["m"] == "wksta-7"

    def test_title(self):
        assert _resolve_params({"m": "{{detection.title}}"}, NESTED_DETECTION)["m"] == "privilege escalation"

    def test_unrecognized_flat_field_is_left_literal(self):
        raw = "{{detection.source_ip}}"
        resolved = _resolve_params({"m": raw}, NESTED_DETECTION)
        assert resolved["m"] == raw  # not present on this detection -- unresolved, exactly as before

    def test_no_detection_leaves_params_untouched(self):
        params = {"m": "{{detection.host}}"}
        assert _resolve_params(params, None) == params
        assert _resolve_params(params, {}) == params


class TestKillProcessReceivesCorrectResolvedValue:
    def test_simulated_run_resolves_pid_and_name_from_nested_process(self, store, engine):
        step = PlaybookStep(step_id="kill", action=ActionName.KILL_PROCESS, params={"pid": "{{detection.process.pid}}", "process_name": "{{detection.process.name}}"}, requires_approval=True)
        pb = Playbook(playbook_id="pb-kill-nested", name="kill nested test", description="d", trigger_match="all", conditions=(TriggerCondition("category", "==", "privilege_escalation"),), steps=(step,), version=0)
        saved = store.save_playbook(pb, source_yaml="x", author="tester", change_note="init")

        detection = {**NESTED_DETECTION, "category": "privilege_escalation"}
        # simulate=True -- never a real os.kill(), and simulate mode
        # bypasses the approval gate entirely (existing, pre-File-12
        # engine.py behavior: `if step.requires_approval and not step.
        # simulate`), so this executes (simulated) immediately.
        run = engine.start_run(saved, detection=detection, simulate=True, actor="tester")

        step_exec = store.list_step_executions(run.id)[0]
        assert step_exec.params["pid"] == "4321"
        assert step_exec.params["process_name"] == "evil.exe"
        assert step_exec.status.value == "simulated"
        assert step_exec.result["success"] is True
        assert step_exec.result["detail"]["pid"] == 4321  # int(raw_pid) succeeded -- proves it wasn't a stringified dict
        assert step_exec.result["detail"]["process_name"] == "evil.exe"


class TestQuarantineFileReceivesCorrectResolvedValue:
    def test_simulated_run_resolves_path_from_nested_process_exe(self, store, engine):
        step = PlaybookStep(step_id="q", action=ActionName.QUARANTINE_FILE, params={"path": "{{detection.process.exe}}"}, requires_approval=False)
        pb = Playbook(playbook_id="pb-quarantine-nested", name="quarantine nested test", description="d", trigger_match="all", conditions=(TriggerCondition("category", "==", "malware_behavior"),), steps=(step,), version=0)
        saved = store.save_playbook(pb, source_yaml="x", author="tester", change_note="init")

        detection = {**NESTED_DETECTION, "category": "malware_behavior"}
        run = engine.start_run(saved, detection=detection, simulate=True, actor="tester")

        step_exec = store.list_step_executions(run.id)[0]
        assert step_exec.params["path"] == "/tmp/evil.exe"
        assert step_exec.status.value == "simulated"
        assert step_exec.result["success"] is True
        assert step_exec.result["detail"]["path"] == "/tmp/evil.exe"


class TestNoRegressionInApprovalGating:
    def test_non_simulated_run_still_pauses_for_approval_with_nested_template(self, store, engine):
        # simulate=False this time -- proves a nested-path template
        # doesn't accidentally bypass approval gating for a real run.
        # Never approved in this test, so kill_process's real os.kill()
        # never executes.
        step = PlaybookStep(step_id="kill", action=ActionName.KILL_PROCESS, params={"pid": "{{detection.process.pid}}"}, requires_approval=True)
        pb = Playbook(playbook_id="pb-kill-approval-gate", name="approval gate test", description="d", trigger_match="all", conditions=(TriggerCondition("category", "==", "privilege_escalation"),), steps=(step,), version=0)
        saved = store.save_playbook(pb, source_yaml="x", author="tester", change_note="init")

        detection = {**NESTED_DETECTION, "category": "privilege_escalation"}
        run = engine.start_run(saved, detection=detection, simulate=False, actor="tester")

        assert run.status.value == "waiting_approval"
        step_exec = store.list_step_executions(run.id)[0]
        assert step_exec.status.value == "awaiting_approval"
        # The param was still resolved correctly even though the step
        # is paused -- resolution happens at start_run time, before the
        # approval gate is even evaluated.
        assert step_exec.params["pid"] == "4321"


class TestNoRegressionInAuditBehavior:
    def test_run_and_step_audit_events_still_fire_with_nested_templates(self, store, engine):
        step = PlaybookStep(step_id="kill", action=ActionName.KILL_PROCESS, params={"pid": "{{detection.process.pid}}"}, requires_approval=True)
        pb = Playbook(playbook_id="pb-kill-audit", name="audit test", description="d", trigger_match="all", conditions=(TriggerCondition("category", "==", "privilege_escalation"),), steps=(step,), version=0)
        saved = store.save_playbook(pb, source_yaml="x", author="tester", change_note="init")

        detection = {**NESTED_DETECTION, "category": "privilege_escalation"}
        run = engine.start_run(saved, detection=detection, simulate=True, actor="tester")

        events = store.list_audit(run_id=run.id)
        event_types = {e["event_type"] for e in events}
        assert "run_started" in event_types
        assert "step_started" in event_types
        assert any(t.startswith("run_") and t != "run_started" for t in event_types)  # a closing run_* status event
        # The resolved pid (4321) legitimately appears in the step's own
        # audit message ("...SIGKILL to pid 4321") -- that's a plain,
        # non-secret value an investigator needs to see, not something
        # File 8/9's redaction guarantee (credential-shaped KEYS like
        # token/password/secret) has any opinion on. What must never
        # appear is a credential-shaped field name/value, which this
        # step's params never had in the first place.
        for e in events:
            detail_text = str(e.get("detail", {})).lower()
            for fragment in ("token", "password", "secret", "api_key", "webhook_url", "credential", "authorization"):
                assert fragment not in detail_text


class TestSamplePlaybooksStillValid:
    def test_all_five_sample_playbooks_still_parse_and_validate(self):
        from soar_engine.playbook_yaml import parse_playbook_yaml

        yaml_files = sorted(REAL_PLAYBOOKS_DIR.glob("*.yaml"))
        assert len(yaml_files) == 5
        for path in yaml_files:
            pb = parse_playbook_yaml(path.read_text())
            assert pb.playbook_id
            assert pb.steps

    def test_corrected_templates_use_the_fields_each_action_actually_needs(self):
        from soar_engine.playbook_yaml import parse_playbook_yaml

        privesc = parse_playbook_yaml((REAL_PLAYBOOKS_DIR / "privilege_escalation_response.yaml").read_text())
        kill_step = next(s for s in privesc.steps if s.action == ActionName.KILL_PROCESS)
        assert kill_step.params["pid"] == "{{detection.process.pid}}"
        assert kill_step.params["process_name"] == "{{detection.process.name}}"

        quarantine = parse_playbook_yaml((REAL_PLAYBOOKS_DIR / "quarantine_malware_file.yaml").read_text())
        q_step = next(s for s in quarantine.steps if s.action == ActionName.QUARANTINE_FILE)
        assert q_step.params["path"] == "{{detection.process.exe}}"

    def test_kill_process_approval_gate_unchanged_by_the_template_fix(self):
        from soar_engine.playbook_yaml import parse_playbook_yaml

        privesc = parse_playbook_yaml((REAL_PLAYBOOKS_DIR / "privilege_escalation_response.yaml").read_text())
        kill_step = next(s for s in privesc.steps if s.action == ActionName.KILL_PROCESS)
        assert kill_step.requires_approval is True

        quarantine = parse_playbook_yaml((REAL_PLAYBOOKS_DIR / "quarantine_malware_file.yaml").read_text())
        q_step = next(s for s in quarantine.steps if s.action == ActionName.QUARANTINE_FILE)
        assert q_step.requires_approval is False  # unchanged: still the one no-gate action, by design


class TestBootstrapStillSeedsCorrectlyAfterTheFix:
    def test_bootstrap_seeds_all_five_disabled(self, store):
        summary = bootstrap(store, playbooks_dir=REAL_PLAYBOOKS_DIR)
        assert len(summary["seeded"]) == 5
        assert summary["failed"] == []
        assert summary["rejected_sensitive"] == []
        for row in summary["seeded"]:
            pb = store.get_playbook(row["playbook_id"])
            assert pb.status == PlaybookStatus.DISABLED

    def test_bootstrap_does_not_execute_any_action(self, store):
        bootstrap(store, playbooks_dir=REAL_PLAYBOOKS_DIR)
        assert store.list_runs() == []
