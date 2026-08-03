"""Parses a playbook authored as YAML into a `Playbook` -- the "custom
YAML rules" authoring format this service's playbooks use, matching
`detection-engineering-platform`'s own YAML-first rule authoring
convention (a different schema, since a playbook is steps/actions, not
a detection condition tree, but the same "rules are data" posture).

Real validation, not just a `yaml.safe_load()` pass-through: an unknown
action name, a missing `step_id`, or a malformed condition fails loudly
here with a specific message, rather than surfacing later as a cryptic
`KeyError` deep in the engine when the playbook actually runs.
"""

from __future__ import annotations

import yaml

from .models import ActionName, Playbook, PlaybookStatus, PlaybookStep, TriggerCondition

_VALID_TRIGGER_MATCH = ("all", "any")
_VALID_OPERATORS = {"==", "!=", ">", ">=", "<", "<=", "in", "not_in", "contains"}


class PlaybookYAMLError(ValueError):
    pass


def parse_playbook_yaml(source: str) -> Playbook:
    try:
        raw = yaml.safe_load(source)
    except yaml.YAMLError as exc:
        raise PlaybookYAMLError(f"invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise PlaybookYAMLError("playbook YAML must be a mapping at the top level")

    playbook_id = raw.get("playbook_id")
    name = raw.get("name")
    if not playbook_id or not isinstance(playbook_id, str):
        raise PlaybookYAMLError("playbook YAML requires a string 'playbook_id'")
    if not name or not isinstance(name, str):
        raise PlaybookYAMLError("playbook YAML requires a string 'name'")

    trigger_match = raw.get("trigger_match", "all")
    if trigger_match not in _VALID_TRIGGER_MATCH:
        raise PlaybookYAMLError(f"'trigger_match' must be one of {_VALID_TRIGGER_MATCH}, got {trigger_match!r}")

    conditions = []
    for c in raw.get("conditions", []) or []:
        missing = [k for k in ("field", "operator", "value") if k not in c]
        if missing:
            raise PlaybookYAMLError(f"condition missing {missing}: {c!r}")
        if c["operator"] not in _VALID_OPERATORS:
            raise PlaybookYAMLError(f"unsupported condition operator {c['operator']!r} (valid: {sorted(_VALID_OPERATORS)})")
        conditions.append(TriggerCondition(field=c["field"], operator=c["operator"], value=c["value"]))

    raw_steps = raw.get("steps", []) or []
    if not raw_steps:
        raise PlaybookYAMLError("playbook must have at least one step")
    steps = []
    seen_step_ids: set[str] = set()
    for s in raw_steps:
        if "step_id" not in s or "action" not in s:
            raise PlaybookYAMLError(f"step missing 'step_id' or 'action': {s!r}")
        if s["step_id"] in seen_step_ids:
            raise PlaybookYAMLError(f"duplicate step_id: {s['step_id']!r}")
        seen_step_ids.add(s["step_id"])
        try:
            action = ActionName(s["action"])
        except ValueError:
            raise PlaybookYAMLError(f"unknown action {s['action']!r}; must be one of {[a.value for a in ActionName]}") from None
        steps.append(PlaybookStep(
            step_id=s["step_id"], action=action, params=s.get("params", {}) or {},
            requires_approval=bool(s.get("requires_approval", False)), description=s.get("description", ""),
        ))

    status = PlaybookStatus(raw.get("status", "enabled"))
    return Playbook(
        playbook_id=playbook_id, name=name, description=raw.get("description", ""), trigger_match=trigger_match,
        conditions=tuple(conditions), steps=tuple(steps), version=0, status=status,
    )
