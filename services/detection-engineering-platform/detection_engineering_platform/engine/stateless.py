"""Stateless executor: SIGMA and CUSTOM rules, one event in, match or no
match, no memory of anything else. The simplest executor in the platform
by design -- every stateful type below builds on top of what this one
already proves works (condition evaluation against a real event)."""

from __future__ import annotations

from typing import Any

from ..condition_eval import evaluate_condition
from ..models import Detection, Rule


def evaluate_stateless_rule(rule: Rule, event: dict[str, Any]) -> Detection | None:
    if rule.condition is None:
        raise ValueError(f"rule {rule.rule_id!r} has no compiled condition -- is it really stateless?")

    if not evaluate_condition(event, rule.condition, rule.selections):
        return None

    entity = {"host": str(event.get("host"))} if event.get("host") else {}
    event_id = str(event.get("event_id", ""))
    return Detection(
        rule_id=rule.rule_id,
        rule_version=rule.version,
        rule_type=rule.rule_type,
        title=rule.title,
        level=rule.level,
        entity=entity,
        matched_event_ids=(event_id,) if event_id else (),
        evidence_summary=f"{rule.title}: single event matched ({event.get('event_type', 'unknown')})",
        mitre_mapping=rule.mitre_mapping,
        timestamp=_event_timestamp(event),
    )


def _event_timestamp(event: dict[str, Any]) -> float:
    from .base import event_epoch

    return event_epoch(event)
