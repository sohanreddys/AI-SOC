"""Parses this platform's own YAML rule schema — a simpler stateless
`condition:` block for `CUSTOM` rules, and the type-specific specs for the
five stateful rule types (`THRESHOLD`/`CORRELATION`/`SEQUENCE`/`TEMPORAL`/
`BEHAVIORAL`) that Sigma's own format has no native equivalent for (Sigma
is fundamentally a single-event query language; multi-event correlation
was only added to the spec later, and covers less ground than the five
distinct stateful semantics this platform separates out — see `models.py`'s
own docstring for why those are kept as five types, not one).

Every schema below shares the same `field|modifier: value` condition
syntax `field_match_parser.py` defines, so an analyst who's learned one
rule type's condition block already knows all of them.
"""

from __future__ import annotations

from typing import Any

import yaml

from .field_match_parser import FieldMatchParseError, parse_field_map
from .models import DirectCondition, Level, Rule, RuleStatus, RuleType, Selection, SelectionRef

_STATEFUL_TYPES = {"threshold", "correlation", "sequence", "temporal", "behavioral"}


class CustomParseError(ValueError):
    pass


def parse_custom_rule(source_yaml: str, *, version: int = 1) -> Rule:
    try:
        raw = yaml.safe_load(source_yaml)
    except yaml.YAMLError as exc:
        raise CustomParseError(f"invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise CustomParseError("a rule must be a YAML mapping at the top level")

    rule_id = str(raw.get("id") or "").strip()
    if not rule_id:
        raise CustomParseError("rule is missing required `id`")
    title = str(raw.get("title", rule_id))
    type_str = str(raw.get("type", "")).lower()
    if type_str not in {"custom", *_STATEFUL_TYPES}:
        raise CustomParseError(f"rule {rule_id!r}: unknown or missing `type` {type_str!r}")
    rule_type = RuleType(type_str)

    level = _parse_level(raw.get("level"))
    status = RuleStatus.DISABLED if str(raw.get("status", "enabled")).lower() == "disabled" else RuleStatus.ENABLED
    mitre_mapping = tuple(dict(m) for m in (raw.get("mitre") or []))

    base = Rule(
        rule_id=rule_id,
        title=title,
        rule_type=rule_type,
        version=version,
        status=status,
        level=level,
        description=str(raw.get("description", "")),
        tags=tuple(str(t) for t in (raw.get("tags") or [])),
        mitre_mapping=mitre_mapping,
        false_positives=tuple(str(f) for f in (raw.get("false_positives") or [])),
        author=str(raw.get("author", "")),
        logsource=dict(raw.get("logsource") or {}),
        source_yaml=source_yaml,
    )

    if rule_type is RuleType.CUSTOM:
        condition_block = raw.get("condition")
        if not isinstance(condition_block, dict) or not condition_block:
            raise CustomParseError(f"rule {rule_id!r}: CUSTOM rules require a non-empty `condition:` mapping")
        matches = _parse_matches(rule_id, condition_block)
        base.selections = {"condition": Selection(name="condition", matches=matches)}
        base.condition = SelectionRef("condition")
        return base

    base.spec = _parse_stateful_spec(rule_id, rule_type, raw)
    return base


def _parse_level(value: Any) -> Level:
    try:
        return Level(str(value).lower())
    except ValueError:
        return Level.MEDIUM


def _parse_matches(rule_id: str, block: dict[str, Any]) -> tuple:
    try:
        return parse_field_map(block)
    except FieldMatchParseError as exc:
        raise CustomParseError(f"rule {rule_id!r}: {exc}") from exc


def _parse_direct_condition(rule_id: str, block: Any, *, where: str) -> DirectCondition:
    if not isinstance(block, dict) or not block:
        raise CustomParseError(f"rule {rule_id!r}: {where} requires a non-empty condition mapping")
    return DirectCondition(matches=_parse_matches(rule_id, block))


def _require_positive_number(rule_id: str, raw: dict[str, Any], key: str) -> float:
    value = raw.get(key)
    if not isinstance(value, (int, float)) or value <= 0:
        raise CustomParseError(f"rule {rule_id!r}: `{key}` must be a positive number, got {value!r}")
    return float(value)


def _group_by(rule_id: str, raw: dict[str, Any]) -> tuple[str, ...]:
    group_by = raw.get("group_by")
    if not isinstance(group_by, list) or not group_by:
        raise CustomParseError(f"rule {rule_id!r}: `group_by` must be a non-empty list of field names")
    return tuple(str(g) for g in group_by)


def _parse_stateful_spec(rule_id: str, rule_type: RuleType, raw: dict[str, Any]) -> dict[str, Any]:
    if rule_type is RuleType.THRESHOLD:
        return {
            "group_by": _group_by(rule_id, raw),
            "window_seconds": _require_positive_number(rule_id, raw, "window_seconds"),
            "count": int(_require_positive_number(rule_id, raw, "count")),
            "condition": _parse_direct_condition(rule_id, raw.get("condition"), where="a THRESHOLD rule"),
        }

    if rule_type is RuleType.CORRELATION:
        patterns = raw.get("patterns")
        if not isinstance(patterns, list) or len(patterns) < 2:
            raise CustomParseError(f"rule {rule_id!r}: CORRELATION requires at least 2 `patterns`")
        require = str(raw.get("require", "all")).lower()
        if require != "all" and not require.isdigit():
            raise CustomParseError(f"rule {rule_id!r}: `require` must be 'all' or an integer count, got {require!r}")
        return {
            "group_by": _group_by(rule_id, raw),
            "window_seconds": _require_positive_number(rule_id, raw, "window_seconds"),
            "patterns": tuple(
                (str(p.get("name", f"pattern_{i}")), _parse_direct_condition(rule_id, p.get("condition"), where=f"CORRELATION pattern {i}"))
                for i, p in enumerate(patterns)
            ),
            "require": require,
        }

    if rule_type is RuleType.SEQUENCE:
        steps = raw.get("steps")
        if not isinstance(steps, list) or len(steps) < 2:
            raise CustomParseError(f"rule {rule_id!r}: SEQUENCE requires at least 2 `steps`")
        return {
            "group_by": _group_by(rule_id, raw),
            "window_seconds": _require_positive_number(rule_id, raw, "window_seconds"),
            "steps": tuple(
                (str(s.get("name", f"step_{i}")), _parse_direct_condition(rule_id, s.get("condition"), where=f"SEQUENCE step {i}"))
                for i, s in enumerate(steps)
            ),
        }

    if rule_type is RuleType.TEMPORAL:
        mode = str(raw.get("mode", "")).lower()
        condition = _parse_direct_condition(rule_id, raw.get("condition"), where="a TEMPORAL rule")
        if mode == "time_window":
            off_hours = raw.get("off_hours") or {}
            if "start_hour" not in off_hours or "end_hour" not in off_hours:
                raise CustomParseError(f"rule {rule_id!r}: TEMPORAL time_window mode requires `off_hours.start_hour`/`end_hour`")
            return {
                "mode": "time_window",
                "condition": condition,
                "start_hour": int(off_hours["start_hour"]),
                "end_hour": int(off_hours["end_hour"]),
                "group_by": _group_by(rule_id, raw),
            }
        if mode == "baseline_deviation":
            return {
                "mode": "baseline_deviation",
                "condition": condition,
                "group_by": _group_by(rule_id, raw),
                "window_seconds": _require_positive_number(rule_id, raw, "window_seconds"),
                "baseline_window_seconds": _require_positive_number(rule_id, raw, "baseline_window_seconds"),
                "z_score_threshold": _require_positive_number(rule_id, raw, "z_score_threshold"),
            }
        raise CustomParseError(f"rule {rule_id!r}: TEMPORAL `mode` must be 'time_window' or 'baseline_deviation', got {mode!r}")

    if rule_type is RuleType.BEHAVIORAL:
        metrics = raw.get("metrics")
        if not isinstance(metrics, list) or not metrics:
            raise CustomParseError(f"rule {rule_id!r}: BEHAVIORAL requires a non-empty `metrics` list")
        expression = raw.get("rule")
        if not isinstance(expression, str) or not expression.strip():
            raise CustomParseError(f"rule {rule_id!r}: BEHAVIORAL requires a non-empty boolean `rule` expression")
        parsed_metrics = []
        for i, m in enumerate(metrics):
            name = str(m.get("name") or "")
            if not name.isidentifier():
                raise CustomParseError(f"rule {rule_id!r}: BEHAVIORAL metric {i} has an invalid/missing `name` (must be a valid identifier), got {name!r}")
            parsed_metrics.append((name, _parse_direct_condition(rule_id, m.get("condition"), where=f"BEHAVIORAL metric {name!r}")))
        return {
            "group_by": _group_by(rule_id, raw),
            "window_seconds": _require_positive_number(rule_id, raw, "window_seconds"),
            "metrics": tuple(parsed_metrics),
            "expression": expression,
        }

    raise CustomParseError(f"rule {rule_id!r}: unsupported stateful rule type {rule_type!r}")
