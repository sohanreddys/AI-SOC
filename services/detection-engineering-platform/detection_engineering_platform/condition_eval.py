"""Evaluates the condition AST (`models.py`'s `FieldMatch`/`Selection`/
`ConditionNode`/`DirectCondition`) against one normalized event dict.

The one code path every rule type's per-event matching goes through: a
stateless Sigma/custom rule calls `evaluate_condition` directly per event;
every stateful executor (threshold, correlation, sequence, behavioral, and
temporal's content gate) calls `evaluate_direct_condition` per event to
decide whether that event counts toward its window. One evaluator, one set
of match semantics, everywhere a rule says "does this event match X" --
not a parallel reimplementation per rule type that could quietly drift.
"""

from __future__ import annotations

import fnmatch
import re
from typing import Any

from .field_resolver import resolve_field
from .models import And, ConditionNode, DirectCondition, FieldMatch, Not, OfPattern, Or, Selection, SelectionRef


def _match_single_value(actual: Any, modifier: str, expected: Any) -> bool:
    if modifier == "exists":
        return actual is not None

    if actual is None:
        return False

    actual_str = str(actual)
    expected_str = str(expected)

    if modifier == "eq":
        # Sigma-style bare wildcard shorthand: a plain value containing
        # "*" is a glob, not a literal equality check -- the common case
        # ("*.plist") would otherwise never match anything.
        if "*" in expected_str:
            return fnmatch.fnmatchcase(actual_str.lower(), expected_str.lower())
        return actual_str.lower() == expected_str.lower()
    if modifier == "contains":
        return expected_str.lower() in actual_str.lower()
    if modifier == "startswith":
        return actual_str.lower().startswith(expected_str.lower())
    if modifier == "endswith":
        return actual_str.lower().endswith(expected_str.lower())
    if modifier == "re":
        return re.search(expected_str, actual_str) is not None

    # Numeric comparisons -- non-numeric actual/expected simply can't
    # satisfy them, which is a normal non-match, not an error.
    try:
        actual_num = float(actual)
        expected_num = float(expected)
    except (TypeError, ValueError):
        return False
    if modifier == "gt":
        return actual_num > expected_num
    if modifier == "gte":
        return actual_num >= expected_num
    if modifier == "lt":
        return actual_num < expected_num
    if modifier == "lte":
        return actual_num <= expected_num

    raise ValueError(f"unknown field-match modifier: {modifier!r}")


def _cmdline_as_string(actual: Any) -> Any:
    """`process.cmdline` is a list in this project's schema; every Sigma
    string modifier (contains/startswith/re/...) expects one joined
    string to search, the same "argv list -> one command-line string"
    normalization `ai-engine`'s and `explainable-ai`'s own feature
    extraction already do for the same field."""
    if isinstance(actual, list):
        return " ".join(str(part) for part in actual)
    return actual


def match_field(event: dict[str, Any], match: FieldMatch) -> bool:
    actual = resolve_field(event, match.field)
    actual = _cmdline_as_string(actual)

    if match.modifier == "exists":
        return _match_single_value(actual, "exists", None)

    results = [_match_single_value(actual, match.modifier, value) for value in match.values]
    if not results:
        return False
    return all(results) if match.match_all else any(results)


def evaluate_selection(event: dict[str, Any], selection: Selection) -> bool:
    return all(match_field(event, m) for m in selection.matches)


def evaluate_direct_condition(event: dict[str, Any], condition: DirectCondition) -> bool:
    return all(match_field(event, m) for m in condition.matches)


def evaluate_condition(event: dict[str, Any], node: ConditionNode, selections: dict[str, Selection]) -> bool:
    """Walks a Sigma-style condition tree (`SelectionRef`/`And`/`Or`/`Not`/
    `OfPattern`), resolving `SelectionRef` leaves against the rule's own
    named `selections` dict."""
    if isinstance(node, SelectionRef):
        selection = selections.get(node.name)
        if selection is None:
            raise KeyError(f"condition references undefined selection {node.name!r}")
        return evaluate_selection(event, selection)

    if isinstance(node, And):
        return all(evaluate_condition(event, child, selections) for child in node.children)

    if isinstance(node, Or):
        return any(evaluate_condition(event, child, selections) for child in node.children)

    if isinstance(node, Not):
        return not evaluate_condition(event, node.child, selections)

    if isinstance(node, OfPattern):
        if node.name_pattern == "them":
            names = list(selections.keys())
        else:
            names = [n for n in selections if fnmatch.fnmatchcase(n, node.name_pattern)]
        outcomes = [evaluate_selection(event, selections[n]) for n in names]
        if not outcomes:
            return False
        if node.quantifier == "all":
            return all(outcomes)
        required = int(node.quantifier)
        return sum(outcomes) >= required

    raise TypeError(f"unknown condition node type: {type(node)!r}")
