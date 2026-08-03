"""Parses real Sigma YAML rules (https://github.com/SigmaHQ/sigma-specification)
into this platform's internal `Rule` + condition AST (`models.py`).

Supported subset — real, not aspirational: the `detection:` block's named
selections (dict-of-fields, list-of-dicts-of-fields for OR'd sub-blocks,
list-of-scalars for OR'd values on one field), field modifiers `contains`/
`startswith`/`endswith`/`re`/`all`/`gt`/`gte`/`lt`/`lte`/`exists`, bare
`*wildcard*` value shorthand, and the condition mini-language's full
grammar: selection references, `and`/`or`/`not`, parenthesized grouping,
and `N of selection*` / `all of selection*` / `1 of them` / `all of them`.
Not supported, and rejected with a clear error rather than silently
mis-parsed: `base64`/`base64offset`/`windash`/`cidr` modifiers and Sigma's
newer correlation-rule extension (`correlation:` top-level key) — this
platform's own `CORRELATION`/`SEQUENCE`/`THRESHOLD`/`TEMPORAL` types cover
that ground with a schema native to this project's event shape instead
(see `custom_parser.py`).

Design decision — the condition string gets a real recursive-descent
parser, not a `eval()`-with-a-sandboxed-namespace shortcut: Sigma's
`condition:` is untrusted, rule-author-supplied text (a rule file could
come from a public Sigma repo), and `eval` of anything derived from that
is a real code-execution surface regardless of how the namespace is
restricted. A small hand-written tokenizer/parser is the same amount of
code and has no such surface.
"""

from __future__ import annotations

import fnmatch
import re
from typing import Any

import yaml

from .field_match_parser import FieldMatchParseError, parse_field_map
from .models import (
    And,
    ConditionNode,
    FieldMatch,
    Level,
    Not,
    OfPattern,
    Or,
    Rule,
    RuleStatus,
    RuleType,
    Selection,
    SelectionRef,
)

# ATT&CK tactic slugs Sigma's `tags:` convention uses (`attack.<tactic>`),
# mapped to a display name -- curated, not the full ATT&CK taxonomy,
# covering the tactics this platform's own sample rules and tests use.
_TACTIC_NAMES = {
    "reconnaissance": "Reconnaissance", "resource-development": "Resource Development",
    "initial-access": "Initial Access", "execution": "Execution", "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation", "defense-evasion": "Defense Evasion",
    "credential-access": "Credential Access", "discovery": "Discovery",
    "lateral-movement": "Lateral Movement", "collection": "Collection",
    "command-and-control": "Command and Control", "exfiltration": "Exfiltration", "impact": "Impact",
}
_TECHNIQUE_TAG_RE = re.compile(r"^t(\d{4})(\.\d{3})?$", re.IGNORECASE)


class SigmaParseError(ValueError):
    pass


def parse_sigma_rule(source_yaml: str, *, version: int = 1) -> Rule:
    try:
        raw = yaml.safe_load(source_yaml)
    except yaml.YAMLError as exc:
        raise SigmaParseError(f"invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise SigmaParseError("a Sigma rule must be a YAML mapping at the top level")
    if "correlation" in raw:
        raise SigmaParseError(
            "Sigma's `correlation:` extension is not supported -- author a THRESHOLD/CORRELATION/"
            "SEQUENCE/TEMPORAL rule via custom_parser.py instead, see that module's docstring"
        )

    rule_id = str(raw.get("id") or raw.get("title") or "").strip()
    if not rule_id:
        raise SigmaParseError("rule has neither `id` nor `title` -- cannot derive a rule_id")
    title = str(raw.get("title", rule_id))

    detection = raw.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaParseError("rule is missing a `detection:` block with a `condition:` key")

    selections: dict[str, Selection] = {}
    extra_or_nodes: list[tuple[str, ConditionNode]] = []
    for name, block in detection.items():
        if name == "condition":
            continue
        node = _parse_selection_block(name, block)
        if isinstance(node, Selection):
            selections[name] = node
        else:
            # A list-of-maps selection compiled to an Or of synthetic
            # sub-selections (see _parse_selection_block) -- register the
            # sub-selections and remember to substitute this name's
            # SelectionRef with the Or node at condition-parse time.
            for sub_name, sub_selection in node[0]:
                selections[sub_name] = sub_selection
            extra_or_nodes.append((name, node[1]))

    condition_raw = detection["condition"]
    condition_strings = condition_raw if isinstance(condition_raw, list) else [condition_raw]
    parsed_conditions = [_parse_condition_string(str(c), set(selections) | {n for n, _ in extra_or_nodes}) for c in condition_strings]
    condition: ConditionNode = parsed_conditions[0] if len(parsed_conditions) == 1 else Or(tuple(parsed_conditions))

    if extra_or_nodes:
        condition = _substitute_refs(condition, dict(extra_or_nodes))

    level = _parse_level(raw.get("level"))
    status_raw = str(raw.get("status", "stable")).lower()
    status = RuleStatus.DISABLED if status_raw in {"deprecated", "unsupported"} else RuleStatus.ENABLED

    tags = tuple(str(t) for t in (raw.get("tags") or []))
    mitre_mapping = _mitre_from_tags(tags)

    return Rule(
        rule_id=rule_id,
        title=title,
        rule_type=RuleType.SIGMA,
        version=version,
        status=status,
        level=level,
        description=str(raw.get("description", "")),
        tags=tags,
        mitre_mapping=mitre_mapping,
        false_positives=_as_tuple(raw.get("falsepositives")),
        author=str(raw.get("author", "")),
        logsource=dict(raw.get("logsource") or {}),
        selections=selections,
        condition=condition,
        source_yaml=source_yaml,
    )


def _as_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, list):
        return tuple(str(v) for v in value)
    return (str(value),)


def _parse_level(value: Any) -> Level:
    try:
        return Level(str(value).lower())
    except ValueError:
        return Level.MEDIUM


def _mitre_from_tags(tags: tuple[str, ...]) -> tuple[dict[str, str], ...]:
    technique_ids: list[str] = []
    tactics: list[str] = []
    for tag in tags:
        slug = tag.split(".", 1)[1] if tag.startswith("attack.") else tag
        match = _TECHNIQUE_TAG_RE.match(slug)
        if match:
            technique_ids.append(f"T{match.group(1)}{match.group(2) or ''}".upper())
        elif slug in _TACTIC_NAMES:
            tactics.append(_TACTIC_NAMES[slug])
    tactic = tactics[0] if tactics else ""
    return tuple({"technique_id": tid, "technique_name": "", "tactic": tactic, "confidence": "medium"} for tid in technique_ids)


# --------------------------------------------------------------------------
# Selection block parsing
# --------------------------------------------------------------------------


def _parse_selection_block(name: str, block: Any) -> Selection | tuple[list[tuple[str, Selection]], Or]:
    if isinstance(block, dict):
        return Selection(name=name, matches=_parse_field_map(block))
    if isinstance(block, list):
        sub_selections: list[tuple[str, Selection]] = []
        refs: list[ConditionNode] = []
        for i, entry in enumerate(block):
            sub_name = f"{name}__{i}"
            if isinstance(entry, dict):
                sub_selections.append((sub_name, Selection(name=sub_name, matches=_parse_field_map(entry))))
            else:
                # A bare scalar list under a selection name (rare, but
                # valid Sigma) -- treated as an implicit single-field
                # match is ambiguous without a field name, so this form
                # is only meaningful as a value list under a real field,
                # which _parse_field_map already handles; a bare scalar
                # here has no field to attach to.
                raise SigmaParseError(f"selection {name!r}: list entries must be field maps, got {entry!r}")
            refs.append(SelectionRef(sub_name))
        return sub_selections, Or(tuple(refs))
    raise SigmaParseError(f"selection {name!r} must be a mapping or a list of mappings, got {type(block).__name__}")


def _parse_field_map(block: dict[str, Any]) -> tuple[FieldMatch, ...]:
    try:
        return parse_field_map(block)
    except FieldMatchParseError as exc:
        raise SigmaParseError(str(exc)) from exc


def _substitute_refs(node: ConditionNode, substitutions: dict[str, ConditionNode]) -> ConditionNode:
    if isinstance(node, SelectionRef):
        return substitutions.get(node.name, node)
    if isinstance(node, And):
        return And(tuple(_substitute_refs(c, substitutions) for c in node.children))
    if isinstance(node, Or):
        return Or(tuple(_substitute_refs(c, substitutions) for c in node.children))
    if isinstance(node, Not):
        return Not(_substitute_refs(node.child, substitutions))
    return node


# --------------------------------------------------------------------------
# Condition-string mini-language: recursive-descent parser.
#
# Grammar (Sigma spec precedence: not > and > or):
#   expr      := or_expr
#   or_expr   := and_expr ("or" and_expr)*
#   and_expr  := not_expr ("and" not_expr)*
#   not_expr  := "not" not_expr | atom
#   atom      := "(" expr ")" | of_expr | IDENT
#   of_expr   := ("all" | NUMBER) "of" (IDENT | "them")
# --------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


class _Tokens:
    def __init__(self, text: str) -> None:
        self._tokens = _TOKEN_RE.findall(text)
        self._pos = 0

    def peek(self) -> str | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def next(self) -> str:
        tok = self.peek()
        if tok is None:
            raise SigmaParseError("unexpected end of condition expression")
        self._pos += 1
        return tok

    def expect(self, literal: str) -> None:
        tok = self.next()
        if tok.lower() != literal:
            raise SigmaParseError(f"expected {literal!r}, got {tok!r}")

    def at_end(self) -> bool:
        return self._pos >= len(self._tokens)


def _parse_condition_string(text: str, known_names: set[str]) -> ConditionNode:
    tokens = _Tokens(text)
    node = _parse_or(tokens, known_names)
    if not tokens.at_end():
        raise SigmaParseError(f"unexpected trailing tokens in condition {text!r}")
    return node


def _parse_or(tokens: _Tokens, known_names: set[str]) -> ConditionNode:
    children = [_parse_and(tokens, known_names)]
    while tokens.peek() is not None and tokens.peek().lower() == "or":
        tokens.next()
        children.append(_parse_and(tokens, known_names))
    return children[0] if len(children) == 1 else Or(tuple(children))


def _parse_and(tokens: _Tokens, known_names: set[str]) -> ConditionNode:
    children = [_parse_not(tokens, known_names)]
    while tokens.peek() is not None and tokens.peek().lower() == "and":
        tokens.next()
        children.append(_parse_not(tokens, known_names))
    return children[0] if len(children) == 1 else And(tuple(children))


def _parse_not(tokens: _Tokens, known_names: set[str]) -> ConditionNode:
    if tokens.peek() is not None and tokens.peek().lower() == "not":
        tokens.next()
        return Not(_parse_not(tokens, known_names))
    return _parse_atom(tokens, known_names)


def _parse_atom(tokens: _Tokens, known_names: set[str]) -> ConditionNode:
    tok = tokens.peek()
    if tok is None:
        raise SigmaParseError("unexpected end of condition expression")

    if tok == "(":
        tokens.next()
        node = _parse_or(tokens, known_names)
        tokens.expect(")")
        return node

    if tok.lower() == "all" or tok.isdigit():
        quantifier = tokens.next()
        quantifier = "all" if quantifier.lower() == "all" else quantifier
        tokens.expect("of")
        target = tokens.next()
        if target != "them" and not any(fnmatch.fnmatchcase(n, target) for n in known_names):
            raise SigmaParseError(f"condition references {quantifier} of {target!r}, which matches no known selection")
        return OfPattern(quantifier=quantifier, name_pattern=target)

    name = tokens.next()
    if name not in known_names:
        raise SigmaParseError(f"condition references undefined selection {name!r}")
    return SelectionRef(name)
