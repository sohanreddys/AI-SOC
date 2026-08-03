"""Validates a rule's source YAML: detects which format it's written in
(Sigma vs. this platform's custom schema), parses it, and layers semantic
checks on top of what the parsers already enforce structurally.

Design decision — parsing and validation are separate passes, not one
"parse_and_validate": `sigma_parser.py`/`custom_parser.py` raise on
structural errors (missing required keys, malformed condition syntax) --
that's inherent to turning YAML into a `Rule`, not optional. This module
adds checks that are meaningful even on a *structurally valid* rule --
suspicious MITRE technique IDs, a `level`/`status` value that silently
fell back to a default because it wasn't recognized, a BEHAVIORAL
expression referencing a metric name that isn't declared -- the kind of
authoring mistake a rule engineer wants flagged before enabling a rule,
not just "does this YAML parse."
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import yaml

from .custom_parser import CustomParseError, parse_custom_rule
from .expr_eval import ExpressionError, compile_bool_expr, referenced_names
from .models import And, ConditionNode, Not, OfPattern, Or, Rule, RuleType, SelectionRef
from .sigma_parser import SigmaParseError, parse_sigma_rule

_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


@dataclass(frozen=True)
class ValidationIssue:
    severity: str  # "error" | "warning"
    message: str
    path: str = ""


@dataclass(frozen=True)
class ValidationResult:
    rule: Rule | None
    issues: tuple[ValidationIssue, ...]

    @property
    def is_valid(self) -> bool:
        return self.rule is not None and not any(i.severity == "error" for i in self.issues)

    @property
    def errors(self) -> tuple[ValidationIssue, ...]:
        return tuple(i for i in self.issues if i.severity == "error")

    @property
    def warnings(self) -> tuple[ValidationIssue, ...]:
        return tuple(i for i in self.issues if i.severity == "warning")


def detect_format(source_yaml: str) -> str:
    """Sigma rules always have a `detection:` block; this platform's own
    schema never does (it uses `condition:`/`patterns:`/`steps:`/
    `metrics:` directly at the top level) -- an unambiguous discriminator
    from the shape alone, no file-extension or explicit-flag convention
    needed."""
    try:
        raw = yaml.safe_load(source_yaml)
    except yaml.YAMLError:
        return "unknown"
    if not isinstance(raw, dict):
        return "unknown"
    if "detection" in raw:
        return "sigma"
    if "type" in raw:
        return "custom"
    return "unknown"


def validate_rule_source(source_yaml: str, *, version: int = 1) -> ValidationResult:
    fmt = detect_format(source_yaml)
    issues: list[ValidationIssue] = []

    if fmt == "unknown":
        issues.append(ValidationIssue("error", "could not determine rule format: expected a `detection:` block (Sigma) or a `type:` key (custom schema)"))
        return ValidationResult(rule=None, issues=tuple(issues))

    try:
        rule = parse_sigma_rule(source_yaml, version=version) if fmt == "sigma" else parse_custom_rule(source_yaml, version=version)
    except (SigmaParseError, CustomParseError) as exc:
        issues.append(ValidationIssue("error", str(exc)))
        return ValidationResult(rule=None, issues=tuple(issues))

    issues.extend(_check_mitre_mapping(rule))
    issues.extend(_check_level_and_status(source_yaml))

    if rule.is_stateless():
        issues.extend(_check_stateless_semantics(rule))
    else:
        issues.extend(_check_stateful_semantics(rule))

    return ValidationResult(rule=rule, issues=tuple(issues))


def _check_mitre_mapping(rule: Rule) -> list[ValidationIssue]:
    issues = []
    for m in rule.mitre_mapping:
        tid = m.get("technique_id", "")
        if tid and not _TECHNIQUE_ID_RE.match(tid):
            issues.append(ValidationIssue("warning", f"MITRE technique id {tid!r} doesn't look like a valid ATT&CK id (expected e.g. 'T1547.011')", path="mitre_mapping"))
    return issues


def _check_level_and_status(source_yaml: str) -> list[ValidationIssue]:
    issues = []
    try:
        raw = yaml.safe_load(source_yaml) or {}
    except yaml.YAMLError:
        return issues
    level_raw = raw.get("level")
    if level_raw is not None:
        from .models import Level

        try:
            Level(str(level_raw).lower())
        except ValueError:
            issues.append(ValidationIssue("warning", f"unrecognized level {level_raw!r} silently fell back to 'medium'", path="level"))
    return issues


def _walk_selection_refs(node: ConditionNode) -> list[str]:
    if isinstance(node, SelectionRef):
        return [node.name]
    if isinstance(node, (And, Or)):
        out: list[str] = []
        for child in node.children:
            out.extend(_walk_selection_refs(child))
        return out
    if isinstance(node, Not):
        return _walk_selection_refs(node.child)
    if isinstance(node, OfPattern):
        return []
    return []


def _check_stateless_semantics(rule: Rule) -> list[ValidationIssue]:
    issues = []
    if rule.condition is None:
        issues.append(ValidationIssue("error", "stateless rule has no compiled condition", path="condition"))
        return issues
    referenced = set(_walk_selection_refs(rule.condition))
    unused = set(rule.selections) - referenced
    for name in sorted(unused):
        issues.append(ValidationIssue("warning", f"selection {name!r} is defined but never referenced by the condition", path=f"selections.{name}"))
    if not rule.mitre_mapping:
        issues.append(ValidationIssue("warning", "rule has no MITRE ATT&CK mapping", path="mitre_mapping"))
    return issues


def _check_stateful_semantics(rule: Rule) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    spec = rule.spec

    if rule.rule_type is RuleType.BEHAVIORAL:
        metric_names = {name for name, _ in spec.get("metrics", ())}
        try:
            tree = compile_bool_expr(spec["expression"])
        except ExpressionError as exc:
            issues.append(ValidationIssue("error", str(exc), path="spec.expression"))
        else:
            unknown = referenced_names(tree) - metric_names
            for name in sorted(unknown):
                issues.append(ValidationIssue("error", f"expression references undefined metric {name!r}", path="spec.expression"))
            unused = metric_names - referenced_names(tree)
            for name in sorted(unused):
                issues.append(ValidationIssue("warning", f"metric {name!r} is defined but never used in the expression", path="spec.metrics"))

    if rule.rule_type is RuleType.TEMPORAL and spec.get("mode") == "time_window":
        start, end = spec.get("start_hour"), spec.get("end_hour")
        if not (0 <= start <= 23) or not (0 <= end <= 23):
            issues.append(ValidationIssue("error", f"off_hours start_hour/end_hour must be 0-23, got {start}/{end}", path="spec.off_hours"))

    if rule.rule_type is RuleType.SEQUENCE:
        names = [name for name, _ in spec.get("steps", ())]
        if len(names) != len(set(names)):
            issues.append(ValidationIssue("warning", "SEQUENCE step names are not unique -- evidence attribution may be ambiguous", path="spec.steps"))

    if rule.rule_type is RuleType.CORRELATION:
        require = spec.get("require")
        n_patterns = len(spec.get("patterns", ()))
        if require != "all" and int(require) > n_patterns:
            issues.append(ValidationIssue("error", f"`require` ({require}) exceeds the number of declared patterns ({n_patterns})", path="spec.require"))

    if not rule.mitre_mapping:
        issues.append(ValidationIssue("warning", "rule has no MITRE ATT&CK mapping", path="mitre_mapping"))

    return issues
