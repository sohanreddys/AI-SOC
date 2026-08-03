"""Core types for the detection engineering platform: the rule taxonomy,
the condition AST every stateless matcher (Sigma and custom alike)
compiles down to, and the `Detection` shape every executor produces.

Design decision — seven rule types, not one generic "rule": real
detection-engineering platforms (Sigma's own correlation spec, Elastic's
query/threshold/EQL-sequence/ML rule types, Splunk's correlation
searches) all converge on the same insight -- "does this one event match
a pattern" and "does this sequence of events over time match a pattern"
are different computational problems needing different executors, not one
mega-rule format that's simple for the easy case and unreadable for the
hard one. The seven types here are grouped into two families:

- **Stateless, single-event** (`SIGMA`, `CUSTOM`): one event in, match or
  no match, no memory of anything else. `SIGMA` parses the real Sigma
  YAML format; `CUSTOM` is this project's own simpler direct-condition
  schema for the same stateless matching, e.g. when a detection doesn't
  need Sigma's full selection/condition-string grammar.
- **Stateful, multi-event** (`BEHAVIORAL`, `THRESHOLD`, `CORRELATION`,
  `SEQUENCE`, `TEMPORAL`): a sliding window of events grouped by an
  entity key (host, user, process...), each type asking a structurally
  different question of that window:
    - `THRESHOLD` — *how many* matching events occurred (count vs a bound).
    - `CORRELATION` — did *distinct patterns* A and B (and C...) each
      occur at least once, unordered, within the window (a join, not a
      count).
    - `SEQUENCE` — did patterns A, B, C occur *in that order* within the
      window (order matters; correlation doesn't care).
    - `TEMPORAL` — a condition about *when* activity happened (an
      off-hours gate) or *how the rate compares to a historical
      baseline* (z-score deviation) — the one type whose primary signal
      is time/rate itself, not event content.
    - `BEHAVIORAL` — a boolean expression over several *aggregated
      metrics* computed for one entity within a window (e.g.
      "persistence_writes >= 1 and network_connections >= 5") — the
      generalization of what this project's `threat-detection-engine/
      behaviors/*.py` hardcodes in Python per category, made
      data-driven/YAML-authorable instead.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class RuleType(str, Enum):
    SIGMA = "sigma"
    CUSTOM = "custom"
    BEHAVIORAL = "behavioral"
    THRESHOLD = "threshold"
    CORRELATION = "correlation"
    SEQUENCE = "sequence"
    TEMPORAL = "temporal"


STATELESS_TYPES = frozenset({RuleType.SIGMA, RuleType.CUSTOM})
STATEFUL_TYPES = frozenset({RuleType.BEHAVIORAL, RuleType.THRESHOLD, RuleType.CORRELATION, RuleType.SEQUENCE, RuleType.TEMPORAL})


class RuleStatus(str, Enum):
    ENABLED = "enabled"
    DISABLED = "disabled"


class Level(str, Enum):
    """Sigma's own five-level naming -- reused verbatim (not remapped to
    this project's `info/low/medium/high/critical` Severity type) since
    every real Sigma rule on the wire already uses this vocabulary and a
    silent rename would make imported rules harder to recognize."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _LEVEL_RANK[self]


_LEVEL_RANK = {
    Level.INFORMATIONAL: 0,
    Level.LOW: 1,
    Level.MEDIUM: 2,
    Level.HIGH: 3,
    Level.CRITICAL: 4,
}


# --------------------------------------------------------------------------
# Condition AST -- what both the Sigma parser and the custom parser compile
# their "does this event match" logic down to, and what condition_eval.py
# walks. One shared representation means every executor (stateless direct
# match, or a stateful rule type's per-event pattern check) evaluates
# conditions through the exact same code path, not a parallel copy per rule
# type.
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class FieldMatch:
    """One field's match condition. `values` are OR'd together by default
    (Sigma semantics: a list under one field means "any of these"); set
    `match_all=True` for Sigma's `|all` modifier, where every value must
    match (only meaningful for `contains`)."""

    field: str
    modifier: str  # "eq" | "contains" | "startswith" | "endswith" | "re" | "gt" | "gte" | "lt" | "lte" | "exists"
    values: tuple[Any, ...]
    match_all: bool = False


@dataclass(frozen=True)
class Selection:
    """A named group of `FieldMatch`es, AND'd together -- Sigma semantics:
    multiple fields inside one selection block all have to match."""

    name: str
    matches: tuple[FieldMatch, ...]


# Condition tree nodes -- combine named selections with and/or/not/of-N.
ConditionNode = Any  # SelectionRef | And | Or | Not | OfPattern, declared below


@dataclass(frozen=True)
class SelectionRef:
    name: str


@dataclass(frozen=True)
class And:
    children: tuple[ConditionNode, ...]


@dataclass(frozen=True)
class Or:
    children: tuple[ConditionNode, ...]


@dataclass(frozen=True)
class Not:
    child: ConditionNode


@dataclass(frozen=True)
class OfPattern:
    """Sigma's `1 of selection*` / `all of selection*` / `all of them`."""

    quantifier: str  # "all" or a string int, e.g. "1"
    name_pattern: str  # glob pattern matched against selection names, or "them" for every selection


@dataclass(frozen=True)
class DirectCondition:
    """The custom (non-Sigma) rule schema's condition shape: one flat dict
    of field -> value(s), always AND'd -- the common case doesn't need
    Sigma's full selection/condition-string grammar, so this is a
    deliberately smaller, single-block equivalent of one `Selection`
    evaluated with an implicit `SelectionRef`."""

    matches: tuple[FieldMatch, ...]


# --------------------------------------------------------------------------
# Rule + versioning + detection output
# --------------------------------------------------------------------------


@dataclass
class Rule:
    rule_id: str
    title: str
    rule_type: RuleType
    version: int
    status: RuleStatus
    level: Level
    description: str = ""
    tags: tuple[str, ...] = ()
    mitre_mapping: tuple[dict[str, str], ...] = ()
    false_positives: tuple[str, ...] = ()
    author: str = ""
    logsource: dict[str, str] = field(default_factory=dict)

    # Stateless (SIGMA/CUSTOM)
    selections: dict[str, Selection] = field(default_factory=dict)
    condition: ConditionNode | None = None

    # Stateful (BEHAVIORAL/THRESHOLD/CORRELATION/SEQUENCE/TEMPORAL) —
    # a deliberately loose dict rather than one rigid dataclass per type:
    # each stateful rule type's own executor (engine/threshold.py etc.)
    # owns interpreting its shape, since the shapes are genuinely
    # different (see this module's own docstring on why) and a single
    # shared dataclass would just be a dict wearing a costume.
    spec: dict[str, Any] = field(default_factory=dict)

    # The original parsed YAML, kept verbatim for versioning/diffing and
    # for round-tripping back out in the rule store — the compiled
    # `selections`/`condition`/`spec` above are a derived, executor-facing
    # view, not the source of truth for what an analyst authored.
    source_yaml: str = ""

    def is_stateless(self) -> bool:
        return self.rule_type in STATELESS_TYPES

    def is_enabled(self) -> bool:
        return self.status is RuleStatus.ENABLED


@dataclass(frozen=True)
class RuleVersion:
    """One immutable snapshot in a rule's history — see store.py."""

    rule_id: str
    version: int
    source_yaml: str
    rule_type: RuleType
    status: RuleStatus
    created_at: float
    author: str
    change_note: str = ""


@dataclass
class Detection:
    """One executor's output: this rule, this evidence, this entity —
    what `ExecutionEngine` collects across every enabled rule and what
    `risk_aggregator.py` groups by entity to compute a composite score."""

    rule_id: str
    rule_version: int
    rule_type: RuleType
    title: str
    level: Level
    entity: dict[str, str]
    matched_event_ids: tuple[str, ...]
    evidence_summary: str
    mitre_mapping: tuple[dict[str, str], ...] = ()
    timestamp: float = field(default_factory=time.time)
    detection_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    detail: dict[str, Any] = field(default_factory=dict)
