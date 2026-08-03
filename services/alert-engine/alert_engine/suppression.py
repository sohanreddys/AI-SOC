# Operator-driven muting — "I know build-runner-03 is noisy during its
# nightly job, mute port-scanning alerts on it for an hour" — distinct from
# deduplication (which collapses *repeats of the same problem*) and from
# grouping (which batches *delivery* of distinct problems). A suppressed
# alert is still logged to the notification record (see engine.py) with the
# suppression reason, so suppressing something never means losing the
# audit trail of it happening.

from __future__ import annotations

import time
from dataclasses import dataclass

from .models import Alert

# The enterprise security review (docs/ENTERPRISE_SECURITY_REVIEW.md §2.1)
# found that a single suppress command with no host/category and no
# duration blinds the entire SOC forever, with nothing short of an
# operator noticing to undo it — and that command channel
# (alert_commands.jsonl) has no authentication, so anything with write
# access to the shared logs directory could inject one. This module can't
# authenticate the writer (that's real follow-up work — see
# docs/FUTURE_SCOPE.md), but it can cap the blast radius of any single
# suppress call, authenticated or not: every rule must be scoped to at
# least one dimension, and every rule must expire.
MAX_SUPPRESSION_SECONDS = 24 * 3600.0


@dataclass(frozen=True, slots=True)
class SuppressionRule:
    rule_id: str
    host: str | None
    category: str | None
    reason: str
    expires_at_monotonic: float

    def matches(self, alert: Alert) -> bool:
        if self.host is not None and alert.host != self.host:
            return False
        if self.category is not None and alert.category != self.category:
            return False
        return True


class SuppressionEngine:
    def __init__(self) -> None:
        self._rules: list[SuppressionRule] = []
        self._next_id = 1

    def suppress(
        self,
        host: str | None = None,
        category: str | None = None,
        duration_seconds: float | None = None,
        reason: str = "",
    ) -> SuppressionRule:
        """Raises ValueError for anything that would suppress an
        unbounded slice of alerts — see the module-level comment on why
        this validation lives here rather than only at the CLI layer:
        the JSONL command channel this feeds from has no authentication,
        so this is the one place a malformed or malicious command is
        guaranteed to pass through.
        """
        if host is None and category is None:
            raise ValueError(
                "suppression rule must scope to at least a host or a category — "
                "an unscoped rule would silently blind every alert of every kind"
            )
        if duration_seconds is None:
            raise ValueError(
                "suppression rule must have a duration_seconds — indefinite "
                "suppression is not allowed; re-suppress before it expires if a "
                "longer mute is genuinely needed"
            )
        if duration_seconds <= 0:
            raise ValueError(f"duration_seconds must be positive, got {duration_seconds}")
        if duration_seconds > MAX_SUPPRESSION_SECONDS:
            raise ValueError(
                f"duration_seconds {duration_seconds} exceeds the {MAX_SUPPRESSION_SECONDS}s "
                "(24h) maximum for a single suppression rule"
            )

        expires = time.monotonic() + duration_seconds
        rule = SuppressionRule(
            rule_id=f"sup-{self._next_id}",
            host=host,
            category=category,
            reason=reason,
            expires_at_monotonic=expires,
        )
        self._next_id += 1
        self._rules.append(rule)
        return rule

    def unsuppress(self, rule_id: str) -> bool:
        before = len(self._rules)
        self._rules = [r for r in self._rules if r.rule_id != rule_id]
        return len(self._rules) < before

    def is_suppressed(self, alert: Alert) -> SuppressionRule | None:
        now = time.monotonic()
        self._rules = [r for r in self._rules if r.expires_at_monotonic > now]
        for rule in self._rules:
            if rule.matches(alert):
                return rule
        return None

    @property
    def active_rules(self) -> tuple[SuppressionRule, ...]:
        return tuple(self._rules)
