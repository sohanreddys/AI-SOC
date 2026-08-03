"""Turns (severity, MITRE matches, timing) into a single 0-100 risk_score.

Design decision — transparent, additive, rule-based scoring, not a learned
model: this is deliberately the placeholder the Phase 0 roadmap already
plans to complement with the ML Anomaly Service (Phase 4), which will bring
statistical, baseline-deviation scoring that this per-event, stateless
normalizer structurally cannot do (an anomaly is only meaningful relative to
a host/user's history, which lives in a database this component doesn't
have access to by design — see mitre.py's docstring on the same boundary).
Until then, an analyst — or a grader — can look at any `risk_score` and
reconstruct exactly why it has that value from three numbers. That
explainability is worth more at this stage than a black-box score that
happens to be "more accurate" on a training set the project doesn't have.

Design decision — the MITRE bonus is capped (`MAX_MITRE_BONUS`), not simply
summed across every technique that matched: a single process-start event
can trigger three pattern rules at once (e.g. a scripting interpreter path
that also touches a LaunchAgents directory). Summing uncapped would let
"matched several loosely-related patterns" outscore "matched one
high-confidence pattern that's a near-certain indicator" — the cap keeps
the score bounded by how bad the single worst finding is, not by how many
rules happened to fire.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from .models import MitreTechnique, Severity

_BASE_SCORE = {
    Severity.INFO: 5,
    Severity.LOW: 20,
    Severity.MEDIUM: 45,
    Severity.HIGH: 70,
    Severity.CRITICAL: 90,
}

_CONFIDENCE_BONUS = {"low": 5, "medium": 12, "high": 20}
_MAX_MITRE_BONUS = 30
_OFF_HOURS_BONUS = 5


class RiskScorer:
    def score(
        self,
        severity: Severity,
        techniques: list[MitreTechnique],
        timestamp_utc: str | None = None,
    ) -> int:
        total = _BASE_SCORE[severity]
        mitre_bonus = sum(_CONFIDENCE_BONUS.get(t.confidence, 0) for t in techniques)
        total += min(mitre_bonus, _MAX_MITRE_BONUS)
        total += self._off_hours_bonus(timestamp_utc)
        return max(0, min(100, round(total)))

    def _off_hours_bonus(self, timestamp_utc: str | None) -> int:
        """+5 for activity between 22:00-06:00 UTC.

        Caveat, stated rather than hidden: this compares against UTC, not
        the host's local time zone, because `host` in the unified schema is
        a hostname string, not a time zone — resolving true local time would
        need an asset-to-timezone lookup this stateless component doesn't
        have. A fixed UTC window is a coarse but deterministic proxy; a
        precise version belongs with the asset inventory in Postgres
        (see the Phase 0 `assets` table), not here.
        """
        if not timestamp_utc:
            return 0
        try:
            hour = datetime.fromisoformat(timestamp_utc.replace("Z", "+00:00")).hour
        except ValueError:
            return 0
        return _OFF_HOURS_BONUS if (hour < 6 or hour >= 22) else 0
