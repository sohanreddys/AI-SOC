"""Composite scoring: turns one window's `FeatureVector`, its baseline
z-scores, its Isolation Forest score, and whatever `detectors.py` fired
into a single explainable 0-100 `EntityScore`.

Design decision — findings dominate the score, ambient statistics only
nudge it: `detectors.py`'s functions already turn the z-scores and the
Isolation Forest score into `Finding`s with their own `severity_points`
(a compromised-account finding, for instance, already prices in the IF
score). Re-adding the raw IF score or every z-score into the total on
top of that would double-count the same evidence twice under two
different names. Instead, findings are summed directly (capped at 70,
leaving headroom), and a separate small "ambient" factor rewards an
entity with several *moderately* elevated features that individually
never crossed any single detector's trigger bar (capped at 15) — real
signal a pure require-a-hard-detector-to-fire scheme would silently
drop, but with the ambient contribution deliberately kept below any
single-finding contribution so it can nudge a score, not carry it alone
to a high one.

The raw Isolation Forest score is still recorded verbatim on the
returned `EntityScore` (its `isolation_forest_score` field) even when it
didn't clear the `compromised_account` trigger bar — an analyst looking
at one entity's score wants to see the raw multivariate anomaly reading
regardless of whether it happened to cross a detector's threshold.
"""

from __future__ import annotations

import time

from .detectors import (
    DETECTORS_BY_ENTITY_TYPE,
    detect_abnormal_login,
    detect_compromised_account,
    detect_credential_abuse,
    detect_insider_threat,
    detect_lateral_movement,
)
from .models import EntityScore, EntityType, Finding, RiskFactor

FINDINGS_CAP = 70.0
AMBIENT_CAP = 15.0
AMBIENT_Z_FLOOR = 2.0  # only features moderately elevated beyond this contribute ambient signal
AMBIENT_SCALE = 1.5

def run_detectors(entity_type: EntityType, entity_id: str, features: dict[str, float], z_scores: dict[str, float | None], isolation_forest_score: float | None) -> list[Finding]:
    """Runs every detector registered for this entity type (see
    `DETECTORS_BY_ENTITY_TYPE`) and returns whichever ones fired."""
    findings: list[Finding] = []
    for name in DETECTORS_BY_ENTITY_TYPE.get(entity_type, ()):
        if name == "abnormal_login":
            finding = detect_abnormal_login(entity_type, entity_id, features, z_scores)
        elif name == "compromised_account":
            finding = detect_compromised_account(entity_id, features, z_scores, isolation_forest_score)
        elif name == "insider_threat":
            finding = detect_insider_threat(entity_id, features, z_scores)
        elif name == "credential_abuse":
            finding = detect_credential_abuse(entity_id, features, z_scores)
        elif name == "lateral_movement":
            finding = detect_lateral_movement(entity_id, features, z_scores)
        else:
            raise ValueError(f"no detector wired up for {name!r}")
        if finding is not None:
            findings.append(finding)
    return findings


def _ambient_component(z_scores: dict[str, float | None]) -> tuple[float, int]:
    elevated = [abs(z) - AMBIENT_Z_FLOOR for z in z_scores.values() if z is not None and abs(z) >= AMBIENT_Z_FLOOR]
    if not elevated:
        return 0.0, 0
    return min(AMBIENT_CAP, sum(elevated) * AMBIENT_SCALE), len(elevated)


def score_entity(
    entity_type: EntityType,
    entity_id: str,
    features: dict[str, float],
    z_scores: dict[str, float | None],
    isolation_forest_score: float | None,
) -> EntityScore:
    findings = run_detectors(entity_type, entity_id, features, z_scores, isolation_forest_score)

    factors: list[RiskFactor] = [
        RiskFactor(name=f"finding:{f.category.value}", points=f.severity_points, description=f.title)
        for f in findings
    ]
    findings_total = min(FINDINGS_CAP, sum(f.severity_points for f in findings))

    ambient_points, elevated_count = _ambient_component(z_scores)
    if ambient_points > 0:
        factors.append(RiskFactor(
            name="ambient_statistical_deviation", points=ambient_points,
            description=f"{elevated_count} feature(s) moderately elevated ({AMBIENT_Z_FLOOR:.1f}σ+) without individually triggering a detector",
        ))

    total = max(0.0, min(100.0, findings_total + ambient_points))

    trusted_z = {name: z for name, z in z_scores.items() if z is not None}

    return EntityScore(
        entity_type=entity_type, entity_id=entity_id, total_score=total,
        factors=tuple(factors), findings=tuple(findings),
        isolation_forest_score=isolation_forest_score, z_scores=trusted_z,
        scored_at=time.time(),
    )
