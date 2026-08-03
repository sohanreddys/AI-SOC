# Confidence scoring: a real, explainable-factor breakdown of "how much
# should an analyst trust this enrichment" — a deliberately different
# question from `EnrichmentResult.overall_score` (which is "how malicious
# does this look"). An indicator can be confidently clean (every
# configured source checked and agreed) or unreliably flagged (one weak
# source, no corroboration, months-stale) — confidence and maliciousness
# are orthogonal, and collapsing them into one number would hide that
# distinction from the analyst who needs it most.
#
# Same "factors that sum to a score, not an opaque number" posture every
# other risk/confidence calculation in this project already uses
# (`threat-detection-engine/risk.py`, `explainable-ai/risk_reasoning.py`,
# `detection-engineering-platform/risk_aggregator.py`) — reimplemented
# here for threat intel's own three real signals rather than reusing any
# of those other formulas, since none of them measure the same thing.

from __future__ import annotations

import time
from datetime import datetime

from .context import ConfidenceFactor, ConfidenceScore, ProviderContext
from .models import EnrichmentResult

# Coarse, documented reliability weights per source -- not a claim of
# precise measurement, a real judgment call: a confirmed hit from a
# curated confirmed-malware feed (URLHaus) or a maintained CTI platform
# an organization actively curates (MISP/OpenCTI) is structurally more
# reliable than a crowd-sourced vendor vote (VirusTotal) or a single
# community pulse (OTX), the same "not every source is equally trustworthy"
# judgment real analysts already apply.
_SOURCE_RELIABILITY = {
    "urlhaus": 40, "misp": 40, "opencti": 36, "taxii": 32,
    "virustotal": 28, "abuseipdb": 24, "openphish": 30, "alienvault_otx": 20,
}
_DEFAULT_SOURCE_RELIABILITY = 15
_CORROBORATION_BONUS_PER_EXTRA_SOURCE = 8.0
_MAX_CORROBORATION_BONUS = 32.0
_RECENCY_FULL_CREDIT_DAYS = 30.0
_RECENCY_DECAY_PER_DAY = 0.5


def score_confidence(
    result: EnrichmentResult,
    provider_contexts: list[ProviderContext],
    *,
    now: float | None = None,
) -> ConfidenceScore:
    now = now if now is not None else time.time()
    contributing = [v for v in result.verdicts if v.error is None and v.score is not None]
    factors: list[ConfidenceFactor] = []

    if not contributing:
        return ConfidenceScore(
            total=0.0,
            factors=(ConfidenceFactor("No usable data", 0.0, "No source returned a usable verdict -- confidence is undefined, not zero-but-clean."),),
        )

    reliabilities = [_SOURCE_RELIABILITY.get(v.provider, _DEFAULT_SOURCE_RELIABILITY) for v in contributing]
    base = max(reliabilities)
    best_source = contributing[reliabilities.index(base)].provider
    factors.append(
        ConfidenceFactor(
            "Source reliability", float(base),
            f"Most reliable contributing source: {best_source}.",
        )
    )

    if len(contributing) > 1:
        raw_bonus = (len(contributing) - 1) * _CORROBORATION_BONUS_PER_EXTRA_SOURCE
        bonus = min(raw_bonus, _MAX_CORROBORATION_BONUS)
        capped_note = " (capped)" if raw_bonus > _MAX_CORROBORATION_BONUS else ""
        factors.append(
            ConfidenceFactor(
                "Multi-source corroboration", bonus,
                f"{len(contributing)} independent sources returned a verdict, contributing {raw_bonus:.0f} points{capped_note}.",
            )
        )

    natives = [pc.native_confidence for pc in provider_contexts if pc.native_confidence is not None]
    if natives:
        avg_native = sum(natives) / len(natives)
        native_bonus = avg_native * 0.2  # native confidence is corroborating evidence, not the whole score
        factors.append(
            ConfidenceFactor(
                "Source-reported confidence", native_bonus,
                f"Average native confidence across {len(natives)} context source(s): {avg_native:.0f}/100.",
            )
        )

    newest_age_days = _newest_verdict_age_days(contributing, now)
    if newest_age_days is not None and newest_age_days > _RECENCY_FULL_CREDIT_DAYS:
        subtotal_so_far = sum(f.points for f in factors)
        decay = min(subtotal_so_far, (newest_age_days - _RECENCY_FULL_CREDIT_DAYS) * _RECENCY_DECAY_PER_DAY)
        factors.append(
            ConfidenceFactor(
                "Aging intelligence", -decay,
                f"Newest verdict is {newest_age_days:.0f} days old (full credit up to {_RECENCY_FULL_CREDIT_DAYS:.0f} days) -- confidence reduced for staleness.",
            )
        )

    total = max(0.0, min(100.0, sum(f.points for f in factors)))
    return ConfidenceScore(total=total, factors=tuple(factors))


def _newest_verdict_age_days(verdicts, now: float) -> float | None:
    ages = []
    for v in verdicts:
        try:
            queried_at = datetime.fromisoformat(v.queried_at).timestamp()
        except (ValueError, TypeError):
            continue
        ages.append((now - queried_at) / 86400.0)
    return min(ages) if ages else None
