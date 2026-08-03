# The normalized shapes every context-capable source's threat-actor/
# campaign/ATT&CK data converges into, regardless of whether it came from
# a STIX bundle (TAXII), a MISP galaxy cluster, or an OpenCTI GraphQL
# response — each source's own raw shape is completely different (STIX
# Threat-Actor SDOs, MISP's `Galaxy`/`Tag` arrays, OpenCTI's
# `Intrusion-Set`/`Campaign` entities), and `attack_mapping.py`/
# `actor_mapping.py`/`correlation.py` all operate on these normalized
# types rather than each needing to understand three different wire
# formats.
#
# Design decision — `technique_id`/`technique_name`/`tactic`/`confidence`
# for `AttackPatternRef` matches, field-for-field, the MITRE mapping shape
# already used throughout this project (`threat-detection-engine/
# detection/mitre.py`'s `MitreTechnique`, `log-normalization-engine`'s
# `MitreTechnique`, `detection-engineering-platform` sample rules' own
# `mitre:` blocks) — one consistent shape for "this maps to ATT&CK"
# everywhere in the codebase, not a project-intel-specific variant.
#
# Design decision — this is a strictly additive layer, not a change to
# `models.py`'s existing `EnrichmentResult`/`ProviderVerdict`:
# `storage-layer` and `feature-store` already consume that exact contract
# (see their own `threat_intel.py` extractor/repository code) — changing
# it would be a breaking change to real, tested downstream consumers.
# `EnrichmentContext` here wraps an `EnrichmentResult`, it doesn't replace
# it.

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

from .models import EnrichmentResult, Indicator


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True, slots=True)
class ThreatActor:
    name: str
    aliases: tuple[str, ...]
    source: str
    description: str = ""
    confidence: float | None = None  # 0-100, this source's own stated confidence, if any


@dataclass(frozen=True, slots=True)
class Campaign:
    name: str
    aliases: tuple[str, ...]
    source: str
    description: str = ""
    first_seen: str | None = None
    last_seen: str | None = None
    confidence: float | None = None


@dataclass(frozen=True, slots=True)
class AttackPatternRef:
    technique_id: str
    technique_name: str
    tactic: str
    source: str
    confidence: float | None = None


@dataclass(frozen=True, slots=True)
class ProviderContext:
    """One provider's raw contribution of threat-actor/campaign/ATT&CK/
    related-indicator context for one indicator — what
    `ThreatIntelProvider.get_context()` returns. Kept separate per
    provider (not pre-merged) so `correlation.py`/`confidence.py` can see
    which source said what, the same "never blend provenance away"
    posture `models.py`'s own `ProviderVerdict` already takes for
    malicious/score verdicts."""

    provider: str
    threat_actors: tuple[ThreatActor, ...] = ()
    campaigns: tuple[Campaign, ...] = ()
    attack_patterns: tuple[AttackPatternRef, ...] = ()
    related_indicators: tuple[Indicator, ...] = ()
    native_confidence: float | None = None  # the source's own overall confidence field, if it has one (STIX/MISP/OpenCTI all do)
    raw: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ConfidenceFactor:
    name: str
    points: float
    description: str


@dataclass(frozen=True, slots=True)
class ConfidenceScore:
    """See `confidence.py` for how this is computed -- an explainable
    breakdown, the same "factors that sum to a score, not an opaque
    number" posture every other risk/confidence calculation in this
    project uses (`threat-detection-engine/risk.py`,
    `explainable-ai/risk_reasoning.py`,
    `detection-engineering-platform/risk_aggregator.py`)."""

    total: float  # 0-100
    factors: tuple[ConfidenceFactor, ...]


@dataclass(frozen=True, slots=True)
class EnrichmentContext:
    """The richer result `ContextualEnrichmentEngine` produces: the
    existing `EnrichmentResult` (unchanged, still what every existing
    consumer reads) plus everything the new context-capable sources
    (TAXII/MISP/OpenCTI, and OTX's pulse metadata) added on top."""

    indicator: Indicator
    base_result: EnrichmentResult
    threat_actors: tuple[ThreatActor, ...]
    campaigns: tuple[Campaign, ...]
    attack_patterns: tuple[AttackPatternRef, ...]
    correlated_indicators: tuple[Indicator, ...]
    confidence: ConfidenceScore
    provider_contexts: tuple[ProviderContext, ...]
    generated_at: str = field(default_factory=_now_iso)
