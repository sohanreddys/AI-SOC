# The four indicator types the brief asks for, plus the shapes every
# provider and the engine agree on. A provider never sees another
# provider's verdict — EnrichmentEngine is the only place verdicts are
# compared — so adding a sixth source later means writing one provider
# class, not touching aggregation logic.

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping


class IndicatorType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH = "hash"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True, slots=True)
class Indicator:
    type: IndicatorType
    value: str

    @property
    def cache_key(self) -> str:
        return f"{self.type.value}:{self.value}"


@dataclass(frozen=True, slots=True)
class ProviderVerdict:
    provider: str
    indicator: Indicator
    malicious: bool | None  # None = inconclusive (no data, error, or not configured)
    score: float | None  # 0-100, this provider's own signal normalized; None if no score available
    detail: str
    raw: Mapping[str, Any]
    queried_at: str = field(default_factory=_now_iso)
    error: str | None = None


@dataclass(frozen=True, slots=True)
class EnrichmentResult:
    indicator: Indicator
    verdicts: tuple[ProviderVerdict, ...]
    overall_malicious: bool
    overall_score: float
    # True when zero providers returned a usable score (every applicable
    # provider was unconfigured, errored, or there were no applicable
    # providers for this indicator type at all). Without this,
    # overall_score=0.0/overall_malicious=False is byte-identical whether
    # the indicator was actually checked and found clean, or nothing was
    # checked at all -- e.g. a misconfiguration that silently unsets every
    # provider's API key produces the same "all clear" result as a
    # genuinely verified-clean indicator. See
    # docs/ENTERPRISE_SECURITY_REVIEW.md §7. Downstream consumers
    # (alerting, the dashboard, storage-layer) should treat
    # inconclusive=True as "no verdict," never as "confirmed clean."
    inconclusive: bool = False
    enriched_at: str = field(default_factory=_now_iso)

    @property
    def contributing_providers(self) -> tuple[str, ...]:
        return tuple(v.provider for v in self.verdicts if v.error is None)
