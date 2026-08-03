# Same AISOC_LOGS_DIR + env-var-only-credentials convention as every other
# phase (see alert-engine/alert_engine/config.py). Rate limits default to
# each provider's actual published free-tier ceiling, kept comfortably
# under it — the point is to never get the operator's key throttled or
# banned, not to maximize throughput.

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .providers.taxii import TaxiiConfig


def _repo_root() -> Path:
    # Safe against shallower layouts (e.g. a container image that copies
    # this package to /app/threat_intel instead of a full repo checkout,
    # where .parents[3] doesn't exist at all) — falls back to cwd rather
    # than raising IndexError. Every container sets AISOC_LOGS_DIR
    # explicitly anyway (see Dockerfile), so this path only matters for a
    # bare local run with no env var set.
    parents = Path(__file__).resolve().parents
    return parents[3] if len(parents) > 3 else Path.cwd()


@dataclass(frozen=True, slots=True)
class RateLimitConfig:
    max_calls: int
    period_seconds: float


@dataclass(frozen=True, slots=True)
class ProviderConfig:
    api_key: str | None = None
    rate_limit: RateLimitConfig = field(default_factory=lambda: RateLimitConfig(60, 60.0))
    base_url: str | None = None  # override for tests, pointed at a local capture server


@dataclass(frozen=True, slots=True)
class ThreatIntelConfig:
    detections_path: Path
    enrichments_log_path: Path
    context_log_path: Path
    cache_ttl_seconds: float = 3600.0
    cache_max_size: int = 5000
    score_threshold: float = 50.0
    abuseipdb: ProviderConfig = field(default_factory=lambda: ProviderConfig(rate_limit=RateLimitConfig(60, 60.0)))
    virustotal: ProviderConfig = field(default_factory=lambda: ProviderConfig(rate_limit=RateLimitConfig(4, 60.0)))
    otx: ProviderConfig = field(default_factory=lambda: ProviderConfig(rate_limit=RateLimitConfig(30, 60.0)))
    openphish: ProviderConfig = field(default_factory=lambda: ProviderConfig(rate_limit=RateLimitConfig(1, 3600.0)))
    urlhaus: ProviderConfig = field(default_factory=lambda: ProviderConfig(rate_limit=RateLimitConfig(30, 60.0)))
    misp: ProviderConfig = field(default_factory=lambda: ProviderConfig(rate_limit=RateLimitConfig(60, 60.0)))
    opencti: ProviderConfig = field(default_factory=lambda: ProviderConfig(rate_limit=RateLimitConfig(60, 60.0)))
    taxii: TaxiiConfig = field(default_factory=TaxiiConfig)
    openphish_refresh_seconds: float = 3600.0


def load_config() -> ThreatIntelConfig:
    # `or`, not `.get(KEY, default)` -- dict.get()'s default argument is
    # evaluated eagerly even when the key is present, so a `.get(KEY,
    # _repo_root() / "logs")` form would call _repo_root() (and, before
    # the fix above, crash) on every invocation regardless of whether
    # AISOC_LOGS_DIR was actually set.
    logs_dir = Path(os.environ.get("AISOC_LOGS_DIR") or _repo_root() / "logs").expanduser()
    return ThreatIntelConfig(
        detections_path=logs_dir / "detections.jsonl",
        enrichments_log_path=logs_dir / "threat_intel_enrichments.jsonl",
        context_log_path=logs_dir / "threat_intel_context.jsonl",
        abuseipdb=ProviderConfig(api_key=os.environ.get("AISOC_ABUSEIPDB_API_KEY")),
        virustotal=ProviderConfig(api_key=os.environ.get("AISOC_VIRUSTOTAL_API_KEY")),
        otx=ProviderConfig(api_key=os.environ.get("AISOC_OTX_API_KEY")),
        openphish=ProviderConfig(),  # keyless public feed
        urlhaus=ProviderConfig(api_key=os.environ.get("AISOC_URLHAUS_AUTH_KEY")),  # optional
        misp=ProviderConfig(api_key=os.environ.get("AISOC_MISP_API_KEY"), base_url=os.environ.get("AISOC_MISP_BASE_URL")),
        opencti=ProviderConfig(api_key=os.environ.get("AISOC_OPENCTI_API_KEY"), base_url=os.environ.get("AISOC_OPENCTI_BASE_URL")),
        taxii=TaxiiConfig(
            discovery_url=os.environ.get("AISOC_TAXII_DISCOVERY_URL"),
            collection_url=os.environ.get("AISOC_TAXII_COLLECTION_URL"),
            username=os.environ.get("AISOC_TAXII_USERNAME"),
            password=os.environ.get("AISOC_TAXII_PASSWORD"),
        ),
    )
