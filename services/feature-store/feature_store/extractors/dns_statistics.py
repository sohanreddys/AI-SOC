"""dns_statistics — from Zeek's `dns.log`, bridged into this pipeline's
event shape as `source="zeek", event_type="zeek_dns"` with `data.query`/
`data.qtype` (the same real fields `log-normalization-engine/normalizer/
parsers/zeek_log.py`'s `_describe_dns()` already reads -- see that
module). Needs the `siem`/Zeek profile actually running to produce real
DNS events; this extractor's contract doesn't change if that profile is
off, it just sees zero matching events, same as every other extractor
whose source collector isn't enabled."""

from __future__ import annotations

from ..models import AggregationType, EntityType, FeatureDefinition, STANDARD_WINDOWS
from ..registry import register


def _is_dns_query(event: dict) -> bool:
    return event.get("source") == "zeek" and event.get("event_type") == "zeek_dns"


register(
    FeatureDefinition(
        name="dns.query_count",
        version=1,
        entity_type=EntityType.HOST,
        group="dns_statistics",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="DNS queries issued from this host, per window.",
        event_matcher=_is_dns_query,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="dns.query_rate",
        version=1,
        entity_type=EntityType.HOST,
        group="dns_statistics",
        aggregation=AggregationType.RATE,
        windows=STANDARD_WINDOWS,
        description="DNS queries per second from this host, per window -- DNS tunneling produces a sustained "
        "elevated rate, not just a high total.",
        event_matcher=_is_dns_query,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="dns.distinct_domains_queried",
        version=1,
        entity_type=EntityType.HOST,
        group="dns_statistics",
        aggregation=AggregationType.DISTINCT_COUNT,
        windows=STANDARD_WINDOWS,
        description="Distinct domains queried from this host, per window.",
        event_matcher=lambda e: _is_dns_query(e) and (e.get("data") or {}).get("query"),
        entity_extractor=lambda e: e.get("host_id"),
        value_extractor=lambda e: (e.get("data") or {}).get("query"),
    )
)
