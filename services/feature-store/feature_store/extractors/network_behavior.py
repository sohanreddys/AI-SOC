"""network_behavior — connection volume and remote-endpoint diversity
per host, from `network_monitor`/`network_conn`'s real `remote_address`
field (`"ip:port"`, see that collector's `_addr_to_str`)."""

from __future__ import annotations

from ..models import AggregationType, EntityType, FeatureDefinition, STANDARD_WINDOWS
from ..registry import register


def _is_conn_open(event: dict) -> bool:
    return event.get("event_type") == "network_connection_open"


register(
    FeatureDefinition(
        name="network.connection_open_count",
        version=1,
        entity_type=EntityType.HOST,
        group="network_behavior",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Outbound/inbound connections opened from this host, per window.",
        event_matcher=_is_conn_open,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="network.connection_rate",
        version=1,
        entity_type=EntityType.HOST,
        group="network_behavior",
        aggregation=AggregationType.RATE,
        windows=STANDARD_WINDOWS,
        description="Connections opened per second from this host, per window.",
        event_matcher=_is_conn_open,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="network.distinct_remote_endpoints",
        version=1,
        entity_type=EntityType.HOST,
        group="network_behavior",
        aggregation=AggregationType.DISTINCT_COUNT,
        windows=STANDARD_WINDOWS,
        description="Distinct remote_address (ip:port) values this host has connected to, per window -- "
        "a classic C2 beaconing/scanning signal when it spikes relative to connection_open_count.",
        event_matcher=lambda e: _is_conn_open(e) and (e.get("data") or {}).get("remote_address"),
        entity_extractor=lambda e: e.get("host_id"),
        value_extractor=lambda e: (e.get("data") or {}).get("remote_address"),
    )
)
