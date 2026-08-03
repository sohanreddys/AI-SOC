"""usb_activity — from `endpoint-telemetry-framework/etf/plugins/
usb_device.py`'s real `system_profiler`-sourced attach/detach events.
Distinct-device counting reuses that plugin's own serial-preferred
identity choice (`data.serial_num` when present) rather than
`data.name`, for the same reason documented there: two attach events for
physically the same drive shouldn't inflate `usb.distinct_devices` just
because macOS reported a slightly different name string on each poll."""

from __future__ import annotations

from ..models import AggregationType, EntityType, FeatureDefinition, STANDARD_WINDOWS
from ..registry import register


def _device_identity(event: dict) -> str:
    data = event.get("data") or {}
    serial = data.get("serial_num")
    return serial if serial else str(data.get("name"))


register(
    FeatureDefinition(
        name="usb.attach_count",
        version=1,
        entity_type=EntityType.HOST,
        group="usb_activity",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="USB devices attached on this host, per window.",
        event_matcher=lambda e: e.get("event_type") == "usb_device_attach",
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="usb.detach_count",
        version=1,
        entity_type=EntityType.HOST,
        group="usb_activity",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="USB devices detached on this host, per window.",
        event_matcher=lambda e: e.get("event_type") == "usb_device_detach",
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="usb.distinct_devices",
        version=1,
        entity_type=EntityType.HOST,
        group="usb_activity",
        aggregation=AggregationType.DISTINCT_COUNT,
        windows=STANDARD_WINDOWS,
        description="Distinct USB devices (by serial, falling back to name) seen on this host, per window.",
        event_matcher=lambda e: e.get("event_type") == "usb_device_attach",
        entity_extractor=lambda e: e.get("host_id"),
        value_extractor=_device_identity,
    )
)
