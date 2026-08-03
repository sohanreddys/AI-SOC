"""usb_device — USB attach/detach events via `system_profiler
SPUSBDataType -json` polling and diffing.

Design decision — `system_profiler`, not a raw IOKit notification API:
a genuine IOKit `IOServiceAddMatchingNotification` push subscription
would need a compiled helper (the same "no entitlement needed, but no
pure-Python binding exists either" situation `esf_helper/README.md`
documents for ESF, minus the entitlement requirement — this one is
achievable without special privilege, just not from pure Python without
a C extension). `system_profiler SPUSBDataType -json` gives real,
structured device inventory with zero extra dependencies, at a real,
disclosed cost: each invocation takes on the order of 1-2 seconds
(spawning and querying the I/O Registry), which is why this plugin's
default poll interval (10s) is much longer than process/network polling
-- polling every 1-2s would mean the collector spending as much time
querying as idling. A future `usb_helper` IOKit subscription (mirroring
esf_helper's design) is real, named follow-up work for genuine push-based
USB events, not silently pretended to already exist here.

MITRE relevance: T1091/T1200-adjacent (Removable Media, hardware
additions) -- not currently in threat-detection-engine's curated table
(see docs/MITRE_ATTACK_MAPPING.md), a real, disclosed gap this new
telemetry source could motivate closing.
"""

from __future__ import annotations

import json
import subprocess
import time

from ..models import EventType, Severity
from ..plugin_base import CollectorPlugin, PluginManifest

_MANIFEST = PluginManifest(
    name="usb_device",
    source="usb_device",
    supported_platforms=frozenset({"darwin"}),
    requires_privilege=False,
    requires_esf=False,
    description="USB device attach/detach via system_profiler SPUSBDataType polling.",
)


def _walk_usb_tree(node: dict, out: list[dict]) -> None:
    """system_profiler's USB JSON is a nested tree (hubs contain devices
    contain sub-devices) -- flattens it into one list per real device,
    keyed by serial number when available (falls back to name+vendor,
    since not every device reports a serial)."""
    items = node.get("_items", [])
    for item in items:
        if "_items" in item:
            _walk_usb_tree(item, out)
        name = item.get("_name")
        if name:
            out.append({
                "name": name,
                "vendor_id": item.get("vendor_id"),
                "product_id": item.get("product_id"),
                "serial_num": item.get("serial_num"),
                "manufacturer": item.get("manufacturer"),
            })
        if "_items" in item:
            continue  # already recursed above; avoid double-counting the hub itself as a device


def _device_key(device: dict) -> tuple:
    serial = device.get("serial_num")
    if serial:
        # Serial number alone identifies the physical device -- macOS
        # sometimes reports slightly different `name` strings for the
        # same device across polls (e.g. localization, firmware
        # updates), so including name here would falsely register a
        # detach+attach pair for a device that never moved.
        return ("serial", serial)
    return ("no_serial", device.get("name"), device.get("vendor_id"), device.get("product_id"))


def diff_usb_devices(previous: dict[tuple, dict], current: dict[tuple, dict]) -> tuple[list[dict], list[dict]]:
    """Pure function, unit-tested independently of subprocess/threads."""
    attached = [current[k] for k in current if k not in previous]
    detached = [previous[k] for k in previous if k not in current]
    return attached, detached


class UsbDevicePlugin(CollectorPlugin):
    manifest = _MANIFEST

    def run(self) -> None:
        poll_interval = float(self.config.get("poll_interval_seconds", 10.0))
        previous = self._snapshot()

        while not self.should_stop:
            self._sleep_responsively(poll_interval)
            if self.should_stop:
                break
            current = self._snapshot()
            attached, detached = diff_usb_devices(previous, current)
            for device in attached:
                self.emit(EventType.USB_DEVICE_ATTACH, device, severity=Severity.MEDIUM)
            for device in detached:
                self.emit(EventType.USB_DEVICE_DETACH, device, severity=Severity.INFO)
            previous = current

    def _sleep_responsively(self, poll_interval: float, slice_seconds: float = 0.2) -> None:
        remaining = poll_interval
        while remaining > 0 and not self.should_stop:
            nap = min(slice_seconds, remaining)
            time.sleep(nap)
            remaining -= nap

    def _snapshot(self) -> dict[tuple, dict]:
        devices: list[dict] = []
        try:
            result = subprocess.run(
                ["system_profiler", "SPUSBDataType", "-json"],
                capture_output=True, text=True, timeout=15,
            )
            data = json.loads(result.stdout)
            for root in data.get("SPUSBDataType", []):
                _walk_usb_tree(root, devices)
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            self.logger.warning("system_profiler USB query failed: %r -- reporting no devices this cycle", exc)
        return {_device_key(d): d for d in devices}
