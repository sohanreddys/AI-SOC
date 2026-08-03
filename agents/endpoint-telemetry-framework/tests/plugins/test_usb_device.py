from __future__ import annotations

from etf.models import EventType
from etf.plugins.usb_device import UsbDevicePlugin, _device_key, _walk_usb_tree, diff_usb_devices


def test_source_and_manifest():
    assert UsbDevicePlugin.manifest.source == "usb_device"


def test_walk_usb_tree_on_a_root_with_no_devices_attached():
    # Real shape observed on this machine via `system_profiler
    # SPUSBDataType -json` with nothing plugged in: a bare bus controller
    # with no `_items` key at all.
    root = {"_name": "USB31Bus", "host_controller": "AppleT8132USBXHCI"}
    out: list[dict] = []
    _walk_usb_tree(root, out)
    assert out == []


def test_walk_usb_tree_finds_a_leaf_device():
    # Shape when a real device is attached: the bus root gains an
    # `_items` list containing the device.
    root = {
        "_name": "USB31Bus",
        "_items": [
            {"_name": "USB Flash Drive", "vendor_id": "0x0781", "product_id": "0x5567", "serial_num": "ABC123"},
        ],
    }
    out: list[dict] = []
    _walk_usb_tree(root, out)
    assert len(out) == 1
    assert out[0]["name"] == "USB Flash Drive"
    assert out[0]["serial_num"] == "ABC123"


def test_walk_usb_tree_recurses_through_a_hub():
    root = {
        "_name": "USB31Bus",
        "_items": [
            {
                "_name": "USB Hub",
                "vendor_id": "0x05e3",
                "_items": [
                    {"_name": "Keyboard", "vendor_id": "0x05ac", "product_id": "0x0250", "serial_num": None},
                ],
            },
        ],
    }
    out: list[dict] = []
    _walk_usb_tree(root, out)
    names = {d["name"] for d in out}
    assert "USB Hub" in names
    assert "Keyboard" in names


def test_device_key_prefers_serial_number():
    d1 = {"serial_num": "ABC", "name": "Drive", "vendor_id": "0x1", "product_id": "0x2"}
    d2 = {"serial_num": "ABC", "name": "Different Name", "vendor_id": "0x1", "product_id": "0x2"}
    assert _device_key(d1) == _device_key(d2)  # same physical device (by serial) -> same key


def test_device_key_falls_back_without_serial():
    d1 = {"serial_num": None, "name": "Mouse", "vendor_id": "0x1", "product_id": "0x2"}
    d2 = {"serial_num": None, "name": "Mouse", "vendor_id": "0x1", "product_id": "0x2"}
    assert _device_key(d1) == _device_key(d2)


def test_diff_detects_attach_and_detach():
    key_a = ("SERIAL_A", "Drive A", "0x1", "0x2")
    key_b = ("SERIAL_B", "Drive B", "0x3", "0x4")
    previous = {key_a: {"name": "Drive A"}}
    current = {key_b: {"name": "Drive B"}}
    attached, detached = diff_usb_devices(previous, current)
    assert attached == [{"name": "Drive B"}]
    assert detached == [{"name": "Drive A"}]


def test_diff_is_stable_when_nothing_changed():
    key_a = ("SERIAL_A", "Drive A", "0x1", "0x2")
    devices = {key_a: {"name": "Drive A"}}
    attached, detached = diff_usb_devices(devices, dict(devices))
    assert attached == [] and detached == []


def test_snapshot_against_the_real_system_does_not_crash():
    plugin = UsbDevicePlugin(config={}, emit=lambda e: None, host_id="h1")
    result = plugin._snapshot()
    assert isinstance(result, dict)


def test_run_loop_emits_attach_event_for_a_synthetic_new_device(monkeypatch):
    events = []
    plugin = UsbDevicePlugin(config={"poll_interval_seconds": 0.1}, emit=events.append, host_id="h1")

    call_count = 0
    key = ("SERIAL_X", "Evil USB", "0x1", "0x2")
    responses = [{}, {key: {"name": "Evil USB", "serial_num": "SERIAL_X"}}, {key: {"name": "Evil USB", "serial_num": "SERIAL_X"}}]

    def fake_snapshot():
        nonlocal call_count
        value = responses[min(call_count, len(responses) - 1)]
        call_count += 1
        return value

    monkeypatch.setattr(plugin, "_snapshot", fake_snapshot)

    import threading
    import time

    run_thread = threading.Thread(target=plugin.run, daemon=True)
    run_thread.start()
    time.sleep(0.35)
    plugin.stop()
    run_thread.join(timeout=2)

    attaches = [e for e in events if e.event_type == EventType.USB_DEVICE_ATTACH]
    assert any(e.data.get("name") == "Evil USB" for e in attaches)
