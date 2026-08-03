from __future__ import annotations

from detection_engineering_platform.field_resolver import resolve_field


def test_direct_top_level_field():
    assert resolve_field({"host": "h1"}, "host") == "h1"


def test_direct_dotted_path():
    assert resolve_field({"process": {"name": "nc"}}, "process.name") == "nc"


def test_missing_field_returns_none():
    assert resolve_field({"host": "h1"}, "nonexistent") is None


def test_sigma_alias_image_maps_to_process_exe():
    assert resolve_field({"process": {"exe": "/bin/nc"}}, "Image") == "/bin/nc"


def test_sigma_alias_user_maps_to_top_level_user():
    assert resolve_field({"user": "bob"}, "User") == "bob"


def test_structured_recovery_from_raw_log_json():
    event = {"source": "network", "raw_log": '{"remote_address": "1.2.3.4:4444"}'}
    assert resolve_field(event, "remote_address") == "1.2.3.4:4444"


def test_structured_recovery_via_alias():
    event = {"source": "network", "raw_log": '{"dst_port": 4444}'}
    assert resolve_field(event, "DestinationPort") == 4444


def test_wireshark_structured_recovery():
    raw = "\x1f".join(["1.0", "1.2.3.4", "5.6.7.8", "", "4444", "", "", "TCP", "60"])
    event = {"source": "wireshark", "raw_log": raw}
    assert resolve_field(event, "dst_port") == 4444
    assert resolve_field(event, "src_ip") == "1.2.3.4"


def test_malformed_raw_log_does_not_raise():
    event = {"source": "process", "raw_log": "not json"}
    assert resolve_field(event, "anything") is None


def test_missing_raw_log_does_not_raise():
    assert resolve_field({"source": "process"}, "anything") is None
