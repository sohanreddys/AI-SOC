from ueba_engine.field_resolver import (
    event_epoch,
    event_hour,
    extract_structured,
    is_off_hours,
    split_host_port,
)


def test_extract_structured_json_source():
    event = {"source": "process", "raw_log": '{"dst_port": 443, "remote_address": "10.0.0.5:443"}'}
    assert extract_structured(event) == {"dst_port": 443, "remote_address": "10.0.0.5:443"}


def test_extract_structured_missing_raw_log():
    assert extract_structured({"source": "process"}) == {}


def test_extract_structured_malformed_json():
    assert extract_structured({"source": "process", "raw_log": "not json"}) == {}


def test_extract_structured_wireshark():
    raw = "\x1f".join(["1690000000", "10.0.0.1", "10.0.0.2", "", "443", "51000", "", "TCP", "60"])
    result = extract_structured({"source": "wireshark", "raw_log": raw})
    assert result["src_ip"] == "10.0.0.1"
    assert result["dst_port"] == 443
    assert result["src_port"] == 51000


def test_extract_structured_wireshark_wrong_field_count():
    assert extract_structured({"source": "wireshark", "raw_log": "a\x1fb"}) == {}


def test_split_host_port():
    assert split_host_port("10.0.0.1:8080") == ("10.0.0.1", 8080)
    assert split_host_port(None) == (None, None)
    assert split_host_port("no-port-here") == (None, None)
    assert split_host_port("10.0.0.1:notaport") == ("10.0.0.1", None)


def test_event_epoch_parses_iso_timestamp():
    assert event_epoch({"timestamp": "2026-08-02T14:30:00Z"}) > 0


def test_event_epoch_missing_timestamp_falls_back_to_now():
    import time
    result = event_epoch({})
    assert abs(result - time.time()) < 5


def test_event_hour_parses_correctly():
    assert event_hour({"timestamp": "2026-08-02T23:15:00Z"}) == 23


def test_event_hour_missing_timestamp_is_none():
    assert event_hour({}) is None


def test_is_off_hours_wraps_midnight():
    assert is_off_hours(23) is True
    assert is_off_hours(2) is True
    assert is_off_hours(12) is False
    assert is_off_hours(20) is True
    assert is_off_hours(19) is False
    assert is_off_hours(6) is False


def test_is_off_hours_none_hour_is_never_off_hours():
    assert is_off_hours(None) is False
