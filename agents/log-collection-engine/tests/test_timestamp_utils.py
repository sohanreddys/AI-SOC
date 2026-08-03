from engine.timestamp_utils import (
    from_crash_report_string,
    from_unified_log_string,
    from_unix_epoch,
    utc_now_iso,
)


def test_unix_epoch_converts_to_utc_iso():
    # 2026-07-28T10:00:00Z
    result = from_unix_epoch(1785232800)
    assert result.startswith("2026-07-28T10:00:00")
    assert result.endswith("Z")


def test_unix_epoch_accepts_string_with_fraction():
    result = from_unix_epoch("1785232800.500000")
    assert result.startswith("2026-07-28T10:00:00.5")


def test_unix_epoch_invalid_falls_back_to_now():
    result = from_unix_epoch("not-a-number")
    assert result.endswith("Z")


def test_unified_log_string_parses_with_offset():
    result = from_unified_log_string("2026-07-28 10:15:23.123456-0700")
    # -07:00 offset means 17:15:23 UTC
    assert result.startswith("2026-07-28T17:15:23.123456")
    assert result.endswith("Z")


def test_unified_log_string_malformed_falls_back():
    result = from_unified_log_string("garbage timestamp")
    assert result.endswith("Z")


def test_crash_report_string_parses_with_offset():
    result = from_crash_report_string("2026-07-28 10:15:23.123 -0700")
    assert result.startswith("2026-07-28T17:15:23")
    assert result.endswith("Z")


def test_utc_now_iso_is_tz_aware_utc():
    result = utc_now_iso()
    assert result.endswith("Z")
    assert "T" in result
