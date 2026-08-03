"""UTC timestamp helpers, shared by every plugin.

Same shape as log-collection-engine/engine/timestamp_utils.py on purpose
— reimplemented here rather than cross-imported (see FOLDER_STRUCTURE.md
on why services stay self-contained), not because the logic differs.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

_UNIFIED_LOG_TS_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2}) (?P<time>\d{2}:\d{2}:\d{2})\.(?P<micro>\d{6})(?P<tz>[+-]\d{4})$"
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def from_unified_log_string(raw: str | None) -> str | None:
    """macOS `log stream --style ndjson`'s timestamp field looks like
    "2026-07-31 10:00:00.123456-0700" — local time with a numeric offset,
    not ISO 8601. Converts to a real UTC ISO string; returns None (never
    a wrong guess) when the input doesn't match, matching this project's
    established convention for every other best-effort parser (see
    log-normalization-engine/normalizer/mitre.py's extract_user_hint()).
    """
    if not raw:
        return None
    match = _UNIFIED_LOG_TS_RE.match(raw)
    if not match:
        return None
    date, time_part, micro, tz = match.group("date", "time", "micro", "tz")
    sign = 1 if tz[0] == "+" else -1
    offset_hours, offset_minutes = int(tz[1:3]), int(tz[3:5])
    naive = datetime.strptime(f"{date} {time_part}.{micro}", "%Y-%m-%d %H:%M:%S.%f")
    from datetime import timedelta

    local_tz = timezone(sign * timedelta(hours=offset_hours, minutes=offset_minutes))
    aware = naive.replace(tzinfo=local_tz)
    return aware.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


_WAZUH_TS_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})T(?P<time>\d{2}:\d{2}:\d{2})\.(?P<micro>\d{1,6})(?P<tz>[+-]\d{4})$"
)


def from_wazuh_timestamp(raw: str | None) -> str | None:
    """Wazuh alerts.json's `timestamp` field looks like
    "2026-07-31T10:00:00.123+0000" — ISO-shaped but with a non-colon
    numeric offset and sub-microsecond-precision fractional seconds
    (Wazuh emits milliseconds, not microseconds). Returns None (never a
    wrong guess) when the input doesn't match, same convention as
    from_unified_log_string() above.
    """
    if not raw:
        return None
    match = _WAZUH_TS_RE.match(raw)
    if not match:
        return None
    date, time_part, micro, tz = match.group("date", "time", "micro", "tz")
    micro = micro.ljust(6, "0")  # Wazuh's milliseconds -> zero-padded microseconds
    sign = 1 if tz[0] == "+" else -1
    offset_hours, offset_minutes = int(tz[1:3]), int(tz[3:5])
    naive = datetime.strptime(f"{date} {time_part}.{micro}", "%Y-%m-%d %H:%M:%S.%f")
    from datetime import timedelta

    local_tz = timezone(sign * timedelta(hours=offset_hours, minutes=offset_minutes))
    aware = naive.replace(tzinfo=local_tz)
    return aware.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
