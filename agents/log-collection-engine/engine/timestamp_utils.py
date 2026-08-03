"""Timestamp normalization.

Every source on this list formats time differently:

- `log stream --style ndjson`    -> "2026-07-28 10:15:23.123456-0700"
- tshark (`-e frame.time_epoch`) -> "1753700123.123456"
- Zeek JSON logs (`ts` field)    -> 1753700123.123456   (float, unix epoch)
- psutil (`create_time()`)       -> 1753700123.12        (float, unix epoch)
- crash reports ("Date/Time:")   -> "2026-07-28 10:15:23.123 -0700"
- watchdog filesystem events     -> no timestamp at all; stamp on detection

Rather than let each collector invent its own parsing (and its own bugs),
every collector converts through this module so the rest of the pipeline can
assume one format everywhere: timezone-aware ISO-8601, always UTC, always
suffixed 'Z'. A detection rule or ML model that has to handle N timestamp
formats is a detection rule that will eventually get a timezone wrong.

Design decision: parsing never raises. A malformed timestamp is a reason to
fall back to "now" and log a warning — it is never a reason to drop an
otherwise-good security event. Losing the event is worse than losing a few
milliseconds of timestamp precision.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

logger = logging.getLogger("engine.timestamp")

_UNIFIED_LOG_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f%z",
    "%Y-%m-%d %H:%M:%S%z",
)

_CRASH_REPORT_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f %z",
    "%Y-%m-%d %H:%M:%S %z",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _to_iso_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def from_unix_epoch(epoch_seconds: float | str) -> str:
    try:
        dt = datetime.fromtimestamp(float(epoch_seconds), tz=timezone.utc)
        return _to_iso_utc(dt)
    except (ValueError, TypeError, OSError):
        logger.warning("failed to parse unix epoch timestamp %r, using now()", epoch_seconds)
        return utc_now_iso()


def from_unified_log_string(raw: str) -> str:
    # macOS emits a colon-less UTC offset ("-0700"); strptime's %z accepts that
    # directly, so no manual string surgery is needed here.
    for fmt in _UNIFIED_LOG_FORMATS:
        try:
            dt = datetime.strptime(raw.strip(), fmt)
            return _to_iso_utc(dt)
        except ValueError:
            continue
    logger.warning("failed to parse unified-log timestamp %r, using now()", raw)
    return utc_now_iso()


def from_crash_report_string(raw: str) -> str:
    for fmt in _CRASH_REPORT_FORMATS:
        try:
            dt = datetime.strptime(raw.strip(), fmt)
            return _to_iso_utc(dt)
        except ValueError:
            continue
    logger.warning("failed to parse crash report timestamp %r, using now()", raw)
    return utc_now_iso()
